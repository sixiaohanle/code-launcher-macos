"""Observe the recursive DNS egress used by a fixed local HTTP CONNECT route."""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import http.client
import ipaddress
import json
import logging
import re
import socket
import ssl
import threading
import uuid
import sys
import time


API_HOST = "dnsleak.dev"
BACKUP_HOST = "bash.ws"
MAX_DURATION = 22.0
PRIMARY_BUDGET = 12.0
BACKUP_BUDGET = 14.0
MAX_API_BYTES = 32 * 1024
MAX_CONNECT_HEADER = 8192
MAX_HOSTS = 3
MAX_RESOLVERS = 8

# The standalone app sends its ephemeral credential over an anonymous pipe.
# The legacy gate imports the module and leaves the header empty.
_proxy_auth = b""


class ProbeUnavailable(Exception):
    """The observation could not be tied to the selected route."""


class ProbeNoResolvers(ProbeUnavailable):
    """The authenticated result did not contain a recursive lookup yet."""


class ProbeExitMismatch(Exception):
    """The authenticated test endpoint reported a different public source."""


def _remaining(deadline, still_valid, limit=5.0):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    if not still_valid():
        raise ProbeUnavailable
    return min(remaining, limit)


@contextmanager
def _tunnel(port, host, deadline, still_valid):
    # Construct the loopback socket explicitly. Neither the proxy environment
    # nor a local resolver may decide how to reach the API or a test hostname.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as stream:
        stream.settimeout(_remaining(deadline, still_valid))
        stream.connect(("127.0.0.1", port))
        stream.settimeout(_remaining(deadline, still_valid))
        stream.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n".encode("ascii") + _proxy_auth + b"\r\n")
        received = bytearray()
        while b"\r\n\r\n" not in received:
            stream.settimeout(_remaining(deadline, still_valid))
            chunk = stream.recv(min(1024, MAX_CONNECT_HEADER - len(received)))
            if not chunk:
                raise ProbeUnavailable
            received.extend(chunk)
        line = received.split(b"\r\n", 1)[0]
        if not re.fullmatch(rb"HTTP/1\.[01] 200(?: [^\r\n]*)?", line):
            raise ProbeUnavailable
        yield stream


def _interrupt(stream):
    try:
        stream.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def _fetch(port, tls_context, host, path, deadline, still_valid, *, require_json=False):
    with _tunnel(port, host, deadline, still_valid) as stream:
        stream.settimeout(_remaining(deadline, still_valid))
        with _stage(host, "tls_handshake", port):
            secured = tls_context.wrap_socket(stream, server_hostname=host)
        with secured as tls:
            # A wall-clock limit also covers a response that dribbles headers
            # or chunk boundaries while staying below the socket idle timeout.
            watchdog = threading.Timer(_remaining(deadline, still_valid), _interrupt, (tls,))
            watchdog.daemon = True
            watchdog.start()
            try:
                tls.sendall(
                    f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
                    "Accept: */*\r\nCache-Control: no-cache, no-store\r\nConnection: close\r\n\r\n".encode("ascii")
                )
                with http.client.HTTPResponse(tls) as response:
                    response.begin()
                    content_type = response.getheader("Content-Type", "").split(";", 1)[0].strip()
                    if response.status != 200 or (require_json and content_type.lower() != "application/json"):
                        raise ProbeUnavailable
                    body = response.read(MAX_API_BYTES + 1)
                    if len(body) > MAX_API_BYTES:
                        raise ProbeUnavailable
                    return body
            finally:
                watchdog.cancel()


def _api(port, tls_context, path, deadline, still_valid):
    body = _fetch(port, tls_context, API_HOST, path, deadline, still_valid, require_json=True)
    value = json.loads(body)
    if not isinstance(value, dict):
        raise ProbeUnavailable
    return value


def _trigger(port, tls_context, hostname, deadline, still_valid):
    # The test server documents that these names need not present a valid TLS
    # endpoint. After CONNECT, a ClientHello makes buffered proxies send the
    # request. No app bytes are sent, even if the TLS handshake succeeds.
    try:
        with _tunnel(port, hostname, deadline, still_valid) as stream:
            stream.settimeout(_remaining(deadline, still_valid, limit=1.5))
            with tls_context.wrap_socket(stream, server_hostname=hostname):
                pass
    except (OSError, ProbeUnavailable):
        pass


def _challenge(result, expected_ip):
    if "client" in result:
        _require_expected_client(result, expected_ip)
    test_id = result.get("testId")
    hostnames = result.get("hostnames")
    if not isinstance(test_id, str) or not re.fullmatch(r"[a-zA-Z0-9]{8,40}", test_id):
        raise ProbeUnavailable
    if not isinstance(hostnames, list) or not 1 <= len(hostnames) <= 32:
        raise ProbeUnavailable
    pattern = re.compile(rf"{re.escape(test_id.lower())}-([aq])[0-9]{{2}}\.t\.dnsleak\.dev")
    hosts = []
    for hostname in hostnames:
        match = pattern.fullmatch(hostname.lower()) if isinstance(hostname, str) and hostname.isascii() else None
        if match is None:
            raise ProbeUnavailable
        if match[1] == "a" and hostname.lower() not in hosts:
            hosts.append(hostname.lower())
    if not hosts:
        raise ProbeUnavailable
    return test_id, hosts[:MAX_HOSTS]


def _matches_client(result, expected_ip):
    client = result.get("client")
    return isinstance(client, dict) and client.get("ip") == str(expected_ip)


def _require_expected_client(result, expected_ip):
    if _matches_client(result, expected_ip):
        return
    client = result.get("client")
    value = client.get("ip") if isinstance(client, dict) else None
    if isinstance(value, str):
        actual = ipaddress.ip_address(value)
        if actual.is_global and not actual.is_multicast:
            raise ProbeExitMismatch
    raise ProbeUnavailable


def _label(value):
    return value.strip() if isinstance(value, str) and len(value) <= 96 and value.isprintable() else ""


def _resolver_list(result, expected_ip):
    rows = result.get("resolvers")
    lookups = result.get("lookups")
    if (not _matches_client(result, expected_ip) or not isinstance(rows, list)
            or not 1 <= len(rows) <= 128 or type(lookups) is not int or lookups <= 0):
        raise ProbeUnavailable
    active = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ProbeUnavailable
        if row.get("role") != "resolver":
            continue
        value = row.get("ip")
        if not isinstance(value, str):
            raise ProbeUnavailable
        address = ipaddress.ip_address(value)
        if not address.is_global or address.is_multicast:
            raise ProbeUnavailable
        record = {"ip": str(address)}
        country = _label(row.get("countryCode")) or _label(row.get("country"))
        operator = _label(row.get("operator"))
        if country:
            record["country"] = country
        if operator:
            record["operator"] = operator
        active.setdefault(record["ip"], record)
    return list(active.values())[:MAX_RESOLVERS]


OBSERVATION_ERRORS = (ProbeUnavailable, OSError, http.client.HTTPException, AttributeError,
                      TypeError, ValueError, RuntimeError)


@contextmanager
def _stage(provider, name, port):
    start = time.monotonic()
    outcome = "ok"
    try:
        yield
    except ProbeExitMismatch:
        outcome = "wrong_exit"
        raise
    except OBSERVATION_ERRORS as error:
        # Never log exception messages, paths, challenge names, IDs or addresses.
        outcome = type(error).__name__
        raise
    finally:
        logging.info("DNS probe provider=%s stage=%s port=%d outcome=%s elapsed_ms=%d",
                     provider, name, port, outcome, round((time.monotonic() - start) * 1000))


def _send_challenges(port, tls_context, hosts, deadline, still_valid):
    _remaining(deadline, still_valid)
    with ThreadPoolExecutor(max_workers=len(hosts)) as pool:
        futures = [pool.submit(_trigger, port, tls_context, host, deadline, still_valid) for host in hosts]
        for future in futures:
            future.result()


def _primary(port, tls_context, expected, deadline, still_valid):
    with _stage(API_HOST, "challenge", port):
        challenge = _api(port, tls_context, "/api/new", deadline, still_valid)
        test_id, hostnames = _challenge(challenge, expected)
    with _stage(API_HOST, "lookup_attempt", port):
        _send_challenges(port, tls_context, hostnames, deadline, still_valid)
    with _stage(API_HOST, "result", port):
        for attempt in range(2):
            _remaining(deadline, still_valid)
            result = _api(port, tls_context, f"/api/result/{test_id}", deadline, still_valid)
            _require_expected_client(result, expected)
            if type(result.get("lookups")) is int and result["lookups"] == 0:
                if attempt == 0:
                    time.sleep(_remaining(deadline, still_valid, limit=.35))
                    continue
                raise ProbeNoResolvers
            resolvers = _resolver_list(result, expected)
            if resolvers:
                return resolvers
            break
        raise ProbeNoResolvers


def _backup_resolvers(rows, expected):
    if not isinstance(rows, list) or len(rows) > 128:
        raise ProbeUnavailable
    # A contradictory authenticated IP anywhere in the reply vetoes the result.
    clients = [row.get("ip") for row in rows if isinstance(row, dict) and row.get("type") == "ip"]
    for value in clients:
        if isinstance(value, str):
            try:
                address = ipaddress.ip_address(value)
            except ValueError:
                continue
            if address != expected and address.is_global and not address.is_multicast:
                raise ProbeExitMismatch
    if not clients or any(value != str(expected) for value in clients):
        raise ProbeUnavailable
    if any(not isinstance(row, dict) or row.get("type") == "error" for row in rows):
        raise ProbeUnavailable
    dns = [{"role": "resolver", "ip": row.get("ip"), "country": row.get("country_name"),
            "operator": row.get("asn")} for row in rows if row.get("type") == "dns"]
    if not dns:
        return []
    return _resolver_list({"client": {"ip": str(expected)}, "lookups": len(dns), "resolvers": dns}, expected)


def _backup(port, tls_context, expected, deadline, still_valid):
    # bash.ws protocol: https://github.com/macvk/dnsleaktest/blob/master/dnsleaktest.sh
    # Every step uses the very same candidate listener, including IPv4 registration.
    with _stage(BACKUP_HOST, "challenge", port):
        raw = _fetch(port, tls_context, BACKUP_HOST, "/id", deadline, still_valid)
        test_id = raw.strip().decode("ascii")
        if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", test_id):
            raise ProbeUnavailable
    with _stage(BACKUP_HOST, "register_exit", port):
        _fetch(port, tls_context, "ipv4.bash.ws", f"/myip/test/{test_id}", deadline, still_valid)
    with _stage(BACKUP_HOST, "lookup_attempt", port):
        hostnames = [f"{i}.{test_id}.{BACKUP_HOST}" for i in range(1, MAX_HOSTS + 1)]
        _send_challenges(port, tls_context, hostnames, deadline, still_valid)
    with _stage(BACKUP_HOST, "result", port):
        for attempt in range(2):
            body = _fetch(port, tls_context, BACKUP_HOST, f"/dnsleak/test/{test_id}?json=2",
                          deadline, still_valid)
            resolvers = _backup_resolvers(json.loads(body), expected)
            if resolvers:
                return resolvers
            if attempt == 0:
                time.sleep(_remaining(deadline, still_valid, limit=.35))
        raise ProbeNoResolvers


def measure(port, tls_context, expected_ip, *, still_valid=lambda: True, deadline=None) -> dict:
    """Bind a fresh DNS observation and HTTP source IP to a single candidate listener."""
    end = time.monotonic() + MAX_DURATION
    if deadline is not None:
        end = min(deadline, end)
    try:
        if (type(port) is not int or not 1 <= port <= 65535 or not isinstance(expected_ip, str)
                or not tls_context.check_hostname or tls_context.verify_mode != ssl.CERT_REQUIRED):
            raise ProbeUnavailable
        expected = ipaddress.IPv4Address(expected_ip)
        if not expected.is_global or expected.is_multicast:
            raise ProbeUnavailable
        for observe, budget in ((_primary, PRIMARY_BUDGET), (_backup, BACKUP_BUDGET)):
            until = min(end, time.monotonic() + budget)
            _remaining(until, still_valid)
            try:
                resolvers = observe(port, tls_context, expected, until, still_valid)
                _remaining(until, still_valid)
                return {"status": "verified", "resolvers": resolvers, "checked_at": time.time()}
            except OBSERVATION_ERRORS:
                continue
    except ProbeExitMismatch:
        return {"status": "exit_mismatch"} if still_valid() else {"status": "unavailable"}
    except OBSERVATION_ERRORS:
        pass
    return {"status": "unavailable"}


def main():
    global _proxy_auth
    try:
        data = sys.stdin.buffer.read(1025)
        if len(data) > 1024:
            raise ValueError
        request = json.loads(data)
        credential = request["probeKey"]
        if not isinstance(credential, str) or str(uuid.UUID(credential)).upper() != credential:
            raise ValueError
        _proxy_auth = b"Proxy-Authorization: Basic " + base64.b64encode(("probe:" + credential).encode("ascii")) + b"\r\n"
        result = measure(request["port"], ssl.create_default_context(), request["expectedIPv4"])
    except (KeyError, AttributeError, ValueError, TypeError, OSError):
        result = {"status": "unavailable"}
    print(json.dumps(result, ensure_ascii=True))


if __name__ == "__main__":
    main()
