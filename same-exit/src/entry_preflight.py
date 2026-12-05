"""Anonymous network checks through the fixed local gate; never reads login data."""
from __future__ import annotations
from concurrent.futures import ThreadPoolExecutor
import http.client
import ipaddress
import json
import os
from pathlib import Path
import ssl
from threading import Lock
import time
import uuid
from session_policy import ASSET_PROBE_HOST, FIXED_IP, FIXED_REGION, fixed_destination

ASSET_PROBE_PATH = "/claude-ai/v2/ping.txt"


class PreflightError(RuntimeError):
    def __init__(self, report):
        super().__init__(report["message"])
        self.report = report


class _ProbeFailure(RuntimeError):
    pass


def save_report(path, report):
    temporary = path.with_name(".preflight-" + uuid.uuid4().hex)
    try:
        with open(temporary, "x", opener=lambda p, flags: os.open(p, flags, 0o600)) as output:
            json.dump(report, output, ensure_ascii=False)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def load_report(path):
    try:
        if path.stat().st_size > 8192: return {}
        value = json.loads(path.read_text())
        return value if isinstance(value, dict) and value.get("version") == 1 else {}
    except (OSError, ValueError):
        return {}


def gate_request(host, path, context, probe_token=None):
    # Connect only to the numeric loopback address. CONNECT carries the hostname
    # to the proxy; no local DNS resolution, ambient proxy or NO_PROXY fallback.
    connection = http.client.HTTPSConnection("127.0.0.1", 19199, timeout=10, context=context)
    headers = {"Proxy-Authorization": "ClaudeEntryProbe " + probe_token} if probe_token else {}
    connection.set_tunnel(host, 443, headers=headers)
    try:
        connection.request("GET", path, headers={"User-Agent": "ClaudeEntry-NetworkCheck/1.1", "Connection": "close"})
        response = connection.getresponse()
        # Do not persist headers (Set-Cookie) or follow redirects to other hosts.
        challenge = response.getheader("cf-mitigated", "") == "challenge"
        body = response.read(8192).decode("utf-8", "replace") if path.endswith("/trace") else ""
        return response.status, challenge, body
    finally:
        connection.close()


def current_exit(state, ready, *, now=None):
    """Only show recent measurements while the live gate still permits traffic."""
    if not ready: return {}
    try:
        path = Path(state["probe_state"])
        if path.stat().st_size > 1024: return {}
        parts = path.read_text().strip().split("|")
        timestamp = int(parts[0])
        ip = str(ipaddress.IPv4Address(parts[1]))
        age = (time.time() if now is None else now) - timestamp
        if not 0 <= age <= 30 or ip != state["expected_ip"] or parts[2] != state["expected_region"]:
            return {}
        return {"ip": ip, "region": parts[2], "checked_at": timestamp}
    except (OSError, ValueError, KeyError, IndexError):
        return {}


def check(state, *, full_check, request, still_safe, publish=lambda report: None,
          parallel_services=False, verified_services=None):
    report = {"version": 1, "status": "checking", "ip": "", "region": "", "login": "unchecked",
              "checked_at": time.time(), "message": "正在检查固定出口、静态资源和登录连接。"}

    def failed(message):
        report.update(status="failed", message=message, checked_at=time.time())
        publish(dict(report))
        raise PreflightError(dict(report))

    retry_available = True
    retry_lock = Lock()

    def probe(host, path, error_message):
        nonlocal retry_available
        started = time.monotonic()
        try:
            try:
                return request(host, path)
            except (TimeoutError, ConnectionError, ssl.SSLEOFError, http.client.IncompleteRead):
                # All probes share one retry, even if two initial requests fail at once.
                with retry_lock:
                    if not retry_available:
                        raise
                    retry_available = False
                if not still_safe():
                    raise
            return request(host, path)
        except (OSError, http.client.HTTPException) as error:
            raise _ProbeFailure(error_message) from error
        finally:
            stage = {ASSET_PROBE_HOST: "assets", "claude.ai": "login", "www.cloudflare.com": "gate_exit"}[host]
            with retry_lock:
                report.setdefault("timings_ms", {})[stage] = round((time.monotonic() - started) * 1000)

    def probe_asset():
        return probe(ASSET_PROBE_HOST, ASSET_PROBE_PATH,
                     "Claude 静态资源连接超时或失败，已阻止进入。")

    def probe_login():
        return probe("claude.ai", "/login", "Claude 登录连接超时或失败，已阻止进入。")

    def asset_ok(status, challenge):
        return isinstance(status, int) and 200 <= status < 300 and not challenge

    def login_status(status, challenge):
        if not isinstance(status, int):
            return None
        if 200 <= status < 300 and not challenge:
            return "reachable"
        if status == 403 and challenge:
            # A reachable browser challenge does not authenticate an account.
            return "browser_verification"
        return None

    def record_asset(result):
        status, challenge, _ = result
        report["asset_http"] = status
        if not asset_ok(status, challenge):
            failed(f"Claude 静态资源检查未通过（HTTP {status}），已阻止进入。")

    def record_login(result):
        status, challenge, _ = result
        report["login_http"] = status
        login = login_status(status, challenge)
        if login is None:
            failed(f"Claude 登录连接检查未通过（HTTP {status}），已阻止进入。")
        report["login"] = login

    def reuse_verified_services():
        if not isinstance(verified_services, dict):
            return False
        asset = verified_services.get("asset_http")
        status = verified_services.get("login_http")
        login = verified_services.get("login")
        expected_login = login_status(status, login == "browser_verification")
        if not asset_ok(asset, False) or expected_login is None or login != expected_login:
            return False
        report.update(asset_http=asset, login_http=status, login=login)
        return True

    report["check_id"] = uuid.uuid4().hex
    publish(dict(report))
    try:
        if not fixed_destination(state): failed(f"指定出口配置发生变化，必须为 {FIXED_IP} · {FIXED_REGION}，已阻止进入。")
        started = time.monotonic()
        try:
            error, info = full_check(state, use_cache=False, require_anthropic=True)
        finally:
            report["timings_ms"] = {"upstream": round((time.monotonic() - started) * 1000)}
        if error: failed(error)
        report.update(ip=info.get("ip", ""), region=info.get("region", ""))
        if report["ip"] != FIXED_IP or report["region"] != FIXED_REGION:
            failed("出口 IP 或地区与指定节点不符，已阻止进入。")
        # Verify the path used by Claude, not just the upstream verifier's port.
        status, _, trace = probe(
            "www.cloudflare.com", "/cdn-cgi/trace", "专用出口测量连接失败，已阻止进入。"
        )
        values = dict(line.split("=", 1) for line in trace.splitlines() if "=" in line)
        report["upstream_ip"] = report["ip"]
        report.update(ip=values.get("ip", ""), region=values.get("loc", ""))
        if status != 200 or report["ip"] != FIXED_IP or report["region"] != FIXED_REGION:
            failed("专用通道的实际出口未通过核对，已阻止进入。")
        publish(dict(report))
        if not reuse_verified_services():
            if parallel_services:
                with ThreadPoolExecutor(max_workers=2) as pool:
                    asset_job = pool.submit(probe_asset)
                    login_job = pool.submit(probe_login)
                    record_asset(asset_job.result())
                    record_login(login_job.result())
            else:
                record_asset(probe_asset())
                record_login(probe_login())
        if not still_safe(): failed("检查期间通道已断开，已阻止进入；请稍后重试。")
    except PreflightError:
        raise
    except _ProbeFailure as error:
        failed(str(error))
    except Exception:
        failed("网络检查超时或连接失败，已阻止进入；请稍后重试。")
    report.update(status="passed", checked_at=time.time(), message="网络检查通过")
    publish(dict(report))
    return report
