"""The DNS display samples only the selected proxy and trusts only fresh observations."""

import importlib.util
import json
from pathlib import Path
import socket
import ssl
import threading
import unittest
from unittest.mock import MagicMock, call, patch


SOURCE = Path(__file__).resolve().parents[1] / "src" / "dns_probe.py"
spec = importlib.util.spec_from_file_location("route_dns_test", SOURCE)
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)

EGRESS = "9.9.9.9"  # Public-address fixture for the mocked observation service.
FIXTURE_ID = "23abcde456"
PORT = 19198


def hostname(family_and_index):
    return f"{FIXTURE_ID}-{family_and_index}.t.dnsleak.dev"


def challenge():
    return {
        "client": {"ip": EGRESS},
        "testId": FIXTURE_ID,
        "hostnames": [hostname(suffix) for suffix in ("a01", "q01", "a02", "a03", "a04")],
    }


def observed():
    return {
        "client": {"ip": EGRESS},
        "lookups": 3,
        "resolvers": [
            {"ip": "1.1.1.1", "operator": "Cloudflare", "countryCode": "ID", "role": "resolver", "raw": "unused"},
            {"ip": "8.8.8.8", "operator": "Google", "countryCode": "US", "role": "observer"},
            {"ip": "1.1.1.1", "role": "resolver"},
            {"ip": "2606:4700:4700::1111", "country": "Japan", "role": "resolver"},
        ],
        "verdict": {"status": "inconclusive", "detail": "not a local policy result"},
    }


class DNSProbeTests(unittest.TestCase):
    def setUp(self):
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        # No fixture may accidentally touch an installed proxy or a real provider.
        self.fetch = self.enterContext(patch.object(probe, "_fetch", side_effect=ConnectionError))

    def run_measurement(self, start, end, **kwargs):
        with patch.object(probe, "_api", side_effect=[start, end]), patch.object(probe, "_trigger"):
            return probe.measure(PORT, self.tls, EGRESS, **kwargs)

    def test_emits_only_measured_resolvers_and_uses_three_exact_a_names(self):
        with patch.object(probe, "_api", side_effect=[challenge(), observed()]) as api, \
             patch.object(probe, "_trigger") as trigger, patch.object(probe.time, "time", return_value=500):
            result = probe.measure(PORT, self.tls, EGRESS)
        self.assertEqual(result, {
            "status": "verified", "checked_at": 500, "resolvers": [
                {"ip": "1.1.1.1", "operator": "Cloudflare", "country": "ID"},
                {"ip": "2606:4700:4700::1111", "country": "Japan"},
            ],
        })
        self.assertCountEqual([item.args[2] for item in trigger.call_args_list],
                         [hostname("a01"), hostname("a02"), hostname("a03")])
        self.assertEqual([item.args[2] for item in api.call_args_list],
                         ["/api/new", f"/api/result/{FIXTURE_ID}"])

    def test_challenge_names_share_proxy_and_deadline_and_run_concurrently(self):
        started = threading.Barrier(3, timeout=2)
        contexts = []
        def trigger(port, tls, host, deadline, still_valid):
            contexts.append((port, tls, deadline))
            started.wait()
            self.assertTrue(still_valid())
        with patch.object(probe, "_api", side_effect=[challenge(), observed()]), \
             patch.object(probe, "_trigger", side_effect=trigger):
            self.assertEqual(probe.measure(PORT, self.tls, EGRESS)["status"], "verified")
        self.assertEqual(len(contexts), 3)
        self.assertEqual(set(contexts), {(PORT, self.tls, contexts[0][2])})

    def test_never_uses_a_name_for_another_token_or_domain(self):
        for injected in ("23different-a01.t.dnsleak.dev", hostname("a01") + ".example.org",
                         f"{hostname('a01')}\r\nExtra: bad"):
            with self.subTest(injected=injected):
                start = challenge()
                start["hostnames"].append(injected)
                with patch.object(probe, "_api", return_value=start), patch.object(probe, "_trigger") as trigger:
                    self.assertEqual(probe.measure(PORT, self.tls, EGRESS), {"status": "unavailable"})
                trigger.assert_not_called()

    def test_rejects_mismatched_or_missing_client_ip(self):
        for client in ({}, {"ip": "invalid"}, None):
            with self.subTest(client=client):
                result = observed()
                result["client"] = client
                self.assertEqual(self.run_measurement(challenge(), result), {"status": "unavailable"})

    def test_reports_definite_exit_mismatch_separately_from_missing_data(self):
        for address in ("8.8.8.8", "2606:4700:4700::1111"):
            mismatch = {"ip": address}
            with self.subTest(address=address):
                self.assertEqual(self.run_measurement({**challenge(), "client": mismatch}, observed()),
                                 {"status": "exit_mismatch"})
                self.assertEqual(self.run_measurement(challenge(), {**observed(), "client": mismatch}),
                                 {"status": "exit_mismatch"})

    def test_no_actual_resolver_or_invalid_address_is_unavailable(self):
        for rows in ([], [{"ip": "1.1.1.1", "role": "observer"}],
                     [{"ip": "127.0.0.1", "role": "resolver"}], [{"ip": 16843009, "role": "resolver"}],
                     [{"ip": "invalid", "role": "resolver"}]):
            with self.subTest(rows=rows):
                result = {**observed(), "resolvers": rows}
                self.assertEqual(self.run_measurement(challenge(), result), {"status": "unavailable"})

    def test_empty_result_is_retried_once(self):
        empty = {**observed(), "lookups": 0, "resolvers": []}
        with patch.object(probe, "_api", side_effect=[challenge(), empty, observed()]) as api, \
             patch.object(probe, "_trigger"), patch.object(probe.time, "sleep"):
            self.assertEqual(probe.measure(PORT, self.tls, EGRESS)["status"], "verified")
        self.assertEqual(api.call_count, 3)

    def test_bounds_number_of_reported_addresses(self):
        result = {**observed(), "resolvers": [
            {"ip": f"8.8.4.{index}", "role": "resolver"} for index in range(1, 13)
        ]}
        self.assertEqual(len(self.run_measurement(challenge(), result)["resolvers"]), 8)

    def test_no_result_survives_route_change(self):
        valid = True

        def request(port, tls, path, deadline, still_valid):
            nonlocal valid
            if path == "/api/new":
                return challenge()
            valid = False
            return observed()

        with patch.object(probe, "_api", side_effect=request), patch.object(probe, "_trigger"):
            self.assertEqual(probe.measure(PORT, self.tls, EGRESS, still_valid=lambda: valid),
                             {"status": "unavailable"})

    def test_unverified_tls_and_proxy_failure_are_unavailable(self):
        unsafe = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        unsafe.check_hostname = False
        unsafe.verify_mode = ssl.CERT_NONE
        with patch.object(probe, "_api", side_effect=ConnectionError) as api:
            self.assertEqual(probe.measure(PORT, unsafe, EGRESS), {"status": "unavailable"})
            api.assert_not_called()
            self.assertEqual(probe.measure(PORT, self.tls, EGRESS), {"status": "unavailable"})
            api.assert_called_once()

    def test_backup_requires_fresh_challenge_its_registered_source_and_dns_sample(self):
        assigned = "208516"
        payload = [{"type": "dns", "ip": "8.8.8.8", "country_name": "US"},
                   {"type": "ip", "ip": EGRESS}]
        self.fetch.side_effect = [assigned.encode(), b"", json.dumps(payload).encode()]
        with patch.object(probe, "_api", side_effect=TimeoutError), patch.object(probe, "_trigger") as trigger:
            with self.assertLogs(level="INFO") as log:
                result = probe.measure(PORT, self.tls, EGRESS)
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["resolvers"], [{"ip": "8.8.8.8", "country": "US"}])
        self.assertCountEqual([c.args[2] for c in trigger.call_args_list],
                              [f"{i}.{assigned}.bash.ws" for i in (1, 2, 3)])
        calls = self.fetch.call_args_list
        self.assertEqual([c.args[2:4] for c in calls], [
            ("bash.ws", "/id"), ("ipv4.bash.ws", "/myip/test/208516"),
            ("bash.ws", "/dnsleak/test/208516?json=2")])
        self.assertTrue(all(c.args[:2] == (PORT, self.tls) for c in calls + trigger.call_args_list))
        self.assertNotIn(assigned, " ".join(log.output))
        self.assertNotIn(EGRESS, " ".join(log.output))
        self.assertTrue(any("stage=challenge" in item and "TimeoutError" in item for item in log.output))

    def test_backup_rejects_missing_evidence_or_conflicting_ip_in_any_order(self):
        client = {"type": "ip", "ip": EGRESS}
        resolver = {"type": "dns", "ip": "8.8.8.8"}
        other = {"type": "ip", "ip": "8.8.4.4"}
        for rows, status in [([client], "unavailable"), ([resolver], "unavailable"),
                            ([client, resolver, other], "exit_mismatch"),
                            ([{"type": "ip"}, other, resolver], "exit_mismatch"),
                            ([client, resolver, {"type": "error"}], "unavailable")]:
            with self.subTest(rows=rows), patch.object(probe, "_api", side_effect=TimeoutError), \
                 patch.object(probe, "_trigger"), patch.object(probe.time, "sleep"):
                reply = json.dumps(rows).encode()
                self.fetch.side_effect = [b"654321", b"", reply, reply]
                self.assertEqual(probe.measure(PORT, self.tls, EGRESS)["status"], status)

    def test_primary_wrong_exit_never_tries_fallback_even_with_malformed_challenge(self):
        with patch.object(probe, "_api", return_value={"client": {"ip": "8.8.4.4"}}):
            self.assertEqual(probe.measure(PORT, self.tls, EGRESS), {"status": "exit_mismatch"})
        self.fetch.assert_not_called()

    def test_backup_cannot_start_after_deadline_or_cancel(self):
        for cancel in (False, True):
            now, valid = 1.0, True
            def timeout(*args):
                nonlocal now, valid
                if cancel:
                    valid = False
                else:
                    now = 5.1
                raise TimeoutError
            with self.subTest(cancel=cancel), patch.object(probe.time, "monotonic", side_effect=lambda: now), \
                 patch.object(probe, "_api", side_effect=timeout):
                self.assertEqual(probe.measure(PORT, self.tls, EGRESS, deadline=5,
                                 still_valid=lambda: valid), {"status": "unavailable"})
                self.fetch.assert_not_called()

    def test_backup_rejects_id_outside_one_dns_label(self):
        for token in (b"", b"foo.example.org", b"test/payload", b"bad#id", b"X" * 64):
            with self.subTest(token=token), patch.object(probe, "_api", side_effect=TimeoutError), \
                 patch.object(probe, "_trigger") as trigger:
                self.fetch.reset_mock()
                self.fetch.side_effect = [token]
                self.assertEqual(probe.measure(PORT, self.tls, EGRESS), {"status": "unavailable"})
                self.fetch.assert_called_once()
                trigger.assert_not_called()

    def test_connect_only_opens_numeric_loopback_and_sends_no_credentials(self):
        stream = MagicMock()
        stream.recv.side_effect = [b"HTTP/1.1 200 Connection established\r\n", b"\r\n"]
        factory = MagicMock()
        factory.return_value.__enter__.return_value = stream
        with patch.object(probe.socket, "socket", factory):
            with probe._tunnel(PORT, probe.API_HOST, probe.time.monotonic() + 3, lambda: True) as result:
                self.assertIs(result, stream)
        factory.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM)
        stream.connect.assert_called_once_with(("127.0.0.1", PORT))
        self.assertEqual(stream.sendall.call_args,
                         call(b"CONNECT dnsleak.dev:443 HTTP/1.1\r\nHost: dnsleak.dev:443\r\n\r\n"))

    def test_failed_probe_connect_can_still_have_triggered_dns(self):
        with patch.object(probe, "_tunnel", side_effect=probe.ProbeUnavailable):
            probe._trigger(PORT, self.tls, hostname("a01"), probe.time.monotonic() + 3, lambda: True)


if __name__ == "__main__":
    unittest.main()
