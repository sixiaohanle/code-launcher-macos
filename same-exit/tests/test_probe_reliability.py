import importlib.util
import io
import json
from pathlib import Path
import ssl
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError


SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))


def source_module(name, filename):
    spec = importlib.util.spec_from_file_location(name, SRC / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


guard = source_module("probe_reliability_guard", "ccg_guard.py")
gate = source_module("probe_reliability_gate", "ccg_gate.py")


class LiveBindingTests(unittest.TestCase):
    def setUp(self):
        self.state = {"upstream_port": 19198, "expected_node": "美国住宅-Hysteria2",
                      "controller": {"kind": "unix", "path": "unused.sock"}}
        self.socket = Mock()
        self.socket.getsockname.return_value = ("127.0.0.1", 54321)
        header = b"HTTP/1.1 200 Connection established\r\n\r\n"
        self.socket.recv.side_effect = [bytes([char]) for char in header]
        self.record = {"metadata": {"sourcePort": 54321, "inboundPort": 19198,
                                   "inboundName": "claude-residential-only",
                                   "specialProxy": self.state["expected_node"]},
                       "chains": [self.state["expected_node"]]}
        self.tls = Mock()
        self.tls.wrap_socket.return_value = self.socket

    def check(self, snapshots):
        with patch.object(guard.socket, "create_connection", return_value=self.socket), \
             patch.object(guard, "TLS_CONTEXT", self.tls), \
             patch.object(guard, "controller_get", side_effect=snapshots) as controller, \
             patch.object(guard.time, "sleep") as sleep:
            return guard.check_live_binding(self.state), controller.call_count, sleep.call_count

    def test_metadata_can_appear_after_first_snapshot(self):
        result, calls, sleeps = self.check([{"connections": []}, {"connections": [self.record]}])
        self.assertTrue(result)
        self.assertEqual((calls, sleeps), (2, 1))
        self.socket.close.assert_called_once()

    def test_controller_read_can_recover_without_changing_probe_socket(self):
        result, calls, sleeps = self.check([None, {"connections": [self.record]}])
        self.assertTrue(result)
        self.assertEqual((calls, sleeps), (2, 1))
        self.tls.wrap_socket.assert_called_once()

    def test_missing_metadata_is_bounded_and_fails_closed(self):
        result, calls, sleeps = self.check([None, None, None])
        self.assertFalse(result)
        self.assertEqual((calls, sleeps), (3, 2))

    def test_dedicated_tls_timeout_can_recover_on_same_listener(self):
        self.state["same_exit_failover"] = True
        self.record["metadata"]["remoteDestination"] = guard.DEDICATED_SERVER_IP
        header = b"HTTP/1.1 200 OK\r\n\r\n"
        self.socket.recv.side_effect = [bytes([c]) for c in header * 2]
        self.tls.wrap_socket.side_effect = [TimeoutError(), self.socket]
        ok, _, _ = self.check([{"connections": [self.record]}])
        self.assertTrue(ok)
        hosts = [c.kwargs["server_hostname"] for c in self.tls.wrap_socket.call_args_list]
        self.assertEqual(hosts, ["www.cloudflare.com", "1.1.1.1"])

    def test_dedicated_tls_certificate_error_is_final(self):
        self.state["same_exit_failover"] = True
        self.tls.wrap_socket.side_effect = ssl.SSLCertVerificationError()
        ok, calls, _ = self.check([])
        self.assertFalse(ok)
        self.assertEqual(calls, 0)
        self.tls.wrap_socket.assert_called_once()

    def test_wrong_route_is_rejected_without_retry(self):
        self.record["chains"] = ["DIRECT"]
        result, calls, sleeps = self.check([{"connections": [self.record]}])
        self.assertFalse(result)
        self.assertEqual((calls, sleeps), (1, 0))

    def test_jakarta_route_rejects_a_different_remote_address(self):
        self.state.update(same_exit_failover=True)
        self.record["metadata"]["remoteDestination"] = "192.0.2.1"
        result, calls, sleeps = self.check([{"connections": [self.record]}])
        self.assertFalse(result)
        self.assertEqual((calls, sleeps), (1, 0))

    def test_unexpected_snapshot_error_is_not_retried_or_logged_verbatim(self):
        with patch("sys.stderr", new_callable=io.StringIO) as diagnostic:
            result, calls, sleeps = self.check([RuntimeError("secret request content")])
        self.assertFalse(result)
        self.assertEqual((calls, sleeps), (1, 0))
        self.assertIn("RuntimeError", diagnostic.getvalue())
        self.assertNotIn("secret request content", diagnostic.getvalue())

class DedicatedConfigTests(unittest.TestCase):
    def setUp(self):
        state = {"same_exit_failover": True, "expected_ip": guard.FIXED_IP, "expected_region": guard.DEDICATED_EXIT_REGION,
                 "family": "clash-mihomo", "deployment": guard.ISOLATED,
                 "probe_state": "/tmp/probe-state", "controller": {"kind": "unix", "path": "/tmp/test.sock"}}
        self.state = guard.state_for_route(state, "reality")
        routes = guard.DEDICATED_ROUTES.values()
        self.config = {
            "mixed-port": 0, "allow-lan": False, "bind-address": "127.0.0.1",
            "mode": "rule", "log-level": "warning", "ipv6": False, "interface-name": "en1",
            "tun": {"enable": False}, "external-controller-unix": "/tmp/test.sock", "profile": {},
            "proxies": [
                {"name": route.node, "server": guard.DEDICATED_SERVER_IP, "type": route.transport,
                 "port": route.server_port, "skip-cert-verify": False} for route in routes
            ],
            "listeners": [
                {"name": route.listener, "type": "http", "listen": "127.0.0.1",
                 "port": route.port, "udp": False, "proxy": route.node} for route in routes
            ],
            "rules": ["MATCH,REJECT"],
        }
        hy2, reality, tls = self.config["proxies"]
        hy2["sni"] = guard.DEDICATED_SERVER_IP
        reality.update(tls=True, **{"reality-opts": {"public-key": "test"}})
        tls.update(tls=True, servername=guard.DEDICATED_SERVER_IP)

    def test_three_pinned_listeners_are_valid(self):
        self.assertTrue(guard.valid_dedicated_config(self.state, self.config))
        self.assertEqual(self.state["probe_state"], "/tmp/probe-state.reality")

    def test_public_ca_protocols_require_the_exact_ip_certificate_identity(self):
        self.config["proxies"][0]["sni"] = "other.example"
        self.assertFalse(guard.valid_dedicated_config(self.state, self.config))
        self.config["proxies"][0]["sni"] = guard.DEDICATED_SERVER_IP
        self.config["proxies"][-1]["skip-cert-verify"] = True
        self.assertFalse(guard.valid_dedicated_config(self.state, self.config))

    def test_standby_address_cannot_differ_from_primary(self):
        self.config["proxies"][-1]["server"] = "192.0.2.1"
        self.assertFalse(guard.valid_dedicated_config(self.state, self.config))

    def test_standby_listener_cannot_point_to_direct(self):
        self.config["listeners"][-1]["proxy"] = "DIRECT"
        self.assertFalse(guard.valid_dedicated_config(self.state, self.config))

    def test_dedicated_verification_never_uses_an_http_controller(self):
        self.state["controller"]["kind"] = "http"
        self.assertFalse(guard.valid_dedicated_config(self.state, self.config))

    def test_session_control_and_three_protocol_validation_are_both_required(self):
        import hashlib
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            self.state["config_path"] = str(config)
            self.state["session_control"] = {"enabled": True, "permit_path": "unused"}
            def check():
                config.write_text(json.dumps(self.config))
                self.state["config_sha256"] = hashlib.sha256(config.read_bytes()).hexdigest()
                def controller(_controller, path):
                    if path == "/configs":
                        return {"mode": "rule", "ipv6": False, "allow-lan": False, "tun": {"enable": False}}
                    return {"proxies": {self.state["expected_node"]: {"type": "Vless"}}}
                with patch.object(guard, "check_session_permission", return_value=None), \
                     patch.object(guard, "dedicated_listener_error", return_value=None), \
                     patch.object(guard, "controller_get", side_effect=controller):
                    return guard.check_fast(self.state)
            self.assertIsNone(check())
            self.config["proxies"][-1]["server"] = "192.0.2.1"
            self.assertIn("主备线路配置不符", check())
            self.config["proxies"][-1]["server"] = guard.DEDICATED_SERVER_IP
            with patch.object(guard, "check_session_permission", return_value="expired session"):
                self.assertEqual(guard.check_fast(self.state), "expired session")

    def test_local_timeout_retries_the_same_loopback_port(self):
        def connect(_address, *, timeout):
            if timeout == 0.35:
                raise TimeoutError()
            return socket_fixture

        with tempfile.TemporaryFile() as socket_fixture, \
             patch.object(guard.socket, "create_connection", side_effect=connect) as mock:
            self.assertIsNone(guard.dedicated_listener_error(19198))
            self.assertEqual([call.args[0] for call in mock.call_args_list],
                             [("127.0.0.1", 19198), ("127.0.0.1", 19198)])

    def test_persistent_local_errors_remain_blocked_and_distinguished(self):
        for failure, message in ((TimeoutError(), "超时"), (ConnectionRefusedError(), "拒绝连接")):
            with self.subTest(message=message), \
                 patch.object(guard.socket, "create_connection", side_effect=failure) as mock:
                self.assertIn(message, guard.dedicated_listener_error(19198))
                self.assertEqual(mock.call_count, 2)

    def test_all_protocols_must_bind_the_physical_interface(self):
        self.config["interface-name"] = "utun8"
        self.assertFalse(guard.valid_dedicated_config(self.state, self.config))
        self.config["interface-name"] = "en1"
        self.config["proxies"][-1]["interface-name"] = "utun8"
        self.assertFalse(guard.valid_dedicated_config(self.state, self.config))

    def test_required_proxy_ignores_no_proxy_exceptions(self):
        request = guard.urllib.request.Request("https://www.cloudflare.com/cdn-cgi/trace")
        handler = guard.RequiredProxy({"https": "http://127.0.0.1:19201"})
        with patch.object(guard.urllib.request, "proxy_bypass", return_value=True) as bypass:
            handler.https_open(request)
        bypass.assert_not_called()
        self.assertEqual(request.host, "127.0.0.1:19201")
        self.assertEqual(request._tunnel_host, "www.cloudflare.com")


class FullProbeTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.cache = Path(self.directory.name) / "proof"
        self.state = {"deployment": "isolated-http-no-system-tun-change",
                      "expected_node": "美国住宅-Hysteria2", "expected_region": "US",
                      "expected_ip": "192.0.2.10", "upstream_port": 19198,
                      "probe_state": str(self.cache)}
        self.trace = "ip=192.0.2.10\nloc=US\n"
        self.opener = Mock()
        self.opener.open.side_effect = [HTTPError("unused", 404, "missing", {}, None)]

    def fetch(self, _url, _proxy, destination):
        destination.write_text(self.trace)
        return True

    def check(self):
        with patch.object(guard, "check_fast", return_value=None) as fast, \
             patch.object(guard, "check_live_binding", return_value=True), \
             patch.object(guard, "fetch_trace", side_effect=self.fetch) as trace, \
             patch.object(guard.urllib.request, "build_opener", return_value=self.opener):
            result = guard.check_full(self.state, use_cache=False, require_anthropic=True)
            return result, fast, trace

    def test_first_trace_uses_connection_verifier_host(self):
        (error, _), _, trace = self.check()
        self.assertIsNone(error)
        self.assertEqual(trace.call_args.args[0], "https://www.cloudflare.com/cdn-cgi/trace")

    def test_api_timeout_gets_one_bounded_fresh_retry(self):
        self.opener.open.side_effect = [TimeoutError(), HTTPError("unused", 404, "missing", {}, None)]
        (error, info), fast, _ = self.check()
        self.assertIsNone(error)
        self.assertEqual(info["http"], "404")
        self.assertEqual([call.kwargs["timeout"] for call in self.opener.open.call_args_list], [6, 3])
        self.assertEqual(fast.call_count, 3)

    def test_two_api_timeouts_fail_without_publishing_new_proof(self):
        self.opener.open.side_effect = [TimeoutError(), TimeoutError()]
        (error, _), _, _ = self.check()
        self.assertIn("HTTP 000", error)
        self.assertFalse(self.cache.exists())
        self.assertEqual(self.opener.open.call_count, 2)

    def test_certificate_failure_is_not_retried(self):
        self.opener.open.side_effect = [ssl.SSLCertVerificationError("secret certificate details")]
        (error, _), _, _ = self.check()
        self.assertIsNotNone(error)
        self.assertEqual(self.opener.open.call_count, 1)
        self.assertFalse(self.cache.exists())

    def test_unexpected_api_exception_is_not_retried(self):
        self.opener.open.side_effect = [RuntimeError("secret request")]
        (error, _), _, _ = self.check()
        self.assertIsNotNone(error)
        self.assertEqual(self.opener.open.call_count, 1)

    def test_wrong_exit_does_not_retry_or_reuse_prior_cache(self):
        self.trace = "ip=203.0.113.234\nloc=US\n"
        self.cache.write_text("1000|192.0.2.10|US|404")
        (error, _), _, trace = self.check()
        self.assertIn("出口 IP", error)
        self.assertEqual(trace.call_count, 1)
        self.opener.open.assert_not_called()
        self.assertFalse(self.cache.exists())

    def test_wrong_region_does_not_retry(self):
        self.trace = "ip=192.0.2.10\nloc=CN\n"
        (error, _), _, trace = self.check()
        self.assertIn("选定地区", error)
        self.assertEqual(trace.call_count, 1)
        self.opener.open.assert_not_called()

    def test_renewal_requires_fresh_exit_and_binding_but_not_a_service_response(self):
        self.state.update(same_exit_failover=True, expected_ip=guard.FIXED_IP,
                          expected_region=guard.FIXED_REGION)
        self.trace = f"ip={guard.FIXED_IP}\nloc={guard.FIXED_REGION}\n"
        with patch.object(guard, "check_fast", return_value=None), \
             patch.object(guard, "check_live_binding", return_value=True) as binding, \
             patch.object(guard, "fetch_trace", side_effect=self.fetch) as trace, \
             patch.object(guard, "check_anthropic") as api:
            (error, info) = guard.check_full(self.state, exit_only=True)
            self.assertIsNone(error)
            self.assertEqual(info["ip"], guard.FIXED_IP)
            self.trace = "ip=203.0.113.234\nloc=TW\n"
            (error, _) = guard.check_full(self.state, exit_only=True)
            self.assertIn("实际出口 IP", error)
            self.assertEqual(binding.call_count, 2)
            self.assertEqual(trace.call_count, 2)
            api.assert_not_called()

    def test_cache_timestamp_is_validation_completion_and_write_is_atomic(self):
        with patch.object(guard.time, "time", side_effect=[1000, 1015]):
            (error, _), _, _ = self.check()
        self.assertIsNone(error)
        self.assertEqual(self.cache.read_text(), "1015|192.0.2.10|US|404")
        self.assertEqual(list(Path(self.directory.name).glob(".probe-*")), [])

    def test_policy_change_during_api_retry_stops_further_requests(self):
        self.opener.open.side_effect = [TimeoutError()]
        with patch.object(guard, "check_fast", side_effect=[None, "Policy changed"]), \
             patch.object(guard, "check_live_binding", return_value=True), \
             patch.object(guard, "fetch_trace", side_effect=self.fetch), \
             patch.object(guard.urllib.request, "build_opener", return_value=self.opener):
            error, _ = guard.check_full(self.state, use_cache=False, require_anthropic=True)
        self.assertEqual(error, "Policy changed")
        self.assertEqual(self.opener.open.call_count, 1)
        self.assertFalse(self.cache.exists())


class GateFreshnessTests(unittest.TestCase):
    def setUp(self):
        gate.safe_event.clear()
        gate.proof_valid_until = 0.0
        self.close = patch.object(gate, "close_all_active").start()
        self.clock = patch.object(gate.time, "monotonic", return_value=1000).start()
        self.addCleanup(patch.stopall)
        self.addCleanup(gate.safe_event.clear)

    def test_fast_pass_never_opens_without_first_strict_proof(self):
        gate.apply_fast_probe(True, "")
        self.assertFalse(gate.safe_event.is_set())

    def test_strict_failure_blocks_immediately_without_a_grace_window(self):
        gate.proof_valid_until = 1030
        gate.safe_event.set()
        gate.apply_strict_probe(False, "TimeoutExpired")
        self.assertFalse(gate.safe_event.is_set())
        self.assertEqual(gate.proof_valid_until, 0)
        self.close.assert_called_once()

    def test_late_fast_pass_cannot_reopen_after_strict_failure(self):
        gate.proof_valid_until = 1030
        gate.safe_event.set()
        gate.apply_strict_probe(False, "TimeoutExpired")
        gate.apply_fast_probe(True, "")
        self.assertFalse(gate.safe_event.is_set())

    def test_new_strict_proof_also_requires_fast_policy_pass(self):
        gate.apply_strict_probe(True, "")
        self.assertFalse(gate.safe_event.is_set())
        gate.apply_fast_probe(True, "")
        self.assertTrue(gate.safe_event.is_set())

    def test_proof_expiry_still_closes_existing_connections(self):
        gate.apply_strict_probe(True, "")
        gate.apply_fast_probe(True, "")
        self.clock.return_value = 1030
        gate.apply_fast_probe(True, "")
        self.assertFalse(gate.safe_event.is_set())
        self.close.assert_called_once()

    def test_failed_probe_rechecks_after_two_seconds_while_closed(self):
        with patch.object(gate, "stop_event") as stop, \
             patch.object(gate, "run_guard", return_value=(False, "TimeoutExpired")):
            stop.is_set.side_effect = [False, True]
            gate.strict_probe_loop()
            stop.wait.assert_called_once_with(2)
            self.assertFalse(gate.safe_event.is_set())

    def test_diagnostics_do_not_replace_guard_failure_reason(self):
        output = 'PROBE_DIAG {"stage":"anthropic","outcome":"TimeoutError"}\nPolicy changed\n'
        with patch.object(gate.subprocess, "run", return_value=Mock(returncode=1, stdout=output)):
            self.assertEqual(gate.run_guard("--probe", 25), (False, "Policy changed"))


if __name__ == "__main__":
    unittest.main()
