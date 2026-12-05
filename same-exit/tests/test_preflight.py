import importlib.util
import json
import os
from pathlib import Path
import ssl
import sys
import tempfile
from threading import Barrier, Lock
import unittest
from unittest.mock import Mock, patch

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))
import entry_preflight as pre


class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.state = self_state()
        self.full = Mock(return_value=(None, {"ip": pre.FIXED_IP, "region": pre.FIXED_REGION}))
        self.trace = (200, False, f"ip={pre.FIXED_IP}\nloc={pre.FIXED_REGION}\n")
        self.asset = (200, False, "")
        self.request = Mock(side_effect=[self.trace, self.asset, (200, False, "")])
        self.safe = Mock(return_value=True)
        self.reports = []

    def check(self, **options):
        return pre.check(self.state, full_check=self.full, request=self.request,
                         still_safe=self.safe, publish=self.reports.append, **options)

    def test_fresh_pass(self):
        result = self.check()
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["asset_http"], 200)
        self.full.assert_called_once_with(self.state, use_cache=False, require_anthropic=True)
        self.assertEqual(self.request.call_args_list[1].args, ("assets-proxy.anthropic.com", "/claude-ai/v2/ping.txt"))
        self.assertEqual(self.request.call_args_list[2].args, ("claude.ai", "/login"))

    def test_verified_challenge_is_distinguished(self):
        self.request.side_effect = [self.trace, self.asset, (403, True, "")]
        self.assertEqual(self.check()["login"], "browser_verification")

    def test_plain_forbidden_is_not_a_challenge(self):
        self.request.side_effect = [self.trace, self.asset, (403, False, "")]
        with self.assertRaises(pre.PreflightError): self.check()
        self.assertEqual(self.reports[-1]["status"], "failed")

    def test_redirect_not_followed_or_assumed_safe(self):
        self.request.side_effect = [self.trace, self.asset, (302, False, "")]
        with self.assertRaises(pre.PreflightError): self.check()

    def test_asset_rejection_blocks_before_login_without_retry(self):
        self.request.side_effect = [self.trace, (403, True, "")]
        with self.assertRaisesRegex(pre.PreflightError, "Claude 静态资源"):
            self.check()
        self.assertEqual(self.request.call_count, 2)

    def test_asset_timeout_retries_the_same_endpoint(self):
        self.request.side_effect = [self.trace, TimeoutError(), self.asset, (403, True, "")]
        self.assertEqual(self.check()["status"], "passed")
        self.assertEqual(self.request.call_args_list[1], self.request.call_args_list[2])
        self.assertEqual(self.request.call_count, 4)

    def test_retry_budget_is_shared_across_probes(self):
        self.request.side_effect = [TimeoutError(), self.trace, TimeoutError()]
        with self.assertRaisesRegex(pre.PreflightError, "Claude 静态资源"):
            self.check()
        self.assertEqual(self.request.call_count, 3)

    def test_tls_verification_error_is_never_retried(self):
        self.request.side_effect = [self.trace, ssl.SSLCertVerificationError()]
        with self.assertRaisesRegex(pre.PreflightError, "Claude 静态资源"):
            self.check()
        self.assertEqual(self.request.call_count, 2)

    def test_wrong_upstream_ip_never_reaches_login(self):
        self.full.return_value = (None, {"ip": "203.0.113.234", "region": pre.FIXED_REGION})
        with self.assertRaises(pre.PreflightError): self.check()
        self.request.assert_not_called()

    def test_wrong_gate_ip_never_reaches_login(self):
        self.request.side_effect = [(200, False, f"ip=203.0.113.234\nloc={pre.FIXED_REGION}\n")]
        with self.assertRaises(pre.PreflightError): self.check(parallel_services=True)
        self.assertEqual(self.request.call_count, 1)

    def test_wrong_region_never_reaches_login(self):
        self.request.side_effect = [(200, False, f"ip={pre.FIXED_IP}\nloc=ID\n")]
        with self.assertRaises(pre.PreflightError): self.check()
        self.assertEqual(self.request.call_count, 1)

    def test_stage_durations_are_numeric_and_free_of_request_destinations(self):
        report = pre.check(self_state(), full_check=lambda *args, **kw: (
            None, {"ip": pre.FIXED_IP, "region": pre.FIXED_REGION}),
            request=lambda *_: (200, False, f"ip={pre.FIXED_IP}\nloc={pre.FIXED_REGION}"),
            still_safe=lambda: True, parallel_services=True)
        timings = report["timings_ms"]
        self.assertEqual(set(timings), {"upstream", "gate_exit", "assets", "login"})
        self.assertTrue(all(type(ms) is int and ms >= 0 for ms in timings.values()))

    def test_upstream_guard_error_stops_preflight(self):
        self.full.return_value = ("专用节点校验失败", {})
        with self.assertRaises(pre.PreflightError): self.check()
        self.request.assert_not_called()

    def test_timeout_repeats_once_with_no_fallback(self):
        self.request.side_effect = TimeoutError()
        with self.assertRaisesRegex(pre.PreflightError, "专用出口测量"):
            self.check()
        self.assertEqual(self.request.call_count, 2)
        self.assertEqual(self.request.call_args_list[0], self.request.call_args_list[1])

    def test_timeout_does_not_retry_when_live_gate_has_closed(self):
        self.request.side_effect = TimeoutError()
        self.safe.return_value = False
        with self.assertRaisesRegex(pre.PreflightError, "专用出口测量"):
            self.check()
        self.assertEqual(self.request.call_count, 1)

    def test_wrong_ip_after_timeout_still_blocks_immediately(self):
        self.request.side_effect = [TimeoutError(), (200, False, "ip=203.0.113.234\nloc=ID\n")]
        with self.assertRaisesRegex(pre.PreflightError, "专用通道的实际出口"):
            self.check()
        self.assertEqual(self.request.call_count, 2)

    def test_lost_gate_after_successful_probes_blocks(self):
        self.safe.return_value = False
        with self.assertRaises(pre.PreflightError): self.check()

    def test_parallel_services_begin_after_validating_gate_and_keep_login_verdict(self):
        parallel = Barrier(2)

        def request(host, path):
            if path.endswith("/trace"):
                return self.trace
            self.assertEqual(self.reports[-1]["ip"], pre.FIXED_IP)
            parallel.wait(timeout=2)
            return (403, False, "") if host == "claude.ai" else self.asset

        self.request.side_effect = request
        with self.assertRaisesRegex(pre.PreflightError, "Claude 登录连接检查未通过"):
            self.check(parallel_services=True)
        self.assertEqual(self.request.call_count, 3)
        self.assertEqual(self.reports[-1]["status"], "failed")

    def test_parallel_probes_cannot_each_consume_the_single_retry(self):
        parallel = Barrier(2)
        count_lock = Lock()
        attempts = {}

        def request(host, path):
            if path.endswith("/trace"):
                return self.trace
            with count_lock:
                attempts[host] = count = attempts.get(host, 0) + 1
            if count == 1:
                parallel.wait(timeout=2)
                raise TimeoutError()
            return self.asset

        self.request.side_effect = request
        with self.assertRaises(pre.PreflightError):
            self.check(parallel_services=True)
        self.assertEqual(sorted(attempts.values()), [1, 2])

    def test_valid_service_receipt_still_requires_a_fresh_gate_measurement(self):
        services = {"asset_http": 200, "login_http": 403, "login": "browser_verification"}
        self.request.side_effect = [self.trace]
        result = self.check(verified_services=services)
        self.assertEqual({key: result[key] for key in services}, services)
        self.request.assert_called_once_with("www.cloudflare.com", "/cdn-cgi/trace")

        self.request.side_effect = [(200, False, f"ip=203.0.113.234\nloc={pre.FIXED_REGION}\n")]
        with self.assertRaisesRegex(pre.PreflightError, "专用通道的实际出口"):
            self.check(verified_services=services)
        self.assertEqual(self.reports[-1]["status"], "failed")

    def test_invalid_service_receipt_rechecks_both_services(self):
        result = self.check(verified_services={"asset_http": 200, "login_http": 403, "login": "reachable"})
        self.assertEqual(result["login_http"], 200)
        self.assertEqual(self.request.call_count, 3)

    def test_requests_use_numeric_gate_and_remote_hostname(self):
        context = object()
        with patch.object(pre.http.client, "HTTPSConnection") as connect:
            response = connect.return_value.getresponse.return_value
            response.status = 403; response.getheader.return_value = "challenge"
            self.assertEqual(pre.gate_request("claude.ai", "/login", context), (403, True, ""))
            connect.assert_called_once_with("127.0.0.1", 19199, timeout=10, context=context)
            connect.return_value.set_tunnel.assert_called_once_with("claude.ai", 443, headers={})
            response.read.assert_not_called()

    def test_stale_or_closed_gate_does_not_show_current_ip(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "trace"
            self.state["probe_state"] = str(file)
            file.write_text(f"1000|{pre.FIXED_IP}|{pre.FIXED_REGION}|404")
            self.assertEqual(pre.current_exit(self.state, False, now=1005), {})
            self.assertEqual(pre.current_exit(self.state, True, now=1031), {})
            self.assertEqual(pre.current_exit(self.state, True, now=1005)["ip"], pre.FIXED_IP)

    def test_report_saved_privately_and_roundtrips(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "report.json"
            report = self.check()
            pre.save_report(file, report)
            self.assertEqual(file.stat().st_mode & 0o777, 0o600)
            self.assertEqual(pre.load_report(file), report)


class LaunchOrderingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("preflight_backend_test", SRC / "session_backend.py")
        cls.backend = importlib.util.module_from_spec(spec); spec.loader.exec_module(cls.backend)

    def test_failed_preflight_cannot_launch_desktop(self):
        with patch.object(self.backend.subprocess, "Popen") as launch:
            with self.assertRaises(RuntimeError): self.backend.launch_desktop({"status": "failed"})
            launch.assert_not_called()

    def test_verifier_ignores_inherited_bypass_without_changing_system_proxy(self):
        import ccg_guard
        with patch.dict(os.environ, {"NO_PROXY": "*", "HTTPS_PROXY": "http://unrelated.invalid:7890"}), \
             patch.object(self.backend, "state_value", return_value={}), \
             patch.object(self.backend, "live_session", return_value={"probe_token": "a" * 32}), \
             patch.object(self.backend, "preflight_check", return_value={}) as check:
            self.backend.preflight()
            self.assertFalse(ccg_guard.urllib.request.proxy_bypass("claude.ai"))
            self.assertEqual(os.environ["https_proxy"], "http://127.0.0.1:19198")
            self.assertNotIn("HTTPS_PROXY", os.environ)
            check.assert_called_once()

    def test_preflight_revalidates_new_route_without_using_old_measurement(self):
        import ccg_guard
        state = {**self_state(), "same_exit_failover": True}
        session = {"session_id": "b" * 32, "probe_token": "a" * 32}
        for initially_ready in (False, True):
            selected = ("hy2", 1) if initially_ready else None

            def request(host, path, context, token):
                nonlocal selected
                if selected == ("hy2", 1):
                    selected = None
                if path.endswith("/trace"):
                    return 200, False, f"ip={pre.FIXED_IP}\nloc={pre.FIXED_REGION}\n"
                return 200, False, ""

            def backup_ready(_seconds):
                nonlocal selected
                selected = ("reality", 2)

            with self.subTest(initially_ready=initially_ready), patch.dict(os.environ, {}), \
                 patch.object(self.backend, "state_value", return_value=state), \
                 patch.object(self.backend, "live_session", return_value=session), \
                 patch.object(self.backend, "gate_state", return_value=True), \
                 patch.object(self.backend, "gate_request", side_effect=request), \
                 patch.object(self.backend, "save_report"), \
                 patch.object(self.backend.time, "sleep", side_effect=backup_ready) as sleep, \
                 patch.object(ccg_guard, "read_active_route", side_effect=lambda _: selected, create=True), \
                 patch.object(ccg_guard, "state_for_route", side_effect=lambda value, route: {
                     **value, "upstream_port": 19198 if route == "hy2" else 19201,
                 }, create=True), \
                 patch.object(ccg_guard, "check_fast", return_value=None), \
                 patch.object(ccg_guard, "check_full", return_value=(None, {
                     "ip": pre.FIXED_IP, "region": pre.FIXED_REGION,
                 })) as check_full:
                result = self.backend.preflight()
                self.assertEqual(result["route_id"], "reality")
                self.assertEqual(os.environ["https_proxy"], "http://127.0.0.1:19201")
                self.assertEqual([call.args[0]["upstream_port"] for call in check_full.call_args_list],
                                 [19198, 19201] if initially_ready else [19201])
                self.assertEqual(result["status"], "passed")
                sleep.assert_called_once()

    def test_route_recovery_does_not_adopt_a_new_session(self):
        import ccg_guard
        state = {**self_state(), "same_exit_failover": True}
        session = {"session_id": "b" * 32, "probe_token": "a" * 32}
        with patch.dict(os.environ, {}), \
             patch.object(self.backend, "state_value", return_value=state), \
             patch.object(self.backend, "live_session",
                          side_effect=[session, session, {**session, "session_id": "c" * 32}]), \
             patch.object(self.backend.time, "sleep") as sleep, \
             patch.object(ccg_guard, "read_active_route", return_value=None, create=True), \
             patch.object(ccg_guard, "state_for_route", create=True) as choose:
            with self.assertRaisesRegex(RuntimeError, "尚未完成验证"):
                self.backend.preflight()
            sleep.assert_not_called()
            choose.assert_not_called()

    def test_fixed_route_ip_mismatch_is_never_retried(self):
        import ccg_guard
        state = {**self_state(), "same_exit_failover": True}
        session = {"session_id": "b" * 32, "probe_token": "a" * 32}
        with patch.dict(os.environ, {}), \
             patch.object(self.backend, "state_value", return_value=state), \
             patch.object(self.backend, "live_session", return_value=session), \
             patch.object(self.backend, "gate_state", return_value=False), \
             patch.object(self.backend, "gate_request") as request, \
             patch.object(self.backend, "save_report"), \
             patch.object(self.backend.time, "sleep") as sleep, \
             patch.object(ccg_guard, "read_active_route", return_value=("hy2", 1), create=True), \
             patch.object(ccg_guard, "state_for_route", return_value={**state, "upstream_port": 19198}, create=True), \
             patch.object(ccg_guard, "check_full", return_value=("实际出口 IP 不符", {})) as validate:
            with self.assertRaisesRegex(pre.PreflightError, "实际出口 IP 不符"):
                self.backend.preflight()
            validate.assert_called_once()
            request.assert_not_called()
            sleep.assert_not_called()

    def test_lost_permission_cannot_launch_desktop(self):
        with patch.object(self.backend, "state_value", return_value=self_state()), patch.object(
                self.backend, "application_access", return_value=False), patch.object(self.backend.subprocess, "Popen") as launch:
            with self.assertRaises(RuntimeError): self.backend.launch_desktop({"status": "passed"})
            launch.assert_not_called()

    def test_prepare_does_not_launch_when_preflight_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            library = Path(directory) / "Library/Application Support/Claude-3p/configLibrary"
            library.mkdir(parents=True)
            identifier = "00000000-0000-4000-8000-000000000002"
            (library / "_meta.json").write_text(json.dumps({"appliedId": identifier}))
            (library / (identifier + ".json")).write_text(json.dumps({"egressProxyUrl": "http://127.0.0.1:19199"}))
            with patch.object(self.backend.Path, "home", return_value=Path(directory)), \
                 patch.object(self.backend, "invalidate"), \
                 patch.object(self.backend, "state_value", return_value=self_state()), \
                 patch.object(self.backend, "live_session", return_value={"phase": "checking"}), \
                 patch.object(self.backend, "inventory", return_value=({}, {})), \
                 patch.object(self.backend, "session_allowed", return_value=True), \
                 patch.object(self.backend, "gate_state", return_value=True), \
                 patch.object(self.backend, "run", return_value=Mock(returncode=0)), \
                 patch.object(self.backend, "preflight", side_effect=pre.PreflightError({"message": "IP 不符"})), \
                 patch.object(self.backend, "launch_desktop") as launch:
                with self.assertRaises(pre.PreflightError): self.backend.prepare()
                launch.assert_not_called()


def self_state(): return {"expected_ip": pre.FIXED_IP, "expected_region": pre.FIXED_REGION}

if __name__ == "__main__": unittest.main()
