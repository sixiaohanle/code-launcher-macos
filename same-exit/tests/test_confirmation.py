import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))
import session_policy as policy
import entry_preflight as pre


class ConfirmationPolicyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.root = self.home / ".claude-guard"; self.root.mkdir()
        self.mock = patch.object(policy.Path, "home", return_value=self.home); self.mock.start()
        self.state = {"session_control": {"enabled": True, "permit_path": str(self.root / "session-permit.json")},
                      "expected_ip": policy.FIXED_IP, "expected_region": policy.FIXED_REGION}
        self.session = {"version": 1, "active": True, "pid": os.getpid(), "expires": time.time() + 12,
                        "phase": "awaiting", "session_id": "a" * 32, "probe_token": "b" * 32}
        self.approval = {"version": 1, "active": True, "owner_pid": os.getpid(), "session_id": "a" * 32,
                         "ip": policy.FIXED_IP, "region": policy.FIXED_REGION}
        self.save()
    def tearDown(self): self.mock.stop(); self.tmp.cleanup()
    def save(self):
        pre.save_report(self.root / "session-permit.json", self.session)
        pre.save_report(self.root / "entry-authorization.json", self.approval)
    def test_green_pending_still_blocks_applications(self):
        self.assertFalse(policy.application_access(self.state))
    def test_probe_only_allowed_with_token_and_known_endpoint(self):
        self.assertTrue(policy.probe_access(self.state, "b" * 32, "www.cloudflare.com"))
        self.assertTrue(policy.probe_access(self.state, "b" * 32, "assets-proxy.anthropic.com"))
        self.assertFalse(policy.probe_access(self.state, None, "assets-proxy.anthropic.com"))
        self.assertFalse(policy.probe_access(self.state, "b" * 32, "other.anthropic.com"))
        self.assertFalse(policy.probe_access(self.state, None, "claude.ai"))
        self.assertFalse(policy.probe_access(self.state, "c" * 32, "claude.ai"))
        self.assertFalse(policy.probe_access(self.state, "b" * 32, "example.com"))
    def test_confirming_without_backend_approval_blocks(self):
        self.session["phase"] = "confirming"; self.approval["active"] = False; self.save()
        self.assertFalse(policy.application_access(self.state))
    def test_entered_with_same_session_approval_allows(self):
        self.session["phase"] = "entered"; self.save()
        self.assertTrue(policy.application_access(self.state))
    def test_confirmed_same_exit_protocols_share_one_manual_session(self):
        self.session["phase"] = "entered"; self.save()
        state = self.state | {"same_exit_failover": True}
        self.assertTrue(policy.application_access(state))
        self.assertTrue(policy.probe_access(state, "b" * 32, "claude.ai"))
    def test_same_exit_protocols_do_not_bypass_pending_confirmation(self):
        state = self.state | {"same_exit_failover": True}
        self.assertFalse(policy.application_access(state))
        self.assertTrue(policy.probe_access(state, "b" * 32, "claude.ai"))
    def test_same_exit_protocols_still_close_when_lease_expires(self):
        self.session.update(phase="entered", expires=time.time() - 1); self.save()
        state = self.state | {"same_exit_failover": True}
        self.assertFalse(policy.application_access(state))
        self.assertFalse(policy.probe_access(state, "b" * 32, "claude.ai"))
    def test_selector_fallback_is_not_an_approved_same_exit_route(self):
        self.session["phase"] = "entered"; self.save()
        state = self.state | {"same_exit_failover": True, "failover": {"enabled": True}}
        self.assertFalse(policy.application_access(state))
        self.assertFalse(policy.probe_access(state, "b" * 32, "claude.ai"))
    def test_old_session_approval_is_rejected(self):
        self.session["phase"] = "entered"; self.approval["session_id"] = "c" * 32; self.save()
        self.assertFalse(policy.application_access(self.state))
    def test_other_owner_approval_is_rejected(self):
        self.session["phase"] = "entered"; self.approval["owner_pid"] += 1; self.save()
        self.assertFalse(policy.application_access(self.state))
    def test_other_ip_approval_is_rejected(self):
        self.session["phase"] = "entered"; self.approval["ip"] = "203.0.113.234"; self.save()
        self.assertFalse(policy.application_access(self.state))
    def test_changed_expected_ip_cannot_redefine_target(self):
        self.session["phase"] = "entered"; self.save(); self.state["expected_ip"] = "203.0.113.234"
        self.assertFalse(policy.application_access(self.state))
        self.assertFalse(policy.probe_access(self.state, "b" * 32, "claude.ai"))
    def test_expired_lease_closes_confirmed_session(self):
        self.session.update(phase="entered", expires=time.time() - 1); self.save()
        self.assertFalse(policy.application_access(self.state))

    def test_pinned_configuration_requires_session_control_for_all_permissions(self):
        del self.state["session_control"]
        self.session["phase"] = "entered"
        self.save()
        for state in (self.state, self.state | {"same_exit_failover": True}):
            self.assertIsNotNone(policy.check_session_permission(state))
            self.assertEqual({}, policy.live_session(state))
            self.assertFalse(policy.application_access(state))
            self.assertFalse(policy.probe_access(state, self.session["probe_token"], "claude.ai"))

    def test_returned_live_session_is_the_lease_that_was_validated(self):
        with patch.object(policy, "private_json", wraps=policy.private_json) as reader:
            self.assertEqual(policy.live_session(self.state), self.session)
            reader.assert_called_once_with(self.root / "session-permit.json", max_bytes=4096)

    def test_approval_for_previous_probe_does_not_authorize_new_confirmation(self):
        self.session["phase"] = "confirming"
        self.approval["probe_token"] = "c" * 32
        self.save()
        self.assertFalse(policy.application_access(self.state))


class BackendConfirmationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("confirmation_backend_test", SRC / "session_backend.py")
        cls.backend = importlib.util.module_from_spec(spec); spec.loader.exec_module(cls.backend)
    def setUp(self):
        self.session = {"phase": "confirming", "pid": 123, "session_id": "a" * 32}
        self.receipt = {"status": "pending", "owner_pid": 123, "session_id": "a" * 32,
                        "state_sha256": "digest", "ip": policy.FIXED_IP, "region": policy.FIXED_REGION, "expires": 1060}
    def valid(self): return self.backend.validate_pending(self.receipt, self.session, "digest", 1000)
    def test_same_attempt_with_fresh_receipt(self): self.assertTrue(self.valid())
    def test_no_second_confirmation(self):
        self.session["phase"] = "awaiting"; self.assertFalse(self.valid())
    def test_expired_check(self):
        self.receipt["expires"] = 999; self.assertFalse(self.valid())
    def test_receipt_from_other_check(self):
        self.receipt["session_id"] = "b" * 32; self.assertFalse(self.valid())
    def test_consumed_confirmation_cannot_be_replayed(self):
        self.receipt["status"] = "consumed"; self.assertFalse(self.valid())
    def test_changed_configuration_invalidates_confirmation(self):
        self.receipt["state_sha256"] = "changed"; self.assertFalse(self.valid())
    def test_wrong_ip_cannot_be_confirmed(self):
        self.receipt["ip"] = "203.0.113.234"; self.assertFalse(self.valid())

    def test_busy_operation_lock_uses_startup_budget_before_launch(self):
        owner = self.session["session_id"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            pre.save_report(root / "session-permit.json", self.session)
            with (root / "session-operation.lock").open("a") as busy, \
                 patch.object(self.backend, "GUARD", root), patch.object(self.backend, "STARTUP_TIMEOUT", .06), \
                 patch.object(self.backend, "prepare") as prepare, patch.object(self.backend, "stop") as stop:
                fcntl.flock(busy, fcntl.LOCK_EX)
                with self.assertRaisesRegex(RuntimeError, "启动检查已超时"):
                    self.backend.locked_operation("prepare", owner)
                prepare.assert_not_called()
                stop.assert_not_called()

    def test_service_child_gets_only_remaining_time_and_is_reaped_on_timeout(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            marker = root / "finished"
            (root / "session_backend.py").write_text(
                "import os, pathlib, time\npathlib.Path(__file__).with_name('pid').write_text(str(os.getpid()))\n"
                "time.sleep(10)\npathlib.Path(__file__).with_name('finished').touch()\n")
            with patch.object(self.backend, "HERE", root):
                started = time.monotonic()
                with self.assertRaisesRegex(RuntimeError, "检查出口与 Claude 服务"):
                    self.backend.bounded_service_check(started + .4, self.session)
                self.assertFalse(marker.exists())
                with self.assertRaises(ProcessLookupError):
                    os.kill(int((root / "pid").read_text()), 0)

    def test_late_positive_worker_result_cannot_pass(self):
        with patch.object(self.backend.time, "monotonic", side_effect=[30., 40.1]), \
             patch.object(self.backend.subprocess, "run", return_value=Mock(
                 stdout='{"ok":true,"preflight":{"status":"passed"}}', returncode=0)) as run:
            with self.assertRaisesRegex(RuntimeError, "启动检查已超时"):
                self.backend.bounded_service_check(40., self.session)
            self.assertEqual(run.call_args.kwargs["timeout"], 10.)

    def test_parent_rejects_completed_report_after_candidate_changes(self):
        report = {"route_id": "hy2", "route_generation": 8}
        with patch.object(self.backend, "control_reply", return_value=b"OK\thy2\t9") as control:
            with self.assertRaisesRegex(RuntimeError, "线路已变化"):
                self.backend.check_final_route({"same_exit_failover": True}, report, time.monotonic() + 10)
            control.return_value = b"OK\thy2\t8"
            self.backend.check_final_route({"same_exit_failover": True}, report, time.monotonic() + 10)

    def test_progress_is_bound_to_check_and_does_not_reuse_old_service_report(self):
        session = dict(self.session, phase="checking", probe_token="b" * 32)
        owner = session["session_id"]
        with patch.object(self.backend, "state_value", return_value={}), \
             patch.object(self.backend, "live_session", return_value=session) as live, \
             patch.object(self.backend, "load_report", return_value={}) as report, \
             patch.object(self.backend, "gate_progress", return_value="backup") as gate:
            self.assertEqual(self.backend.progress("c" * 32), {"ok": True})
            gate.assert_not_called()
            self.assertEqual(self.backend.progress(owner)["stage"], "backup")
            report.return_value = {"attempt_tag": self.backend.attempt_tag(session), "status": "checking"}
            self.assertEqual(self.backend.progress(owner)["stage"], "services")
            live.side_effect = [session, dict(session, probe_token="c" * 32)]
            self.assertEqual(self.backend.progress(owner), {"ok": True})

    def test_expired_matching_receipt_only_restarts_checks(self):
        owner = self.session["session_id"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "state.json").write_text("{}")
            pre.save_report(root / "session-permit.json", self.session)
            pre.save_report(root / "entry-pending.json", {**self.receipt,
                "expires": time.time() - 1, "state_sha256": hashlib.sha256(b"{}").hexdigest()})
            with patch.object(self.backend, "GUARD", root), \
                 patch.object(self.backend, "live_session", return_value=self.session), \
                 patch.object(self.backend, "stop") as stop, patch.object(self.backend, "preflight") as probe, \
                 patch.object(self.backend, "launch_desktop") as launch:
                result = self.backend.locked_operation("confirm", owner)
                self.assertFalse(result["ok"])
                self.assertEqual(result["state"], "confirmation_expired")
                self.assertFalse(policy.private_json(root / "entry-authorization.json")["active"])
                self.assertEqual(policy.private_json(root / "entry-pending.json")["status"], "inactive")
                self.assertEqual(policy.private_json(root / "session-permit.json"), self.session)
                stop.assert_not_called()
                probe.assert_not_called()
                launch.assert_not_called()

    def test_expired_foreign_receipt_is_not_renewable(self):
        self.receipt.update(expires=time.time() - 1, session_id="b" * 32,
                            state_sha256=hashlib.sha256(b"{}").hexdigest())
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "state.json").write_text("{}")
            with patch.object(self.backend, "GUARD", root), \
                 patch.object(self.backend, "private_json", return_value=self.receipt), \
                 patch.object(self.backend, "live_session", return_value=self.session), \
                 patch.object(self.backend, "invalidate") as invalidate:
                with self.assertRaises(RuntimeError):
                    self.backend.confirm()
                invalidate.assert_not_called()

    def test_rotated_probe_token_invalidates_pending_receipt(self):
        self.session["probe_token"] = "b" * 32
        self.receipt["probe_token"] = "c" * 32
        self.assertFalse(self.valid())

    def test_failed_prepare_keeps_operation_lock_through_cleanup(self):
        owner = self.session["session_id"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            pre.save_report(root / "session-permit.json", self.session)
            lock_held = []
            def observe_stop(*, preserve_gui_permit):
                with (root / "session-operation.lock").open() as concurrent:
                    try:
                        fcntl.flock(concurrent, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        lock_held.append(preserve_gui_permit)
            with patch.object(self.backend, "GUARD", root), patch.object(self.backend, "audit"), \
                 patch.object(self.backend, "prepare", side_effect=RuntimeError("offline failure")), \
                 patch.object(self.backend, "stop", side_effect=observe_stop):
                result = self.backend.locked_operation("prepare", owner)
                self.assertFalse(result["ok"])
                self.assertEqual(lock_held, [True])

    def test_superseded_operations_leave_newer_permit_and_services_alone(self):
        old = "d" * 32
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            pre.save_report(root / "session-permit.json", self.session)
            with patch.object(self.backend, "GUARD", root), patch.object(self.backend, "stop") as stop, \
                 patch.object(self.backend, "prepare") as prepare, patch.object(self.backend, "confirm") as confirm:
                for mode in ("prepare", "confirm", "stop"):
                    self.assertEqual(self.backend.locked_operation(mode, old)["state"], "superseded")
                stop.assert_not_called()
                prepare.assert_not_called()
                confirm.assert_not_called()

    def test_new_gui_writing_its_permit_during_failed_prepare_prevents_old_cleanup(self):
        owner = self.session["session_id"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            pre.save_report(root / "session-permit.json", self.session)
            def replaced_then_failed(*, deadline):
                pre.save_report(root / "session-permit.json", {**self.session, "session_id": "b" * 32})
                raise RuntimeError("superseded")
            with patch.object(self.backend, "GUARD", root), patch.object(self.backend, "stop") as stop, \
                 patch.object(self.backend, "prepare", side_effect=replaced_then_failed):
                self.assertEqual(self.backend.locked_operation("prepare", owner)["state"], "superseded")
                stop.assert_not_called()

    def test_launch_does_not_treat_a_brief_process_as_success(self):
        child = Mock(pid=77)
        child.poll.side_effect = [None, 1]
        desktop = {"kind": "desktop", "args": [self.backend.CLAUDE, *self.backend.DESKTOP_FLAGS]}
        with patch.object(self.backend, "state_value", return_value={}), \
             patch.object(self.backend, "application_access", return_value=True), \
             patch.object(self.backend, "gate_state", return_value=True), \
             patch.object(self.backend, "session_allowed", return_value=True), \
             patch.object(self.backend, "inventory", side_effect=[({}, {}), ({}, {77: desktop})]), \
             patch.object(self.backend.subprocess, "Popen", return_value=child), \
             patch.object(self.backend.time, "sleep"):
            with self.assertRaisesRegex(RuntimeError, "启动时退出（退出码 1）"):
                self.backend.launch_desktop({"status": "passed"})

    def test_confirming_status_cannot_report_that_the_unstarted_app_exited(self):
        with patch.object(self.backend, "state_value", return_value={}), \
             patch.object(self.backend, "live_session", return_value={"phase": "confirming"}), \
             patch.object(self.backend, "gate_state", return_value=True), \
             patch.object(self.backend, "inventory", return_value=({}, {})), \
             patch.object(self.backend, "load_report", return_value={}):
            report = self.backend.status()
            self.assertIsNone(report["desktop"])
            self.assertFalse(report["preserved_windows"]["desktop"])

    def test_confirmation_reuses_only_current_generation_and_still_measures_through_gate(self):
        import ccg_guard
        state = {"expected_ip": policy.FIXED_IP, "expected_region": policy.FIXED_REGION,
                 "same_exit_failover": True, "upstream_port": 19198}
        session = {**self.session, "probe_token": "b" * 32}
        services = {"asset_http": 200, "login_http": 403, "login": "browser_verification"}
        correct_trace = (200, False, f"ip={policy.FIXED_IP}\nloc={policy.FIXED_REGION}\n")
        wrong_trace = (200, False, f"ip=203.0.113.234\nloc={policy.FIXED_REGION}\n")

        for generation, trace, expires_in in ((7, correct_trace, 60), (8, correct_trace, 60),
                                               (7, correct_trace, -1), (7, wrong_trace, 60)):
            with self.subTest(generation=generation, actual=trace, expires_in=expires_in), \
                 patch.dict(os.environ, {}), \
                 patch.object(self.backend, "state_value", return_value=state), \
                 patch.object(self.backend, "live_session", return_value=session), \
                 patch.object(self.backend, "gate_state", return_value=True), \
                 patch.object(self.backend, "dns_for_snapshot", return_value={}), \
                 patch.object(self.backend, "save_report"), \
                 patch.object(ccg_guard, "read_active_route", return_value=("hy2", generation)), \
                 patch.object(ccg_guard, "state_for_route", return_value=state), \
                 patch.object(ccg_guard, "check_fast", return_value=None), \
                 patch.object(self.backend, "current_exit", return_value={
                     "ip": policy.FIXED_IP, "region": policy.FIXED_REGION,
                 }), \
                 patch.object(ccg_guard, "check_full", return_value=(None, {
                     "ip": policy.FIXED_IP, "region": policy.FIXED_REGION,
                 })) as check_full, \
                 patch.object(self.backend, "gate_request", side_effect=(
                     lambda host, path, _context, _token: trace if path.endswith("/trace") else (200, False, "")
                 )) as request:
                receipt = {**self.receipt, "route_id": "hy2", "route_generation": 7,
                           "services": services, "expires": time.time() + expires_in}
                if trace == wrong_trace:
                    with self.assertRaisesRegex(pre.PreflightError, "实际出口未通过核对"):
                        self.backend.preflight(receipt)
                else:
                    report = self.backend.preflight(receipt)
                    self.assertEqual(report["route_generation"], generation)
                    self.assertEqual(report["status"], "passed")
                reused = generation == 7 and expires_in > 0
                self.assertEqual(check_full.call_count, 0 if reused else 1)
                self.assertEqual(request.call_count, 1 if reused else 3)
                self.assertEqual(request.call_args_list[0].args[:2], ("www.cloudflare.com", "/cdn-cgi/trace"))

    def test_ip_changes_between_check_and_confirmation_never_launches(self):
        import hashlib
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); (root / "state.json").write_text("{}")
            self.receipt.update(expires=time.time() + 60, state_sha256=hashlib.sha256(b"{}").hexdigest())
            with patch.object(self.backend, "GUARD", root), \
                 patch.object(self.backend, "private_json", return_value=self.receipt), \
                 patch.object(self.backend, "state_value", return_value={}), \
                 patch.object(self.backend, "live_session", return_value=self.session), \
                 patch.object(self.backend, "inventory", return_value=({}, {})), \
                 patch.object(self.backend, "audit"), patch.object(self.backend, "save_report"), \
                 patch.object(self.backend, "preflight", return_value={"ip": "203.0.113.234", "region": policy.FIXED_REGION}), \
                 patch.object(self.backend, "launch_desktop") as launch:
                with self.assertRaises(RuntimeError): self.backend.confirm()
                launch.assert_not_called()

    def test_prepare_success_only_creates_pending_receipt_and_never_launches(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); (root / "state.json").write_text("{}")
            library = root / "Library/Application Support/Claude-3p/configLibrary"; library.mkdir(parents=True)
            identifier = "00000000-0000-4000-8000-000000000002"
            (library / "_meta.json").write_text(json.dumps({"appliedId": identifier}))
            (library / (identifier + ".json")).write_text(json.dumps({"egressProxyUrl": "http://127.0.0.1:19199"}))
            report = {"status": "passed", "ip": policy.FIXED_IP, "region": policy.FIXED_REGION,
                      "check_id": "check", "dns": {"status": "unavailable"}}
            session = dict(self.session, phase="checking")
            desktop = {"kind": "desktop", "args": [self.backend.CLAUDE]}
            protected = {"kind": "desktop", "args": [self.backend.CLAUDE, *self.backend.DESKTOP_FLAGS]}
            with patch.object(self.backend, "GUARD", root), patch.object(self.backend.Path, "home", return_value=root), \
                 patch.object(self.backend, "invalidate"), patch.object(self.backend, "session_allowed", return_value=True), \
                 patch.object(self.backend, "state_value", return_value={}), patch.object(self.backend, "live_session", return_value=session), \
                 patch.object(self.backend, "inventory", side_effect=[({}, {41: desktop}), ({}, {44: desktop, 42: protected})]), \
                 patch.object(self.backend, "run", return_value=Mock(returncode=0)), \
                 patch.object(self.backend, "gate_state", return_value=True), patch.object(self.backend, "preflight", return_value=report), \
                 patch.object(self.backend, "audit"), patch.object(self.backend, "launch_desktop") as launch, \
                 patch.object(self.backend, "save_report") as save:
                response = self.backend.prepare()
                self.assertEqual(response["state"], "awaiting")
                self.assertEqual(response["preflight"]["dns"], {"status": "unavailable"})
                self.assertEqual(response["desktop_conflicts"], [44])
                save.assert_called_once()
                self.assertEqual(save.call_args.args[0].name, "entry-pending.json")
                self.assertEqual(save.call_args.args[1]["status"], "pending")
                launch.assert_not_called()

    def test_ordinary_desktop_prevents_confirm_before_receipt_is_consumed(self):
        import hashlib
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "state.json").write_text("{}")
            self.receipt.update(expires=time.time() + 60, state_sha256=hashlib.sha256(b"{}").hexdigest())
            ordinary = {"kind": "desktop", "args": [self.backend.CLAUDE]}
            with patch.object(self.backend, "GUARD", root), \
                 patch.object(self.backend, "private_json", return_value=self.receipt), \
                 patch.object(self.backend, "state_value", return_value={}), \
                 patch.object(self.backend, "live_session", return_value=self.session), \
                 patch.object(self.backend, "inventory", return_value=({}, {32: ordinary})), \
                 patch.object(self.backend, "save_report") as save, patch.object(self.backend, "audit"), \
                 patch.object(self.backend, "preflight") as preflight, \
                 patch.object(self.backend, "launch_desktop") as launch:
                with self.assertRaisesRegex(RuntimeError, "启动参数无法确认"):
                    self.backend.confirm()
                self.assertEqual(self.receipt["status"], "pending")
                save.assert_not_called()
                preflight.assert_not_called()
                launch.assert_not_called()

    def test_desktop_that_appears_during_confirmation_cannot_receive_authorization(self):
        import hashlib
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "state.json").write_text("{}")
            self.receipt.update(expires=time.time() + 60, state_sha256=hashlib.sha256(b"{}").hexdigest())
            ordinary = {"kind": "desktop", "args": [self.backend.CLAUDE]}
            report = {"ip": policy.FIXED_IP, "region": policy.FIXED_REGION, "check_id": "final"}
            with patch.object(self.backend, "GUARD", root), \
                 patch.object(self.backend, "private_json", return_value=self.receipt), \
                 patch.object(self.backend, "state_value", return_value={}), \
                 patch.object(self.backend, "live_session", return_value=self.session), \
                 patch.object(self.backend, "inventory", side_effect=[({}, {}), ({}, {32: ordinary})]), \
                 patch.object(self.backend, "save_report") as save, patch.object(self.backend, "audit"), \
                 patch.object(self.backend, "preflight", return_value=report), \
                 patch.object(self.backend, "launch_desktop") as launch:
                with self.assertRaisesRegex(RuntimeError, "启动参数无法确认"):
                    self.backend.confirm()
                save.assert_called_once()
                self.assertEqual(save.call_args.args[0].name, "entry-pending.json")
                launch.assert_not_called()

    def test_ready_cannot_mask_an_ordinary_process_after_network_check(self):
        report = {"ip": policy.FIXED_IP, "region": policy.FIXED_REGION}
        ordinary = {"kind": "desktop", "args": [self.backend.CLAUDE]}
        with patch.object(self.backend, "inventory", return_value=({}, {32: ordinary, 16: ordinary})), \
             patch.object(self.backend, "state_value", return_value={}), \
             patch.object(self.backend, "gate_state", return_value=True), \
             patch.object(self.backend, "live_session", return_value=self.session), \
             patch.object(self.backend, "application_access", return_value=True), \
             patch.object(self.backend, "current_exit", return_value=report), \
             patch.object(self.backend, "load_report", return_value={}):
            response = self.backend.status()
        self.assertTrue(response["desktop"])
        self.assertTrue(response["route_ready"])
        self.assertEqual(response["desktop_conflicts"], [16, 32])
        self.assertFalse(response["ready"])


class GateConfirmationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("confirmation_gate_test", SRC / "ccg_gate.py")
        cls.gate = importlib.util.module_from_spec(spec); spec.loader.exec_module(cls.gate)
    def test_old_launch_command_blocked_before_confirmation(self):
        client = Mock(); client.recv.return_value = b"CHECK\n"
        self.gate.safe_event.set()
        with patch.object(self.gate, "application_access", return_value=False), patch.object(self.gate, "run_guard") as guard:
            self.gate.handle_control(client)
            self.assertTrue(client.sendall.call_args.args[0].startswith(b"BLOCK"))
            guard.assert_not_called()
    def test_wrong_ip_234_fails_without_opening_login(self):
        full = Mock(return_value=(None, {"ip": policy.FIXED_IP, "region": policy.FIXED_REGION}))
        request = Mock(return_value=(200, False, f"ip=203.0.113.234\nloc={policy.FIXED_REGION}\n"))
        with self.assertRaises(pre.PreflightError) as raised:
            pre.check({"expected_ip": policy.FIXED_IP, "expected_region": policy.FIXED_REGION}, full_check=full,
                      request=request, still_safe=lambda: True)
        self.assertEqual(raised.exception.report["ip"], "203.0.113.234")
        self.assertEqual(request.call_count, 1)


if __name__ == "__main__": unittest.main()
