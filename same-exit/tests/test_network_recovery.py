import importlib.util
import errno
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))
spec = importlib.util.spec_from_file_location("network_recovery_backend", SRC / "session_backend.py")
backend = importlib.util.module_from_spec(spec)
spec.loader.exec_module(backend)


def protected_desktop():
    return {"kind": "desktop", "args": [backend.CLAUDE, *sorted(backend.DESKTOP_FLAGS)]}


class NetworkRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(backend, "state_value", return_value={}))

    def test_disconnect_never_closes_tasks_even_if_audit_fails(self):
        with patch.object(backend, "audit", side_effect=OSError()), \
             patch.object(backend, "invalidate"), patch.object(backend, "save_report"), \
             patch.object(backend, "stop_services") as services, \
             patch.object(backend.socket, "socket") as socket, \
             patch.object(backend, "close_targets") as close:
            socket.return_value.__enter__.return_value.connect_ex.return_value = errno.ECONNREFUSED
            self.assertTrue(backend.stop()["ok"])
            services.assert_called_once()
            close.assert_not_called()

    def test_disconnect_verifies_every_failover_listener_closed(self):
        with patch.object(backend, "state_value", return_value={"same_exit_failover": True}), \
             patch.object(backend, "audit"), patch.object(backend, "invalidate"), \
             patch.object(backend, "save_report"), patch.object(backend, "stop_services"), \
             patch.object(backend.socket, "socket") as socket:
            probe = socket.return_value.__enter__.return_value.connect_ex
            probe.return_value = errno.ECONNREFUSED
            self.assertTrue(backend.stop()["ok"])
            self.assertEqual([call.args[0][1] for call in probe.call_args_list],
                             [19198, 19199, 19200, 19201, 19202])

    def test_disconnect_still_stops_services_when_permission_write_fails(self):
        with patch.object(backend, "audit"), patch.object(backend, "invalidate"), \
             patch.object(backend, "save_report", side_effect=OSError()), \
             patch.object(backend, "stop_services") as services, \
             patch.object(backend.socket, "socket") as socket, \
             patch.object(backend, "close_targets") as close:
            socket.return_value.__enter__.return_value.connect_ex.return_value = errno.ECONNREFUSED
            with self.assertRaises(RuntimeError):
                backend.stop()
            services.assert_called_once()
            close.assert_not_called()

    def test_disconnect_waits_for_listener_shutdown(self):
        with patch.object(backend, "audit"), patch.object(backend, "invalidate"), \
             patch.object(backend, "save_report"), patch.object(backend, "stop_services"), \
             patch.object(backend.socket, "socket") as socket, \
             patch.object(backend.time, "monotonic", side_effect=[0, .1]), \
             patch.object(backend.time, "sleep") as sleep, \
             patch.object(backend, "close_targets") as close:
            probe = socket.return_value.__enter__.return_value.connect_ex
            probe.side_effect = [0, *([errno.ECONNREFUSED] * 5)]
            self.assertTrue(backend.stop()["ok"])
            self.assertEqual(probe.call_count, 6)
            sleep.assert_called_once_with(.1)
            close.assert_not_called()

    def test_disconnect_remains_unconfirmed_when_listener_stays_open(self):
        with patch.object(backend, "audit"), patch.object(backend, "invalidate"), \
             patch.object(backend, "save_report"), patch.object(backend, "stop_services"), \
             patch.object(backend.socket, "socket") as socket, \
             patch.object(backend.time, "monotonic", side_effect=[0, 3]), \
             patch.object(backend.time, "sleep") as sleep, \
             patch.object(backend, "close_targets") as close:
            socket.return_value.__enter__.return_value.connect_ex.return_value = 0
            with self.assertRaisesRegex(RuntimeError, "仍在关闭中"):
                backend.stop()
            sleep.assert_not_called()
            close.assert_not_called()

    def test_disconnect_inspection_errors_do_not_prove_ports_closed(self):
        for failure in (errno.EACCES, errno.ETIMEDOUT, OSError(errno.EACCES, "denied")):
            with self.subTest(failure=failure), \
                 patch.object(backend, "audit"), patch.object(backend, "invalidate"), \
                 patch.object(backend, "save_report"), patch.object(backend, "stop_services"), \
                 patch.object(backend.socket, "socket") as socket, \
                 patch.object(backend.time, "monotonic", side_effect=[0, 3]), \
                 patch.object(backend.time, "sleep") as sleep, \
                 patch.object(backend, "close_targets") as close:
                probe = socket.return_value.__enter__.return_value.connect_ex
                probe.side_effect = [failure, errno.ECONNREFUSED, errno.ECONNREFUSED]
                with self.assertRaisesRegex(RuntimeError, "仍在关闭中"):
                    backend.stop()
                sleep.assert_not_called()
                close.assert_not_called()

    def test_emergency_is_the_only_operation_that_closes_targets(self):
        with patch.object(backend, "stop") as stop, patch.object(backend, "close_targets") as close:
            self.assertTrue(backend.emergency_stop()["ok"])
            stop.assert_called_once()
            close.assert_called_once()

    def test_emergency_closes_targets_even_if_service_stop_fails(self):
        with patch.object(backend, "stop", side_effect=RuntimeError()), \
             patch.object(backend, "close_targets") as close:
            with self.assertRaises(RuntimeError):
                backend.emergency_stop()
            close.assert_called_once()

    def test_unavailable_process_snapshot_is_unknown(self):
        with patch.object(backend, "run", return_value=Mock(returncode=1, stdout="")):
            with self.assertRaises(RuntimeError):
                backend.inventory()

    def test_conflicting_desktop_proxy_options_are_rejected(self):
        for option in ("--proxy-server=http://other.invalid:1", "--no-proxy-server", "--proxy-pac-url=file:///other"):
            target = protected_desktop()
            target["args"].append(option)
            with self.subTest(option=option), self.assertRaises(RuntimeError):
                backend.validate_existing_targets({1: target})

    def test_preserved_desktop_with_exact_proxy_is_allowed(self):
        backend.validate_existing_targets({1: protected_desktop()})

    def status(self, *, phase="entered", measurement=None, legacy=False, inventory_error=False):
        roots = {1: protected_desktop()}
        with patch.object(backend, "inventory", side_effect=RuntimeError() if inventory_error else None,
                          return_value=({}, roots)), \
             patch.object(backend, "state_value", return_value={}), \
             patch.object(backend, "gate_state", return_value=True), \
             patch.object(backend, "live_session", return_value={"phase": phase}), \
             patch.object(backend, "application_access", return_value=phase == "entered"), \
             patch.object(backend, "current_exit", return_value=measurement or {}), \
             patch.object(backend, "load_report", return_value={}):
            return backend.status(legacy=legacy)

    def test_missing_measurement_cannot_be_reported_ready_to_old_gui(self):
        status = self.status(legacy=True)
        self.assertFalse(status["ready"])
        self.assertTrue(status["desktop"])

    def test_inventory_error_does_not_report_that_claude_has_exited(self):
        status = self.status(inventory_error=True, legacy=True)
        self.assertIsNone(status["desktop"])
        self.assertTrue(status["ok"])

    def test_legacy_waiting_gui_does_not_cancel_preserved_windows(self):
        status = self.status(phase="awaiting", legacy=True)
        self.assertFalse(status["desktop"])
        self.assertTrue(status["preserved_windows"]["desktop"])
        self.assertFalse(status["ready"])

    def test_new_protocol_reports_preserved_windows_truthfully(self):
        status = self.status(phase="awaiting")
        self.assertTrue(status["desktop"])
        self.assertFalse(status["ready"])

    def test_status_discards_superseded_route_measurement(self):
        import ccg_guard
        state = {"same_exit_failover": True}
        selected_state = {**state, "upstream_port": 19201}
        measurement = {"ip": backend.FIXED_IP, "region": backend.FIXED_REGION}
        for next_snapshot in (("reality", 1), ("tls", 2)):
            with self.subTest(next_snapshot=next_snapshot), \
                 patch.object(backend, "inventory", return_value=({}, {})), \
                 patch.object(backend, "state_value", return_value=state), \
                 patch.object(backend, "gate_state", return_value=True), \
                 patch.object(backend, "live_session", return_value={"phase": "entered"}), \
                 patch.object(backend, "application_access", return_value=True), \
                 patch.object(backend, "current_exit", return_value=measurement) as current_exit, \
                 patch.object(backend, "load_report", return_value={}), \
                 patch.object(ccg_guard, "read_active_route",
                              side_effect=[("reality", 1), next_snapshot], create=True), \
                 patch.object(ccg_guard, "state_for_route", return_value=selected_state, create=True):
                status = backend.status()
                current_exit.assert_called_once_with(selected_state, True)
                same_snapshot = next_snapshot == ("reality", 1)
                self.assertEqual(status["ready"], same_snapshot)
                self.assertEqual(status["route_id"], "reality" if same_snapshot else None)
                self.assertEqual(status["exit"], measurement if same_snapshot else {})

    def test_failed_check_blocks_network_even_if_audit_write_fails(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(backend, "GUARD", Path(directory)), \
             patch.object(backend.sys, "argv", ["backend", "prepare"]), \
             patch.object(backend, "prepare", side_effect=RuntimeError("test failure")), \
             patch.object(backend, "audit", side_effect=OSError()), \
             patch.object(backend, "stop") as stop, patch("builtins.print"):
            self.assertEqual(backend.main(), 1)
            stop.assert_called_once()

    def test_prepare_can_recheck_existing_protected_desktop_without_launching(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "state.json").write_text("{}")
            library = root / "Library/Application Support/Claude-3p/configLibrary"
            library.mkdir(parents=True)
            identifier = "00000000-0000-4000-8000-000000000001"
            (library / "_meta.json").write_text(json.dumps({"appliedId": identifier}))
            (library / (identifier + ".json")).write_text(json.dumps({"egressProxyUrl": "http://127.0.0.1:19199"}))
            report = {"status": "passed", "ip": backend.FIXED_IP, "region": backend.FIXED_REGION,
                      "check_id": "offline-check"}
            session = {"phase": "checking", "pid": 123, "session_id": "a" * 32}
            with patch.object(backend, "GUARD", root), patch.object(backend.Path, "home", return_value=root), \
                 patch.object(backend, "invalidate"), patch.object(backend, "session_allowed", return_value=True), \
                 patch.object(backend, "state_value", return_value={}), patch.object(backend, "live_session", return_value=session), \
                 patch.object(backend, "inventory", return_value=({}, {1: protected_desktop()})), \
                 patch.object(backend, "run", return_value=Mock(returncode=0)), \
                 patch.object(backend, "gate_state", return_value=True), patch.object(backend, "preflight", return_value=report), \
                 patch.object(backend, "audit"), patch.object(backend, "launch_desktop") as launch, \
                 patch.object(backend, "close_targets") as close:
                self.assertEqual(backend.prepare()["state"], "awaiting")
                launch.assert_not_called()
                close.assert_not_called()


if __name__ == "__main__":
    unittest.main()
