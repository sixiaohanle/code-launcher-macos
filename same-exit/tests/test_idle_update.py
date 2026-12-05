import importlib.util
import json
import tempfile
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

SOURCE = Path(__file__).resolve().parents[1] / "tools/install_when_idle.py"
spec = importlib.util.spec_from_file_location("idle_update_test", SOURCE)
updater = importlib.util.module_from_spec(spec)
spec.loader.exec_module(updater)


def inactive_services(args, **kwargs):
    if args[0] == "/bin/ps":
        return Mock(returncode=0, stdout="")
    if args[1] == "print-disabled":
        return Mock(returncode=0, stdout="\n".join('"'+name+'" => true' for name in updater.LABELS))
    return Mock(returncode=113, stdout="", stderr="Could not find service")


class IdleUpdateTests(unittest.TestCase):
    def test_active_entry_always_defers_update(self):
        process = str(updater.APP / "Contents/MacOS/ClaudeEntry")
        with patch.object(updater.subprocess, "run", return_value=Mock(returncode=0, stdout=process+"\n")), \
             patch.object(updater.socket, "create_connection") as connect:
            self.assertFalse(updater.idle())
            connect.assert_not_called()

    def test_live_permission_always_defers_update(self):
        with patch.object(updater.subprocess, "run", return_value=Mock(returncode=0, stdout="")), \
             patch.object(updater.Path, "read_text", return_value='{"active":true}'), \
             patch.object(updater.socket, "create_connection") as connect:
            self.assertFalse(updater.idle())
            connect.assert_not_called()

    def test_listening_network_defers_update(self):
        with patch.object(updater.subprocess, "run", side_effect=inactive_services), \
             patch.object(updater.Path, "read_text", return_value='{"active":false}'), \
             patch.object(updater.socket, "create_connection") as connect:
            self.assertFalse(updater.idle())

    def test_only_confirmed_idle_state_allows_update(self):
        with patch.object(updater.subprocess, "run", side_effect=inactive_services), \
             patch.object(updater.Path, "read_text", return_value='{"active":false}'), \
             patch.object(updater.socket, "create_connection", side_effect=ConnectionRefusedError()):
            self.assertTrue(updater.idle())

    def test_uncertain_port_state_defers_update(self):
        with patch.object(updater.subprocess, "run", side_effect=inactive_services), \
             patch.object(updater.Path, "read_text", return_value='{"active":false}'), \
             patch.object(updater.socket, "create_connection", side_effect=TimeoutError()):
            self.assertFalse(updater.idle())

    def test_keepalive_service_not_disabled_defers_update(self):
        with patch.object(updater.subprocess, "run", return_value=Mock(returncode=0, stdout="")), \
             patch.object(updater.Path, "read_text", return_value='{"active":false}'), \
             patch.object(updater.socket, "create_connection") as connect:
            self.assertFalse(updater.idle())
            connect.assert_not_called()

    def test_macos_disabled_word_allows_confirmed_idle_update(self):
        def real_macos_output(args, **kwargs):
            result = inactive_services(args, **kwargs)
            if args[1] == "print-disabled":
                result.stdout = result.stdout.replace("true", "disabled")
            return result

        with patch.object(updater.subprocess, "run", side_effect=real_macos_output), \
             patch.object(updater.Path, "read_text", return_value='{"active":false}'), \
             patch.object(updater.socket, "create_connection", side_effect=ConnectionRefusedError()):
            self.assertTrue(updater.idle())

    def test_ambiguous_or_enabled_service_states_defer_update(self):
        for state in ("enabled", "false", "disabled-extra", "true-extra", "unknown"):
            def ambiguous_output(args, **kwargs):
                result = inactive_services(args, **kwargs)
                if args[1] == "print-disabled":
                    result.stdout = result.stdout.replace("true", state)
                return result

            with self.subTest(state=state), \
                 patch.object(updater.subprocess, "run", side_effect=ambiguous_output), \
                 patch.object(updater.Path, "read_text", return_value='{"active":false}'), \
                 patch.object(updater.socket, "create_connection") as connect:
                self.assertFalse(updater.idle())
                connect.assert_not_called()

    def test_update_owns_its_backup_and_restores_both_parts_on_verification_error(self):
        for fail_after_swap in (False, True):
            with self.subTest(fail_after_swap=fail_after_swap), tempfile.TemporaryDirectory() as directory:
                base = Path(directory)
                guard = base / "guard"
                folder = guard / "updates" / "new"
                previous = folder.parent / "previous-entry.app"
                runtime = guard / "runtime"
                app = base / "Claude专用入口.app"
                payload = folder / app.name
                for path in (runtime, previous, app, payload, folder / "runtime"):
                    path.mkdir(parents=True)
                (previous / "marker").write_text("historical")
                (app / "entry").write_text("old")
                (runtime / "backend.py").write_text("old runtime")
                (payload / "entry").write_text("new")
                (folder / "runtime" / "backend.py").write_text("new runtime")
                files = [app.name + "/entry", "runtime/backend.py"]
                (folder / "manifest.json").write_text(json.dumps({
                    "runtime_files": ["backend.py"],
                    "installed_hashes": {str(app / "entry"): updater.digest(app / "entry")},
                    "payload_hashes": {key: updater.digest(folder / key) for key in files}
                }))
                def verify(path):
                    if fail_after_swap and path == app:
                        raise RuntimeError("simulated installation failure")
                with patch.object(updater, "APP", app), patch.object(updater, "GUARD", guard), patch.object(updater, "verify_app", side_effect=verify):
                    if fail_after_swap:
                        with self.assertRaises(RuntimeError):
                            updater.apply(folder)
                    else:
                        updater.apply(folder)
                self.assertEqual((previous / "marker").read_text(), "historical")
                self.assertEqual((app / "entry").read_text(), "old" if fail_after_swap else "new")
                self.assertEqual((runtime / "backend.py").read_text(), "old runtime" if fail_after_swap else "new runtime")
                if not fail_after_swap:
                    self.assertEqual((folder / "applied-backup" / "previous-entry.app" / "entry").read_text(), "old")
