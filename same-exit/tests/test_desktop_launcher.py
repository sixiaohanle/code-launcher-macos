import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "src" / "launch.py"
spec = importlib.util.spec_from_file_location("desktop_only_launcher", SOURCE)
launcher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(launcher)


class DesktopLauncherTests(unittest.TestCase):
    def test_cli_mode_is_rejected_before_network_or_process_launch(self):
        with patch.object(sys, "argv", [str(SOURCE), "code"]), \
             patch.object(launcher, "ready") as ready, \
             patch.object(launcher.os, "execve") as launch:
            self.assertEqual(launcher.main(), 64)
            ready.assert_not_called()
            launch.assert_not_called()

    def test_desktop_starts_with_fixed_proxy_after_gate_check(self):
        environment = {"HTTP_PROXY": launcher.PROXY}
        with patch.object(sys, "argv", [str(SOURCE), "desktop"]), \
             patch.object(launcher, "ready") as ready, \
             patch.object(launcher, "environment", return_value=environment), \
             patch.object(launcher.os, "execve") as launch:
            launcher.main()
            ready.assert_called_once()
            executable, args, env = launch.call_args.args
            self.assertEqual(executable, "/Applications/Claude.app/Contents/MacOS/Claude")
            self.assertIn("--proxy-server=" + launcher.PROXY, args)
            self.assertFalse(any(arg.startswith("--host-resolver-rules") for arg in args))
            self.assertIn("--disable-quic", args)
            self.assertEqual(env, environment)

    def test_caller_cannot_override_resolver_or_proxy_flags(self):
        for override in ("--host-resolver-rules=MAP * SERVFAIL", "--proxy-server=direct://"):
            with self.subTest(override=override), patch.object(sys, "argv", [str(SOURCE), "desktop", override]), \
                 patch.object(launcher, "ready") as ready, patch.object(launcher.os, "execve") as launch:
                self.assertEqual(launcher.main(), 64)
                ready.assert_not_called()
                launch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
