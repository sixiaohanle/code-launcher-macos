"""Local targets must never open a residential upstream connection."""
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
spec = importlib.util.spec_from_file_location("lan_target_gate", SRC / "ccg_gate.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class LocalTargetTests(unittest.TestCase):
    def test_public_https_hosts_remain_allowed(self):
        for host in ("claude.ai", "api.anthropic.com", "www.cloudflare.com.", "1.1.1.1"):
            with self.subTest(host=host):
                self.assertTrue(gate.is_public_target(host))

    def test_local_and_non_public_addresses_are_blocked(self):
        hosts = ("phone.local", "PHONE.LOCAL.", "phone.lan", "localhost", "phone",
                 "computer.localhost", "computer.localdomain", "home.arpa", "router.home.arpa",
                 "127.0.0.1", "10.1.2.3", "172.16.1.2", "192.168.2.3", "169.254.1.2",
                 "0.0.0.0", "100.64.1.2", "224.0.0.251", "::1", "2606:4700:4700::1111")
        for host in hosts:
            with self.subTest(host=host):
                self.assertFalse(gate.is_public_target(host))

    def test_lan_requests_cannot_reach_upstream(self):
        for target in ("phone.local:49152", "192.168.1.1:443"):
            with self.subTest(target=target), \
                 patch.object(gate, "run_guard", return_value=(True, "")), \
                 patch.object(gate.socket, "create_connection") as connect:
                gate.safe_event.set()
                try:
                    client = Mock()
                    client.recv.return_value = ("CONNECT " + target + " HTTP/1.1\r\n\r\n").encode()
                    gate.relay(client, ("127.0.0.1", 1))
                    connect.assert_not_called()
                    self.assertIn(b"403 Local target blocked", client.sendall.call_args.args[0])
                finally:
                    gate.safe_event.clear()


if __name__ == "__main__":
    unittest.main()
