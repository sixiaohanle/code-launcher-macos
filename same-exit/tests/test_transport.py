import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


RUNTIME = Path(__file__).resolve().parents[1] / "src"
SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(RUNTIME))
spec = importlib.util.spec_from_file_location("transport_guard_test", SRC / "ccg_guard.py")
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


class ResidentialTransportTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.config = Path(self.directory.name) / "config.json"
        self.config.write_text("{}")
        self.node = "美国住宅-Hysteria2"
        self.state = {
            "deployment": "isolated-http-no-system-tun-change",
            "family": "clash-mihomo",
            "expected_node": self.node,
            "config_path": str(self.config),
            "config_sha256": hashlib.sha256(self.config.read_bytes()).hexdigest(),
            "upstream_port": 19198,
            "controller": {"kind": "unix", "path": "unused.sock"},
        }
        self.proxies = {self.node: {"type": "Hysteria2"}}
        self.session_error = None

    def check(self):
        def controller(_controller, path):
            if path == "/configs":
                return {"mode": "rule", "ipv6": False, "tun": {"enable": False}}
            return {"proxies": self.proxies}

        with patch.object(guard, "check_session_permission", return_value=self.session_error), \
             patch.object(guard, "tcp_open", return_value=True), \
             patch.object(guard, "controller_get", side_effect=controller):
            return guard.check_fast(self.state)

    def test_native_route_requires_one_physical_residential_proxy(self):
        state = self.state | {"expected_ip": guard.FIXED_IP, "expected_region": guard.FIXED_REGION}
        listener = {"name": "claude-residential-only", "type": "http", "listen": "127.0.0.1",
                    "port": 19198, "udp": False, "proxy": self.node}
        proxy = {"name": self.node, "type": "hysteria2", "server": "198.51.100.17", "port": 443,
                 "skip-cert-verify": False, "fingerprint": "abc"}
        config = {"mixed-port": 0, "bind-address": "127.0.0.1", "interface-name": "en1",
                  "allow-lan": False, "ipv6": False, "tun": {"enable": False}, "mode": "rule",
                  "rules": ["MATCH,REJECT"], "external-controller-unix": "unused.sock", "profile": {},
                  "log-level": "warning", "listeners": [listener], "proxies": [proxy]}
        self.assertTrue(guard.valid_native_residential_config(state, config))
        for fields in ({"interface-name": "utun8"}, {"proxies": [proxy, proxy]},
                       {"rules": ["MATCH,DIRECT"]}, {"proxies": [proxy | {"dialer-proxy": "DIRECT"}]},
                       {"proxies": [proxy | {"server": guard.DEDICATED_SERVER_IP}]},
                       {"listeners": [listener | {"proxy": "DIRECT"}]}):
            with self.subTest(fields=fields):
                self.assertFalse(guard.valid_native_residential_config(state, config | fields))

    def test_pinned_hysteria2_is_allowed(self):
        self.assertIsNone(self.check())

    def test_pinned_trojan_still_supports_deliberate_rollback(self):
        self.state["expected_node"] = "美国住宅-Trojan"
        self.proxies = {"美国住宅-Trojan": {"type": "Trojan"}}
        self.assertIsNone(self.check())

    def test_jakarta_requires_trojan_transport(self):
        node = "印尼雅加达-Trojan"
        self.state["expected_node"] = node
        self.proxies = {node: {"type": "Trojan"}}
        self.assertIsNone(self.check())
        self.proxies[node]["type"] = "Hysteria2"
        self.assertIsNotNone(self.check())

    def test_jakarta_hysteria2_uses_its_exact_transport(self):
        node = "印尼雅加达-Hysteria2"
        self.state["expected_node"] = node
        self.proxies = {node: {"type": "Hysteria2"}}
        self.assertIsNone(self.check())
        self.proxies[node]["type"] = "Trojan"
        self.assertIsNotNone(self.check())

    def test_jakarta_reality_uses_its_exact_transport(self):
        node = "印尼雅加达-Reality"
        self.state["expected_node"] = node
        self.proxies = {node: {"type": "Vless"}}
        self.assertIsNone(self.check())
        self.proxies[node]["type"] = "Hysteria2"
        self.assertIsNotNone(self.check())

    def test_node_name_with_wrong_transport_is_rejected(self):
        self.proxies[self.node]["type"] = "Direct"
        self.assertIsNotNone(self.check())

    def test_unapproved_node_is_rejected(self):
        self.state["expected_node"] = "Other Hysteria2"
        self.proxies = {"Other Hysteria2": {"type": "Hysteria2"}}
        self.assertIsNotNone(self.check())

    def test_config_change_still_blocks_the_route(self):
        self.config.write_text(json.dumps({"changed": True}))
        self.assertIsNotNone(self.check())

    def test_closed_session_still_blocks_the_route(self):
        self.session_error = "Session closed"
        self.assertEqual(self.check(), self.session_error)


if __name__ == "__main__":
    unittest.main()
