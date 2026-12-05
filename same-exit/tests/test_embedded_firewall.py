"""Exercise the shipped policy with real audit tokens, without loading an extension."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

PROJECT = Path(__file__).resolve().parents[1]


class EmbeddedFirewallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        (PROJECT / "build").mkdir(exist_ok=True)

    def test_policy_and_live_parent_attribution(self):
        build = PROJECT / "build"
        build.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=build) as temporary:
            root = Path(temporary)
            tool = root / "tool"
            source = PROJECT / "src/firewall"
            subprocess.run(["xcrun", "clang", "-fobjc-arc", "-I", str(source),
                            str(source / "EgressPolicy.m"), str(PROJECT / "tests/firewall_policy.m"),
                            "-framework", "Foundation", "-framework", "Security", "-lbsm",
                            "-o", str(tool)], check=True)
            managed = root / "managed"
            managed.mkdir()
            shutil.copy2(tool, managed / "parent")
            subprocess.run([str(tool)], check=True)
            subprocess.run([str(managed / "parent"), "parent", str(managed) + "/"], check=True)

    def test_onboarding_decisions_and_signed_discovery(self):
        with tempfile.TemporaryDirectory(dir=PROJECT / "build") as temporary:
            tool = Path(temporary) / "onboarding"
            portable = PROJECT / "src/portable"
            subprocess.run(["xcrun", "swiftc", "-swift-version", "5", "-module-cache-path", str((PROJECT / "build/module-cache").resolve()),
                            str(PROJECT / "src/ClaudeDiscovery.swift"), str(PROJECT / "src/EntryFirewall.swift"),
                            str(PROJECT / "src/AppleDeviceResolver.swift"), str(PROJECT / "src/DeviceDebugLog.swift"),
                            str(PROJECT / "src/PublicDesktopEntry.swift"), str(PROJECT / "src/FirewallProbe.swift"), str(portable / "LauncherSupport.swift"),
                            str(portable / "ProxyGate.swift"), str(PROJECT / "tests/firewall_onboarding.swift"),
                            "-o", str(tool)], check=True)
            args = [str(tool)]
            if Path("/Applications/Claude.app").is_dir():
                args.append("/Applications/Claude.app")
            subprocess.run(args, check=True, timeout=35)

    def test_device_resolver_xpc_round_trip(self):
        build = PROJECT / "build"
        with tempfile.TemporaryDirectory(dir=build) as temporary:
            obj = Path(temporary) / "peer.o"
            executable = Path(temporary) / "xpc-check"
            subprocess.run(["xcrun", "clang", "-fobjc-arc", "-I", str(PROJECT / "src/firewall"),
                            "-c", str(PROJECT / "tests/firewall_device_xpc.m"), "-o", str(obj)], check=True)
            subprocess.run(["xcrun", "swiftc", "-parse-as-library", "-swift-version", "5",
                            "-module-cache-path", str((build / "module-cache").resolve()),
                            str(PROJECT / "src/AppleDeviceResolver.swift"), str(PROJECT / "src/DeviceDebugLog.swift"),
                            str(PROJECT / "tests/firewall_device_xpc.swift"),
                            str(obj), "-framework", "Security", "-o", str(executable)], check=True)
            subprocess.run([str(executable)], check=True, timeout=15)

    def test_private_device_log_files(self):
        build = PROJECT / "build"
        with tempfile.TemporaryDirectory(dir=build) as temporary:
            executable = Path(temporary) / "log-check"
            subprocess.run(["xcrun", "swiftc", "-swift-version", "5", "-module-cache-path", str((build / "module-cache").resolve()),
                            str(PROJECT / "src/DeviceDebugLog.swift"), str(PROJECT / "tests/device_debug_log.swift"),
                            "-o", str(executable)], check=True)
            subprocess.run([str(executable)], check=True, timeout=20)

    def test_gate_identity_and_live_socket_ownership(self):
        with tempfile.TemporaryDirectory(dir=PROJECT / "build") as temporary:
            root = Path(temporary)
            verifier = root / "verify"
            source = PROJECT / "src/firewall"
            subprocess.run(["xcrun", "clang", "-fobjc-arc", "-I", str(source), str(source / "GateListener.m"),
                            str(PROJECT / "tests/firewall_listener.m"), "-lbsm", "-framework", "Foundation", "-framework", "Security",
                            "-o", str(verifier)], check=True)
            subprocess.run([str(verifier)], check=True)
            swift = root / "owned-listener"
            portable = PROJECT / "src/portable"
            subprocess.run(["xcrun", "swiftc", "-swift-version", "5", "-module-cache-path", str((PROJECT / "build/module-cache").resolve()),
                            str(portable / "ProxyGate.swift"), str(portable / "LauncherSupport.swift"),
                            str(PROJECT / "src/FirewallProbe.swift"), str(PROJECT / "tests/firewall_proxy_fixture.swift"), "-o", str(swift)], check=True)
            subprocess.run([str(swift), str(verifier)], check=True, timeout=15)
            # The private gate explicitly uses the python.org 3.12 macOS build.
            python = Path("/Library/Frameworks/Python.framework/Versions/3.12/bin/python3")
            if python.is_file():
                script = root / "fixture.py"
                script.write_text("import socket, sys\ns = socket.socket()\ns.bind(('127.0.0.1', 0))\n"
                                  "s.listen(1)\nprint(s.getsockname()[1], flush=True)\nsys.stdin.read(1)\n")
                with subprocess.Popen([str(python), str(script)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      text=True) as child:
                    try:
                        port = child.stdout.readline().strip()
                        subprocess.run([str(verifier), str(child.pid), port, str(script)], check=True)
                    finally:
                        child.stdin.close()
