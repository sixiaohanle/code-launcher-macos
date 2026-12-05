"""Drive the private entry state machine without a window, back end, or live permit."""
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
DRIVER = r"""
final class SimulatedEntry: AppDelegate {
    typealias Reply = ([String: Any]) -> Void
    var calls: [String] = []
    var replies = [String: Reply]()
    override func operation(_ mode: String, completion: @escaping Reply) {
        precondition(replies[mode] == nil, "Overlapping operation: " + mode)
        calls.append(mode)
        replies[mode] = completion
    }
    override func writePermit(_ value: Bool) throws {}
    func answer(_ mode: String, _ result: [String: Any]) {
        guard let reply = replies.removeValue(forKey: mode) else { fatalError("No request: " + mode) }
        reply(result)
    }
    func finishCheck() {
        answer("prepare", ["ok": true, "expires": Date().timeIntervalSince1970 + 60,
                           "preflight": ["status": "passed", "ip": fixedExitIP, "region": fixedExitRegion]])
        precondition(phase == "awaiting" && !busy)
    }
}

let app = SimulatedEntry()
app.enterButton = NSButton()
app.exitButton = NSButton()
app.enter()
precondition(app.calls == ["prepare"])
app.refresh()
app.refresh()
precondition(app.calls == ["prepare", "progress"])
app.answer("progress", ["ok": true, "stage": "dns"])
precondition(app.statusLabel.stringValue.contains("正在验证 DNS"))
app.refresh()
app.answer("progress", ["ok": true, "stage": "backup"])
precondition(app.statusLabel.stringValue.contains("备用协议"))
app.refresh()
app.finishCheck()
app.answer("progress", ["ok": true, "stage": "services"])
precondition(app.statusLabel.stringValue == "网络检查通过")
let owner = app.sessionID
let token = app.probeToken

// Even if an older status query is pending, expiry starts one fresh prepare.
app.refresh()
app.confirmationExpires = 0
app.refresh()
app.refresh()
precondition(app.calls.filter { $0 != "progress" } == ["prepare", "status-v2", "prepare"])
precondition(app.phase == "checking" && app.exitButton.isEnabled)
precondition(app.sessionID == owner && app.probeToken != token)
app.finishCheck()
app.answer("status-v2", ["ok": false, "desktop": false])
precondition(app.phase == "awaiting" && app.statusLabel.stringValue == "网络检查通过")
precondition(!app.calls.contains("confirm") && !app.calls.contains("stop"))

// A click after expiry and a backend expiry on the boundary both return to waiting.
app.confirmationExpires = 0
app.enter()
precondition(app.calls.last == "prepare")
app.finishCheck()
app.enter()
precondition(app.calls.last == "confirm")
app.answer("confirm", ["ok": false, "state": "confirmation_expired"])
precondition(app.calls.last == "prepare" && app.phase == "checking")
app.finishCheck()
precondition(!app.calls.contains("stop") && app.calls.filter { $0 == "confirm" }.count == 1)

// Cancel while renewal is still being processed. Its late reply has no effect.
app.confirmationExpires = 0
app.refresh()
app.exitSession()
precondition(app.calls.last == "stop" && app.phase == "off" && !app.active)
app.answer("stop", ["ok": true])
app.answer("prepare", ["ok": true])
precondition(app.phase == "off" && !app.active && !app.busy)
app.refresh()
app.enter()
precondition(app.sessionID != owner)
app.finishCheck()
app.answer("status-v2", ["ok": false, "desktop": false])
precondition(app.phase == "awaiting" && app.statusLabel.stringValue == "网络检查通过")

// A late no-window result from an earlier entered session cannot close this one.
app.phase = "entered"
app.refresh()
app.exitSession()
app.answer("stop", ["ok": true])
app.enter()
app.finishCheck()
app.phase = "entered"
let before = app.calls
app.answer("status-v2", ["ok": true, "desktop": false, "browser": false])
precondition(app.calls == before && app.phase == "entered" && app.active)

// Real validation failure still closes the gate; quitting never renews.
app.phase = "awaiting"
app.confirmationExpires = 0
app.refresh()
app.answer("prepare", ["ok": false, "message": "出口不符"])
precondition(app.calls.last == "stop" && !app.active)
app.answer("stop", ["ok": true])
app.phase = "awaiting"
app.active = true
app.quitting = true
let stopped = app.calls
app.refresh()
app.enter()
precondition(app.calls == stopped)
"""


class EntryRefreshTests(unittest.TestCase):
    def test_automatic_renewal_manual_confirmation_and_stale_callbacks(self):
        # Compile the production delegate verbatim except for the final modifier,
        # replacing only its two I/O methods by subclass overrides. Exclude the
        # application bootstrap so no workspace app, window or service starts.
        delegate, bootstrap = (ROOT / "src/main.swift").read_text().split(
            "let application = NSApplication.shared", 1)
        self.assertIn("application.run()", bootstrap)
        delegate = delegate.replace("final class AppDelegate:", "class AppDelegate:", 1)
        build = ROOT / "build"
        build.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=build) as temporary:
            folder = Path(temporary)
            main = folder / "main.swift"
            main.write_text(delegate + DRIVER)
            executable = folder / "entry-refresh"
            subprocess.run(["xcrun", "swiftc", "-swift-version", "5", "-D", "CLAUDE_RESIDENTIAL_ENTRY",
                            "-module-cache-path", str((build / "module-cache").resolve()),
                            str(ROOT / "src/CageEntry.swift"), str(main), "-o", str(executable)], check=True)
            subprocess.run([str(executable)], check=True, timeout=15)


if __name__ == "__main__":
    unittest.main()
