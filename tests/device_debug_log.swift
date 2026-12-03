import Darwin
import Foundation

@main
enum DeviceDebugLogTests {
    static func main() throws {
        let fm = FileManager.default
        // macOS exposes /var through a symlink; the writer requires real directory components.
        guard let resolved = realpath(fm.temporaryDirectory.path, nil) else { fatalError("temporary directory missing") }
        defer { free(resolved) }
        let base = URL(fileURLWithPath: String(cString: resolved)).appendingPathComponent(UUID().uuidString)
        try fm.createDirectory(at: base, withIntermediateDirectories: false)
        defer { try? fm.removeItem(at: base) }
        let name = "apple-device-debug.jsonl"
        func file(_ id: String) -> URL { base.appendingPathComponent(id).appendingPathComponent(name) }
        func entries(_ url: URL) throws -> [[String: Any]] {
            let data = try Data(contentsOf: url)
            precondition(data.last == 10)
            return try data.split(separator: 10).map { try JSONSerialization.jsonObject(with: Data($0)) as! [String: Any] }
        }
        func mode(_ url: URL) throws -> Int {
            try fm.attributesOfItem(atPath: url.path)[.posixPermissions] as! Int
        }
        var now: TimeInterval = 100
        let log = DeviceDebugLog(baseDirectory: base, appID: "normal", uptime: { now })
        func decision(_ logger: DeviceDebugLog, port: Int = 51042) {
            logger.recordDecision(port: port, allowed: true, reason: "matched_service", verifiedPorts: [51042])
        }
        decision(log)
        decision(log)
        log.recordDecision(port: 51043, allowed: false, reason: "port_not_listed", verifiedPorts: [51042, 51042])
        log.recordDiscovery(reason: "verified", interface: "utun9", verifiedPort: 51042)
        log.recordDiscovery(reason: "noPairedDevice", interface: nil, verifiedPort: nil)
        log.recordDecision(port: 0, allowed: true, reason: "matched_service", verifiedPorts: [])
        log.recordDecision(port: 65536, allowed: true, reason: "matched_service", verifiedPorts: [])
        log.recordDecision(port: 1, allowed: false, reason: "fd00::1", verifiedPorts: [])
        log.recordDecision(port: 1, allowed: false, reason: "port_not_listed", verifiedPorts: [-1])
        log.recordDiscovery(reason: "verified", interface: "utun9\nprivate", verifiedPort: 44)
        log.recordDiscovery(reason: "verified", interface: nil, verifiedPort: -10)
        log.recordDiscovery(reason: "unknownDevice42", interface: nil, verifiedPort: nil)
        log.flush()
        now += 31
        decision(log)
        log.flush()
        let rows = try entries(file("normal"))
        precondition(rows.count == 5)
        for record in rows {
            precondition(Set(record.keys) == ["timestamp", "event"])
            let date = ISO8601DateFormatter().date(from: record["timestamp"] as! String)!
            precondition(abs(date.timeIntervalSinceNow) < 30)
        }
        let events = rows.map { $0["event"] as! [String: Any] }
        precondition(events.map { $0["reason"] as! String } ==
            ["matched_service", "port_not_listed", "verified", "noPairedDevice", "matched_service"])
        precondition(events[1]["allowed"] as? Bool == false && events[1]["port"] as? Int == 51043)
        precondition(events[1]["verifiedPorts"] as? [Int] == [51042])
        precondition(events[2]["interface"] as? String == "utun9" && events[2]["verifiedPort"] as? Int == 51042)
        let logMode = try mode(file("normal")), directoryMode = try mode(file("normal").deletingLastPathComponent())
        precondition(logMode == 0o600 && directoryMode == 0o700)
        let reopened = DeviceDebugLog(baseDirectory: base, appID: "normal")
        decision(reopened, port: 51044)
        reopened.flush()
        let restored = try entries(file("normal"))
        precondition(restored.count == rows.count + 1)

        let changes = DeviceDebugLog(baseDirectory: base, appID: "transitions", uptime: { 500 })
        func verdict(_ port: Int, _ allowed: Bool, _ verified: [Int]) {
            changes.recordDecision(port: port, allowed: allowed,
                                   reason: allowed ? "matched_service" : "port_not_listed", verifiedPorts: verified)
        }
        verdict(51042, true, [51042])
        verdict(51043, false, [51042])
        verdict(51042, false, [51044])
        verdict(51043, false, [51042]) // An unchanged, interleaved port stays quiet.
        verdict(51042, false, [51045])
        verdict(51042, false, [51044]) // Same verdict, but the verified port has changed back.
        verdict(51042, true, [51042])
        verdict(51042, true, [51042])
        changes.flush()
        let transitions = try entries(file("transitions")).map { $0["event"] as! [String: Any] }
        precondition(transitions.map { $0["port"] as! Int } == [51042, 51043, 51042, 51042, 51042, 51042])
        precondition(transitions.map { $0["allowed"] as! Bool } == [true, false, false, false, false, true])
        precondition(transitions.map { $0["verifiedPorts"] as! [Int] } ==
            [[51042], [51042], [51044], [51045], [51044], [51042]])

        let rotated = DeviceDebugLog(baseDirectory: base, appID: "rotation", maxBytes: 600)
        DispatchQueue.concurrentPerform(iterations: 100) { i in
            rotated.recordDecision(port: i + 1, allowed: false, reason: "port_not_listed", verifiedPorts: [51042])
        }
        rotated.flush()
        let directory = file("rotation").deletingLastPathComponent()
        let names = try fm.contentsOfDirectory(atPath: directory.path)
        precondition(Set(names) == [name, name + ".1"])
        for n in names {
            let url = directory.appendingPathComponent(n)
            let data = try Data(contentsOf: url), parsed = try entries(url), permissions = try mode(url)
            precondition(data.count <= 600 && permissions == 0o600 && !parsed.isEmpty)
        }

        let sentinel = base.appendingPathComponent("unrelated")
        let untouched = Data("leave intact".utf8)
        try untouched.write(to: sentinel)
        let guardedRotation = DeviceDebugLog(baseDirectory: base, appID: "guarded", maxBytes: 320)
        decision(guardedRotation, port: 100)
        guardedRotation.flush()
        let backup = file("guarded").appendingPathExtension("1")
        try fm.createSymbolicLink(at: backup, withDestinationURL: sentinel)
        for port in 101...108 { decision(guardedRotation, port: port) }
        guardedRotation.flush()
        let backupTarget = try fm.destinationOfSymbolicLink(atPath: backup.path)
        let retained = try entries(file("guarded"))
        precondition(backupTarget == sentinel.path && retained.count <= 2)
        for id in ["symlink", "hardlink", "unrelated", "directoryLink"] {
            // The directory collision test links to an external folder containing a payload.
            let folder = base.appendingPathComponent("fixture-" + id)
            if id == "directoryLink" {
                let elsewhere = base.appendingPathComponent("elsewhere")
                try fm.createDirectory(at: elsewhere, withIntermediateDirectories: false)
                try fm.createSymbolicLink(at: folder, withDestinationURL: elsewhere)
            } else {
                try fm.createDirectory(at: folder, withIntermediateDirectories: false)
                let target = folder.appendingPathComponent(name)
                if id == "symlink" { try fm.createSymbolicLink(at: target, withDestinationURL: sentinel) }
                if id == "hardlink" { try fm.linkItem(at: sentinel, to: target) }
                if id == "unrelated" { try untouched.write(to: target); try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: target.path) }
            }
            let protected = DeviceDebugLog(baseDirectory: base, appID: folder.lastPathComponent)
            decision(protected)
            protected.flush()
            if id == "directoryLink" {
                precondition(!fm.fileExists(atPath: folder.appendingPathComponent(name).path))
            } else {
                let after = try Data(contentsOf: folder.appendingPathComponent(name))
                precondition(after == untouched)
            }
        }
        let after = try Data(contentsOf: sentinel)
        precondition(after == untouched)
        print("Device debug log passed timestamp, field filtering, rate limiting, concurrency, rotation and file protection checks")
    }
}
