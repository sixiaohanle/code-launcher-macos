import Darwin
import Foundation

final class DeviceDebugLog {
    private static let bundleID = Bundle.main.bundleIdentifier ?? "io.github.sixiaohanle.claude-entry"
    private static let logs = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Logs")
    private static let name = "apple-device-debug.jsonl"
    static let shared = DeviceDebugLog(baseDirectory: logs, appID: bundleID)
    static var logURL: URL { logs.appendingPathComponent(bundleID).appendingPathComponent(name) }

    private static let decisions: Set<String> = [
        "matched_service", "no_trusted_host", "lookup_busy", "no_reply_or_timeout",
        "device_or_service_unverified", "port_not_listed",
    ]
    private static let discoveries: Set<String> = [
        "verified", "toolNotVerified", "inventoryUnavailable", "noPairedDevice", "ambiguousDevice",
        "serviceNotFound", "wrongInterface", "probeFailed", "noServiceSocket", "ambiguousPort",
        "deviceChanged", "timedOut",
    ]
    private struct Event: Hashable, Encodable {
        let kind: String
        let reason: String
        var port: Int?
        var allowed: Bool?
        var verifiedPorts: [Int]?
        var interface: String?
        var verifiedPort: Int?
    }
    private struct Entry: Encodable {
        let timestamp: String
        let event: Event
    }
    private enum RateLimitKey: Hashable {
        case decision(port: Int)
        case discovery(Event)
    }
    private let baseDirectory: URL
    private let appID: String
    private let maxBytes: Int
    private let uptime: () -> TimeInterval
    private let writer = DispatchQueue(label: "claudeentry.device-debug-log", qos: .utility)
    private let lock = NSLock()
    private var recent: [RateLimitKey: (event: Event, time: TimeInterval)] = [:]
    private var pending = 0

    init(baseDirectory: URL, appID: String, maxBytes: Int = 512 * 1024,
         uptime: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }) {
        self.baseDirectory = baseDirectory
        self.appID = appID
        self.maxBytes = min(maxBytes, 512 * 1024)
        self.uptime = uptime
    }

    func recordDecision(port: Int, allowed: Bool, reason: String, verifiedPorts: [Int]) {
        guard (1...65535).contains(port), reason.utf8.count < 48, Self.decisions.contains(reason),
              verifiedPorts.count <= 16, verifiedPorts.allSatisfy({ (1...65535).contains($0) }) else { return }
        submit(Event(kind: "decision", reason: reason, port: port, allowed: allowed,
                     verifiedPorts: Set(verifiedPorts).sorted()))
    }

    func recordDiscovery(reason: String, interface: String?, verifiedPort: Int?) {
        guard reason.utf8.count < 48, Self.discoveries.contains(reason) else { return }
        if let interface {
            guard interface.hasPrefix("utun"), (1...5).contains(interface.utf8.count - 4),
                  interface.utf8.dropFirst(4).allSatisfy({ (48...57).contains($0) }) else { return }
        }
        if let verifiedPort, !(1...65535).contains(verifiedPort) { return }
        submit(Event(kind: "discovery", reason: reason, interface: interface, verifiedPort: verifiedPort))
    }

    private func submit(_ event: Event) {
        lock.lock()
        defer { lock.unlock() }
        let now = uptime()
        // A return to a former verdict is a new transition for this port.
        let key = event.port.map { RateLimitKey.decision(port: $0) } ?? .discovery(event)
        let previous = recent[key]
        if let previous, previous.event == event, now - previous.time < 30 { return }
        guard pending < 256 else { return }
        if previous == nil, recent.count >= 512,
           let oldest = recent.min(by: { $0.value.time < $1.value.time }) { recent.removeValue(forKey: oldest.key) }
        recent[key] = (event, now)
        pending += 1
        let date = Date()
        writer.async {
            defer { self.lock.lock(); self.pending -= 1; self.lock.unlock() }
            let entry = Entry(timestamp: ISO8601DateFormatter().string(from: date), event: event)
            if var data = try? JSONEncoder().encode(entry) {
                data.append(0x0a)
                self.append(data)
            }
        }
    }

    func flush() { writer.sync {} }

    private static let directoryFlags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
    private func openDirectory() -> Int32 {
        guard !appID.isEmpty, appID != ".", appID != "..", appID.utf8.count <= 128,
              appID.utf8.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) ||
                                      (97...122).contains($0) || $0 == 45 || $0 == 46 }) else { return -1 }
        var parent = open("/", Self.directoryFlags)
        for part in baseDirectory.pathComponents.dropFirst() {
            guard parent >= 0 else { return -1 }
            let next = openat(parent, part, Self.directoryFlags)
            close(parent)
            parent = next
        }
        guard parent >= 0 else { return -1 }
        defer { close(parent) }
        guard mkdirat(parent, appID, 0o700) == 0 || errno == EEXIST else { return -1 }
        let directory = openat(parent, appID, Self.directoryFlags)
        guard directory >= 0 else { return -1 }
        var info = stat()
        guard fstat(directory, &info) == 0, info.st_uid == geteuid(),
              info.st_mode & 0o7777 == 0o700 || fchmod(directory, 0o700) == 0 else {
            close(directory)
            return -1
        }
        return directory
    }

    // Mark the files we create. An unrelated regular file at a log name is
    // left alone, as are links. These tags only protect against accidental
    // collisions. No diagnostic file participates in authorization.
    private static let marker = "io.github.sixiaohanle.claude-entry.device-debug-format"
    private func openLog(_ name: String, in directory: Int32, create: Bool) -> Int32 {
        let flags = O_WRONLY | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
        var fd: Int32 = -1
        if create {
            fd = openat(directory, name, flags | O_CREAT | O_EXCL, 0o600)
            if fd >= 0 {
                var version: UInt8 = 1
                guard fchmod(fd, 0o600) == 0, fsetxattr(fd, Self.marker, &version, 1, 0, XATTR_CREATE) == 0 else {
                    close(fd)
                    return -1
                }
            } else if errno != EEXIST { return -1 }
        }
        if fd < 0 { fd = openat(directory, name, flags) }
        guard fd >= 0 else { return -1 }
        var info = stat()
        var version: UInt8 = 0
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == geteuid(),
              info.st_nlink == 1, info.st_mode & 0o7777 == 0o600,
              fgetxattr(fd, Self.marker, &version, 1, 0, 0) == 1, version == 1 else { close(fd); return -1 }
        return fd
    }

    private func append(_ line: Data) {
        guard line.count <= maxBytes else { return }
        let dir = openDirectory()
        guard dir >= 0 else { return }
        defer { close(dir) }
        guard flock(dir, LOCK_EX | LOCK_NB) == 0 else { return }
        var fd = openLog(Self.name, in: dir, create: true)
        guard fd >= 0 else { return }
        defer { if fd >= 0 { close(fd) } }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_size <= maxBytes else { return }
        var offset = info.st_size
        if offset + off_t(line.count) > maxBytes {
            let backup = Self.name + ".1"
            var existing = stat()
            if fstatat(dir, backup, &existing, AT_SYMLINK_NOFOLLOW) == 0 {
                let previous = openLog(backup, in: dir, create: false)
                guard previous >= 0 else { return }
                close(previous)
            } else if errno != ENOENT { return }
            var current = stat()
            guard fstatat(dir, Self.name, &current, AT_SYMLINK_NOFOLLOW) == 0,
                  current.st_dev == info.st_dev, current.st_ino == info.st_ino, current.st_nlink == 1,
                  renameat(dir, Self.name, dir, backup) == 0 else { return }
            close(fd)
            fd = openLog(Self.name, in: dir, create: true)
            guard fd >= 0, fstat(fd, &info) == 0, info.st_size == 0 else { return }
            offset = 0
        }
        line.withUnsafeBytes { bytes in
            let n = write(fd, bytes.baseAddress, bytes.count)
            if n > 0 && n != bytes.count { _ = ftruncate(fd, offset) }
        }
    }
}
