import Foundation
import OSLog
import Security

@objc(CEDeviceRegistration) protocol DeviceRegistration {
    @objc(registerDeviceResolverWithReply:)
    func registerDeviceResolver(withReply reply: @escaping (Bool) -> Void)
}

@objc(CEDeviceResolving) protocol DeviceResolving {
    @objc(resolveDeviceAddress:withReply:)
    func resolveDeviceAddress(_ address: String, withReply reply: @escaping (Data) -> Void)

    @objc(recordDeviceDecisionOnPort:allowed:reason:verifiedPorts:)
    func recordDeviceDecision(onPort port: Int, allowed: Bool, reason: String, verifiedPorts: Data)
}

enum AppleDeviceFailure: String, Error {
    case toolNotVerified, inventoryUnavailable, noPairedDevice, ambiguousDevice, serviceNotFound
    case wrongInterface, probeFailed, noServiceSocket, ambiguousPort, deviceChanged, timedOut
}

enum AppleDeviceEvent: Hashable {
    case denied(AppleDeviceFailure)
    case verified(interface: String, port: Int)
}

final class AppleDeviceLog {
    private let logger = Logger(subsystem: Bundle.main.bundleIdentifier ?? "io.github.sixiaohanle.claude-entry",
                                category: "AppleDeviceDebug")
    private let lock = NSLock()
    private var recent = [AppleDeviceEvent: TimeInterval]()

    func shouldRecord(_ event: AppleDeviceEvent, at now: TimeInterval) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if let last = recent[event], now - last < 30 { return false }
        recent = recent.filter { now - $0.value < 30 }
        if recent.count >= 64, let oldest = recent.min(by: { $0.value < $1.value })?.key {
            recent.removeValue(forKey: oldest)
        }
        recent[event] = now
        return true
    }

    func record(_ event: AppleDeviceEvent) {
        guard shouldRecord(event, at: ProcessInfo.processInfo.systemUptime) else { return }
        switch event {
        case let .verified(interface, port):
            logger.notice("event=deviceEndpoint result=verified service=com.apple.coredevice.appservice interface=\(interface, privacy: .public) tcpPort=\(port, privacy: .public)")
            DeviceDebugLog.shared.recordDiscovery(reason: "verified", interface: interface, verifiedPort: port)
        case .denied(let failure):
            DeviceDebugLog.shared.recordDiscovery(reason: failure.rawValue, interface: nil, verifiedPort: nil)
            logger.notice("event=deviceEndpoint result=\(failure.rawValue, privacy: .public) service=com.apple.coredevice.appservice")
        }
    }

    static func decodePorts(_ data: Data) -> [Int]? {
        guard data.count <= 256,
              let items = try? JSONSerialization.jsonObject(with: data) as? [NSNumber],
              items.count <= 16 else { return nil }
        var ports = [Int]()
        for value in items {
            guard CFGetTypeID(value) != CFBooleanGetTypeID(),
                  ["c", "C", "s", "S", "i", "I", "l", "L", "q", "Q"].contains(String(cString: value.objCType)),
                  (1...65535).contains(value.int64Value) else { return nil }
            ports.append(value.intValue)
        }
        return ports
    }

    func decision(port: Int, allowed: Bool, reason: String, verifiedPorts: Data) {
        guard (1...65535).contains(port), verifiedPorts.count <= 256,
              ["matched_service", "no_trusted_host", "lookup_busy", "no_reply_or_timeout",
               "device_or_service_unverified", "port_not_listed"].contains(reason) else { return }
        guard let ports = Self.decodePorts(verifiedPorts) else { return }
        // The recorder applies its bounded queue before any file I/O.
        DeviceDebugLog.shared.recordDecision(port: port, allowed: allowed, reason: reason, verifiedPorts: ports)
    }
}

/// The host exposes only a read-only inventory. The peer cannot supply a command, device identifier, port, or filesystem path.
/// Its proposed IPv6 address must match Apple’s connected physical device inventory.
final class AppleDeviceResolver: NSObject, DeviceResolving {
    private let events = AppleDeviceLog()
    private var available = false
    private var connection: NSXPCConnection?
    private var retry: DispatchWorkItem?
    private var retryDelay = 1.0
    // Normally one physical device is active. Two independent lookups can finish
    // within the filter’s deadline when a phone and a tablet test concurrently.
    private let work: OperationQueue = {
        let queue = OperationQueue()
        queue.name = "apple-device-endpoint-discovery"
        queue.qualityOfService = .userInitiated
        queue.maxConcurrentOperationCount = 2
        return queue
    }()

    // Lifecycle and XPC reconnect state are owned by the main queue.
    func setAvailable(_ enabled: Bool) {
        guard available != enabled else { return }
        available = enabled
        retry?.cancel()
        retry = nil
        retryDelay = 1
        if enabled {
            connect()
        } else {
            let previous = connection
            connection = nil
            previous?.invalidate()
        }
    }

    private func connect() {
        guard available, connection == nil, let host = Bundle.main.bundleIdentifier else { return }
        var ownCode: SecCode?
        var staticCode: SecStaticCode?
        var info: CFDictionary?
        guard SecCodeCopySelf([], &ownCode) == errSecSuccess, let ownCode,
              SecCodeCopyStaticCode(ownCode, [], &staticCode) == errSecSuccess, let staticCode,
              SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let team = (info as? [String: Any])?[kSecCodeInfoTeamIdentifier as String] as? String,
              !team.isEmpty else { return }
        let peer = NSXPCConnection(machServiceName: "\(team).\(host).filter", options: .privileged)
        let filterID = host + ".firewall"
        peer.setCodeSigningRequirement("anchor apple generic and certificate leaf[subject.OU] = \"\(team)\" and identifier \"\(filterID)\"")
        peer.exportedInterface = NSXPCInterface(with: DeviceResolving.self)
        peer.exportedObject = self
        peer.remoteObjectInterface = NSXPCInterface(with: DeviceRegistration.self)
        let lost: () -> Void = { [weak self, weak peer] in
            DispatchQueue.main.async {
                guard let self, let peer, self.connection === peer else { return }
                self.connection = nil
                peer.invalidate()
                guard self.available else { return }
                let retry = DispatchWorkItem { [weak self] in self?.connect() }
                self.retry = retry
                DispatchQueue.main.asyncAfter(deadline: .now() + self.retryDelay, execute: retry)
                self.retryDelay = min(self.retryDelay * 2, 30)
            }
        }
        peer.interruptionHandler = lost
        peer.invalidationHandler = lost
        connection = peer
        peer.resume()
        let service = peer.remoteObjectProxyWithErrorHandler { _ in lost() } as? DeviceRegistration
        service?.registerDeviceResolver { [weak self, weak peer] accepted in
            if !accepted { lost(); return }
            DispatchQueue.main.async {
                guard let self, let peer, self.connection === peer else { return }
                self.retryDelay = 1
            }
        }
    }

    func resolveDeviceAddress(_ address: String, withReply reply: @escaping (Data) -> Void) {
        let deadline = DispatchTime.now() + 4
        work.addOperation { [events] in
            reply(AppleDeviceInventory.snapshot(address: address, by: deadline, report: events.record))
        }
    }

    func recordDeviceDecision(onPort port: Int, allowed: Bool, reason: String, verifiedPorts: Data) {
        events.decision(port: port, allowed: allowed, reason: reason, verifiedPorts: verifiedPorts)
    }
}

enum AppleDeviceInventory {
    private static let controller = "/Library/Developer/PrivateFrameworks/CoreDevice.framework/Versions/A/Resources/bin/devicectl"
    private static let remote = "/usr/libexec/remotectl"
    private static let empty = Data("[]".utf8)

    struct Device {
        let identifier: UUID
        let udid: String
        let address: String
    }

    static func address(_ value: String) -> String? {
        var ip = in6_addr()
        guard !value.utf8.contains(0), inet_pton(AF_INET6, value, &ip) == 1,
              withUnsafeBytes(of: &ip, { $0[0] & 0xfe == 0xfc }) else { return nil }
        var output = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &ip, &output, socklen_t(output.count)) != nil else { return nil }
        return String(cString: output)
    }

    static func devices(_ json: Data) -> [Device] {
        guard let object = try? JSONSerialization.jsonObject(with: json) as? [String: Any],
              let result = object["result"] as? [String: Any],
              let records = result["devices"] as? [[String: Any]] else { return [] }
        return records.compactMap { record in
            guard let connection = record["connectionProperties"] as? [String: Any],
                  let hardware = record["hardwareProperties"] as? [String: Any],
                  let software = record["deviceProperties"] as? [String: Any],
                  hardware["reality"] as? String == "physical",
                  hardware["platform"] as? String == "iOS",
                  let id = record["identifier"] as? String, let identifier = UUID(uuidString: id),
                  let type = hardware["deviceType"] as? String, ["iPhone", "iPad"].contains(type),
                  let transport = connection["transportType"] as? String, ["wired", "localNetwork"].contains(transport),
                  connection["pairingState"] as? String == "paired", connection["tunnelState"] as? String == "connected",
                  software["developerModeStatus"] as? String == "enabled", software["ddiServicesAvailable"] as? Bool == true,
                  let udid = hardware["udid"] as? String, !udid.isEmpty,
                  let ip = connection["tunnelIPAddress"] as? String, let canonical = address(ip) else { return nil }
            return Device(identifier: identifier, udid: udid, address: canonical)
        }
    }

    private static func appleTool(_ path: String, identifier: String) -> Bool {
        var code: SecStaticCode?
        var requirement: SecRequirement?
        return SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess &&
            SecRequirementCreateWithString(("anchor apple and identifier \"" + identifier + "\"") as CFString,
                                           [], &requirement) == errSecSuccess &&
            code.map { SecStaticCodeCheckValidity($0, [], requirement) == errSecSuccess } == true
    }

    private static func child(_ executable: String, arguments: [String]) -> Process {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.environment = ["PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C",
                               "HOME": FileManager.default.homeDirectoryForCurrentUser.path]
        process.currentDirectoryURL = URL(fileURLWithPath: "/")
        process.standardInput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        return process
    }

    // Keep signed-tool output in an anonymous pipe. Never read endpoint authority from
    // a same-user temporary file, command environment or caller-supplied string.
    private static func output(_ executable: String, _ arguments: [String], by deadline: DispatchTime) -> Data? {
        guard DispatchTime.now() < deadline else { return nil }
        let process = child(executable, arguments: arguments)
        let pipe = Pipe()
        process.standardOutput = pipe
        do { try process.run() } catch { return nil }
        defer { if process.isRunning { process.terminate() } }
        let fd = pipe.fileHandleForReading.fileDescriptor
        guard fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else { return nil }
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 16_384)
        while DispatchTime.now() < deadline {
            let count = read(fd, &buffer, buffer.count)
            if count > 0 {
                guard data.count + count <= 4_194_304 else { return nil }
                data.append(buffer, count: count)
            } else if count == 0 {
                if !process.isRunning { return process.terminationStatus == 0 ? data : nil }
                usleep(1_000)
            } else if errno == EAGAIN || errno == EINTR {
                usleep(2_000)
            } else { return nil }
        }
        return nil
    }

    static func remoteIDs(_ listing: String) -> [String] {
        listing.split(separator: "\n").compactMap { line in
            let fields = line.split(whereSeparator: \.isWhitespace)
            guard fields.count >= 3, UUID(uuidString: String(fields[0])) != nil,
                  fields[1].hasPrefix("coredevice-"),
                  fields[2].hasPrefix("iPhone") || fields[2].hasPrefix("iPad") else { return nil }
            return String(fields[0])
        }
    }

    static func deviceInterface(_ listing: String, udid: String) -> String? {
        let lines = listing.components(separatedBy: .newlines)
        guard lines.contains("\tState: connected (connectable)"),
              lines.contains("\t\tUniqueDeviceID => " + udid),
              lines.contains("\t\tcom.apple.coredevice.appservice") else { return nil }
        let prefix = "\t\tInterfaceName => "
        let values = lines.filter { $0.hasPrefix(prefix) }.map { String($0.dropFirst(prefix.count)) }
        guard values.count == 1, let name = values.first,
              name.range(of: #"^utun[0-9]{1,8}$"#, options: .regularExpression) != nil else { return nil }
        return name
    }

    private static func routeMatches(_ device: Device, interface: String, by deadline: DispatchTime) -> Bool {
        guard let bytes = output("/sbin/route", ["-n", "get", "-inet6", device.address], by: deadline),
              let text = String(data: bytes, encoding: .utf8) else { return false }
        let keys = text.components(separatedBy: .newlines).map { $0.trimmingCharacters(in: .whitespaces) }
        return keys.contains("interface: " + interface)
    }

    // The named appservice has dynamic ports which Apple's service listing doesn't
    // publish. Observe only our own signed, fixed-purpose appservice client's
    // established sockets. Never infer port ownership from unrelated devicectl jobs.
    static func establishedPorts(pid: pid_t, address: String) -> Set<Int> {
        let itemSize = MemoryLayout<proc_fdinfo>.stride
        let bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
        guard bytes > 0, Int(bytes) <= itemSize * 8192 else { return [] }
        var files = [proc_fdinfo](repeating: proc_fdinfo(), count: Int(bytes) / itemSize + 8)
        let readBytes = files.withUnsafeMutableBytes {
            proc_pidinfo(pid, PROC_PIDLISTFDS, 0, $0.baseAddress, Int32($0.count))
        }
        guard readBytes > 0 else { return [] }
        var ports = Set<Int>()
        var expected = in6_addr()
        guard inet_pton(AF_INET6, address, &expected) == 1 else { return [] }
        for file in files.prefix(Int(readBytes) / itemSize) where file.proc_fdtype == PROX_FDTYPE_SOCKET {
            var socketInfo = socket_fdinfo()
            let size = Int32(MemoryLayout<socket_fdinfo>.size)
            guard proc_pidfdinfo(pid, file.proc_fd, PROC_PIDFDSOCKETINFO, &socketInfo, size) == size else { continue }
            let info = socketInfo.psi
            guard info.soi_family == AF_INET6, info.soi_type == SOCK_STREAM, info.soi_protocol == IPPROTO_TCP,
                  info.soi_kind == SOCKINFO_TCP else { continue }
            let tcp = info.soi_proto.pri_tcp
            guard tcp.tcpsi_state == TSI_S_ESTABLISHED else { continue }
            var peer = tcp.tcpsi_ini.insi_faddr.ina_6
            guard memcmp(&expected, &peer, MemoryLayout<in6_addr>.size) == 0 else { continue }
            let port = UInt16(bigEndian: UInt16(truncatingIfNeeded: tcp.tcpsi_ini.insi_fport))
            if port > 0 { ports.insert(Int(port)) }
        }
        return ports
    }

    private static func appServicePort(_ device: Device, by deadline: DispatchTime) -> Result<Int, AppleDeviceFailure> {
        guard DispatchTime.now() < deadline else { return .failure(.timedOut) }
        let process = child(controller, arguments: [
            "device", "info", "apps", "--device", device.identifier.uuidString,
            "--bundle-id", "invalid.endpoint-resolver.probe", "--timeout", "5", "--quiet",
        ])
        process.standardOutput = FileHandle.nullDevice
        do { try process.run() } catch { return .failure(.probeFailed) }
        defer { if process.isRunning { process.terminate() } }
        var ports = Set<Int>()
        while process.isRunning && DispatchTime.now() < deadline {
            ports.formUnion(establishedPorts(pid: process.processIdentifier, address: device.address))
            guard ports.count <= 1 else { return .failure(.ambiguousPort) }
            usleep(3_000)
        }
        guard DispatchTime.now() < deadline else { return .failure(.timedOut) }
        guard !process.isRunning, process.terminationStatus == 0 else { return .failure(.probeFailed) }
        guard let port = ports.first else { return .failure(.noServiceSocket) }
        return .success(port)
    }

    static func snapshot(address requested: String, by deadline: DispatchTime = .now() + 4,
                         report: (AppleDeviceEvent) -> Void = { _ in }) -> Data {
        func reject(_ reason: AppleDeviceFailure) -> Data {
            report(.denied(DispatchTime.now() >= deadline ? .timedOut : reason))
            return empty
        }
        guard let requested = address(requested) else { return empty }
        guard DispatchTime.now() < deadline else { return reject(.timedOut) }
        guard appleTool(controller, identifier: "com.apple.CoreDevice.devicectl"),
              appleTool(remote, identifier: "com.apple.remotectl") else { return reject(.toolNotVerified) }
        let list = ["list", "devices", "--quiet", "--timeout", "5", "--json-output", "-"]
        guard let inventory = output(controller, list, by: deadline) else { return reject(.inventoryUnavailable) }
        let matches = devices(inventory).filter { $0.address == requested }
        guard let device = matches.first else { return reject(.noPairedDevice) }
        guard matches.count == 1 else { return reject(.ambiguousDevice) }
        guard let names = output(remote, ["list"], by: deadline),
              let listing = String(data: names, encoding: .utf8) else { return reject(.inventoryUnavailable) }
        for id in remoteIDs(listing) {
            guard let data = output(remote, ["show", "-t", "coredevice-device", id], by: deadline),
                  let details = String(data: data, encoding: .utf8),
                  let interface = deviceInterface(details, udid: device.udid) else { continue }
            guard routeMatches(device, interface: interface, by: deadline) else { return reject(.wrongInterface) }
            let port: Int
            switch appServicePort(device, by: deadline) {
            case .failure(let reason): return reject(reason)
            case .success(let sampled): port = sampled
            }
            guard routeMatches(device, interface: interface, by: deadline) else { return reject(.wrongInterface) }
            guard let latest = output(controller, list, by: deadline) else { return reject(.inventoryUnavailable) }
            let current = devices(latest).filter { $0.address == requested }
            guard current.count == 1, current.first?.identifier == device.identifier, current.first?.udid == device.udid
                else { return reject(.deviceChanged) }
            guard DispatchTime.now() < deadline else { return reject(.timedOut) }
            guard let payload = try? JSONSerialization.data(withJSONObject: [["address": device.address, "ports": [port]]])
                else { return reject(.inventoryUnavailable) }
            report(.verified(interface: interface, port: port))
            return payload
        }
        return reject(.serviceNotFound)
    }
}
