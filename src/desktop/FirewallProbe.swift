import Darwin
import Foundation

enum FirewallProbe {
    // Called only while the dedicated listener is up. The extension applies the
    // Claude rule to Apple's nc when launched directly by our signed host.
    static func verify(dedicatedPort: UInt16 = 19199) throws {
        try verify(dedicatedPort: dedicatedPort, probe: result)
    }

    static func verify(dedicatedPort: UInt16, probe: (UInt16) throws -> Int32) throws {
        let listener = socket(AF_INET, SOCK_STREAM, 0)
        guard listener >= 0 else { throw ProbeError.unavailable }
        defer { close(listener) }
        guard fcntl(listener, F_SETFD, FD_CLOEXEC) == 0 else { throw ProbeError.unavailable }
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_addr.s_addr = in_addr_t(INADDR_LOOPBACK).bigEndian
        var length = socklen_t(address.sin_len)
        let listening = withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { pointer -> Bool in
                bind(listener, pointer, length) == 0 && listen(listener, 4) == 0 &&
                    getsockname(listener, pointer, &length) == 0
            }
        }
        let port = UInt16(bigEndian: address.sin_port)
        guard listening, port != dedicatedPort else { throw ProbeError.unavailable }
        // First confirm the control listener is reachable from an ordinary socket.
        let control = socket(AF_INET, SOCK_STREAM, 0)
        guard control >= 0 else { throw ProbeError.unavailable }
        defer { close(control) }
        // Bound the control connection even when a third-party filter silently drops it.
        guard fcntl(control, F_SETFL, O_NONBLOCK) == 0 else { throw ProbeError.unavailable }
        let connected = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(control, $0, length) }
        }
        if connected != 0 {
            guard errno == EINPROGRESS else { throw ProbeError.unavailable }
            var event = pollfd(fd: control, events: Int16(POLLOUT), revents: 0)
            var failure: Int32 = 0
            var size = socklen_t(MemoryLayout.size(ofValue: failure))
            guard poll(&event, 1, 2000) == 1,
                  getsockopt(control, SOL_SOCKET, SO_ERROR, &failure, &size) == 0,
                  failure == 0 else { throw ProbeError.unavailable }
        }
        guard try probe(dedicatedPort) == 0, try probe(port) == 1 else { throw ProbeError.unavailable }
    }

    private static func result(port: UInt16) throws -> Int32 {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/nc")
        process.arguments = ["-4", "-n", "-z", "-G", "2", "-w", "2", "127.0.0.1", String(port)]
        process.environment = [:]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        let finished = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in finished.signal() }
        try process.run()
        guard finished.wait(timeout: .now() + 4) == .success else {
            if process.isRunning { process.terminate() }
            throw ProbeError.unavailable
        }
        guard process.terminationReason == .exit else { throw ProbeError.unavailable }
        return process.terminationStatus
    }

    enum ProbeError: LocalizedError {
        case unavailable
        var errorDescription: String? { "无法实证系统允许专用入口并阻断其他本机端口，专线已关闭。" }
    }
}
