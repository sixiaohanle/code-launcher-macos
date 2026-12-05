import CoreFoundation
import Darwin
import Foundation

enum CageEntryMode {
    case legacy, cage, invalid

    static func load(from directory: URL) -> Self {
        let marker = directory.appendingPathComponent("cage-entry.json")
        let descriptor = Darwin.open(marker.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        guard descriptor >= 0 else { return errno == ENOENT ? .legacy : .invalid }
        let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        var metadata = stat()
        guard isPrivateDirectory(directory),
              fstat(descriptor, &metadata) == 0,
              metadata.st_uid == getuid(),
              metadata.st_mode & S_IFMT == S_IFREG,
              metadata.st_mode & 0o7777 == 0o600,
              (1...256).contains(metadata.st_size),
              let data = try? file.read(upToCount: 257),
              data.count <= 256,
              let configuration = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              Set(configuration.keys) == ["mode", "version"],
              configuration["mode"] as? String == "cage",
              let version = configuration["version"] as? NSNumber,
              CFGetTypeID(version) != CFBooleanGetTypeID(),
              version.doubleValue == 1 else { return .invalid }
        return .cage
    }

    static func launcher(in directory: URL) -> URL? {
        let bin = directory.appendingPathComponent("bin")
        let launcher = bin.appendingPathComponent("claude-cage-desktop")
        var metadata = stat()
        guard isPrivateDirectory(directory), isPrivateDirectory(bin),
              lstat(launcher.path, &metadata) == 0,
              metadata.st_uid == getuid(),
              metadata.st_mode & S_IFMT == S_IFREG,
              metadata.st_mode & 0o7777 == 0o700 else { return nil }
        return launcher
    }

    private static func isPrivateDirectory(_ directory: URL) -> Bool {
        var metadata = stat()
        return lstat(directory.path, &metadata) == 0 &&
            metadata.st_uid == getuid() &&
            metadata.st_mode & S_IFMT == S_IFDIR &&
            metadata.st_mode & 0o7777 == 0o700
    }
}

enum CageEntryAction: String { case status, prepare, confirm, stop }
enum CageEntryState: String, Decodable { case off, awaiting, on, blocked }

struct CageEntryReply: Decodable {
    struct Preflight: Decodable {
        let status: String
        let ip: String?
        let region: String?

        var verifiedIPv4: String? {
            var address = in_addr()
            guard status == "passed", region == "ID", let ip, inet_pton(AF_INET, ip, &address) == 1 else { return nil }
            return ip
        }
    }

    let ok: Bool
    let state: CageEntryState?
    let message: String?
    let preflight: Preflight?
    let expires: TimeInterval?

    static func failure(_ message: String) -> Self {
        Self(ok: false, state: .blocked, message: message, preflight: nil, expires: nil)
    }

    static func run(_ action: CageEntryAction, directory: URL) -> Self {
        guard CageEntryMode.load(from: directory) == .cage,
              let launcher = CageEntryMode.launcher(in: directory) else {
            return .failure("无法验证 Cage 专用入口配置或启动程序。")
        }
        let process = Process()
        process.executableURL = launcher
        process.arguments = [action.rawValue]
        process.environment = [
            "HOME": FileManager.default.homeDirectoryForCurrentUser.path,
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        ]
        let output = Pipe()
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        process.standardInput = FileHandle.nullDevice
        do {
            try process.run()
            let data = output.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            guard let reply = try? JSONDecoder().decode(Self.self, from: data),
                  process.terminationStatus == 0 || !reply.ok else {
                return .failure("Cage 启动程序没有返回可核对的结果。")
            }
            return reply
        } catch {
            return .failure("无法运行 Cage 专用启动程序。")
        }
    }
}
