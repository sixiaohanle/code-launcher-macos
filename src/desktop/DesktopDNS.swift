import Foundation

enum DesktopDNS {
    enum Failure: LocalizedError {
        case unavailable, differentExit
        var errorDescription: String? {
            switch self {
            case .unavailable: return "专线 DNS 暂时无法验证。请检查 Python 3 和代理对 DNS 检测域名的访问。"
            case .differentExit: return "DNS 检测使用的公网出口与预期不符，通道保持断开。"
            }
        }
    }

    private struct Result: Decodable {
        struct Resolver: Decodable { let ip: String; let country: String? }
        let status: String
        let resolvers: [Resolver]?
    }

    static func check(_ local: LocalProxy, expected: String) throws -> [String] {
        guard let script = Bundle.main.url(forResource: "dns_probe", withExtension: "py") else { throw Failure.unavailable }
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        task.arguments = ["-I", script.path]
        task.environment = ["PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"]
        let output = Pipe()
        let input = Pipe()
        task.standardInput = input
        task.standardOutput = output
        task.standardError = FileHandle.nullDevice
        let deadline = DispatchWorkItem { if task.isRunning { task.terminate() } }
        do {
            let bytes = try JSONSerialization.data(withJSONObject: ["port": local.port, "probeKey": local.probeKey, "expectedIPv4": expected])
            try task.run()
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 24, execute: deadline)
            defer { deadline.cancel(); if task.isRunning { task.terminate() } }
            try input.fileHandleForWriting.write(contentsOf: bytes)
            try input.fileHandleForWriting.close()
            let data = try output.fileHandleForReading.read(upToCount: 8193) ?? Data()
            task.waitUntilExit()
            guard task.terminationStatus == 0, data.count < 8193 else { throw Failure.unavailable }
            let result = try JSONDecoder().decode(Result.self, from: data)
            if result.status == "exit_mismatch" { throw Failure.differentExit }
            let seen = result.resolvers ?? []
            guard result.status == "verified", !seen.isEmpty else { throw Failure.unavailable }
            let locale = Locale(identifier: "zh_CN")
            return seen.prefix(2).map {
                guard let country = $0.country, !country.isEmpty else { return $0.ip }
                return $0.ip + "（" + (locale.localizedString(forRegionCode: country) ?? country) + "）"
            }
        } catch let error as Failure {
            throw error
        } catch {
            throw Failure.unavailable
        }
    }
}
