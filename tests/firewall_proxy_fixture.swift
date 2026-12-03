import Foundation
import Network

@main
struct ListenerFixture {
    static func main() throws {
        let profile = try ProxyProfile(address: "https://127.0.0.1:1", expectedIP: "1.2.3.4", username: "", password: "")
        let gate = ProxyGate(profile: profile, allowBrowser: true) {}
        gate.start { result in
            guard case .success(let local) = result else { exit(1) }
            // An ordinary test binary gets both loopback connections through.
            // Configured protection must never be inferred from this state.
            DispatchQueue.global().async {
                do {
                    try FirewallProbe.verify(dedicatedPort: local.port)
                    exit(1)
                } catch FirewallProbe.ProbeError.unavailable {
                    DispatchQueue.main.async { verifyOwner(local.port, gate) }
                } catch { exit(1) }
            }
        }
        dispatchMain()
    }

    static func verifyOwner(_ port: UInt16, _ gate: ProxyGate) {
        do {
            let verifier = Process()
            verifier.executableURL = URL(fileURLWithPath: CommandLine.arguments[1])
            verifier.arguments = [String(getpid()), String(port)]
            try verifier.run()
            verifier.waitUntilExit()
            gate.stop()
            exit(verifier.terminationStatus)
        } catch { exit(1) }
    }
}
