import Foundation

@main
struct FirewallOnboardingChecks {
    static func main() throws {
        func step(found: Bool = true, paused: Bool = false, running: Bool = false,
                  active: Bool = false, waiting: Bool = false, configured: Bool = false,
                  tried: Bool = false, saved: Bool = false) -> FirewallStep {
            FirewallStep.next(found: found, optedOut: paused, running: running, extensionEnabled: active,
                              awaitingApproval: waiting, configMatches: configured, triedActivation: tried, triedSave: saved)
        }
        precondition(step(found: false) == .waitingForClaude)
        precondition(step() == .activate)
        precondition(step(running: true) == .waitingForExit)
        precondition(step(waiting: true, tried: true) == .waitingForApproval)
        precondition(step(tried: true) == .needsRetry)
        precondition(step(active: true, tried: true) == .configure)
        precondition(step(running: true, active: true) == .waitingForExit)
        precondition(step(active: true, saved: true) == .needsRetry)
        precondition(step(running: true, active: true, configured: true) == .ready)
        precondition(step(configured: true) == .activate)
        precondition(step(paused: true, active: true, configured: true) == .paused)
        let route = #"{"serverIPv4":"1.2.3.4","port":443,"expectedIPv4":"4.3.2.1","tlsServerName":"proxy.example.org"}"#
        let accepted = try DesktopRoute.decode(Data(route.utf8))
        precondition(accepted.port == 443)
        for (value, replacement) in [("1.2.3.4", "127.0.0.1"), ("4.3.2.1", "192.168.1.1"),
                                      ("1.2.3.4", "::1"), ("1.2.3.4", "001.2.3.4"), ("1.2.3.4", #"1.2.3.4\u0000x"#), ("1.2.3.4", "example.org"), ("443", "0"),
                                      ("proxy.example.org", "router.local")] {
            let changed = route.replacingOccurrences(of: value, with: replacement)
            precondition((try? DesktopRoute.decode(Data(changed.utf8))) == nil)
        }
        try FirewallProbe.verify(dedicatedPort: 1) { $0 == 1 ? 0 : 1 }
        for simulated in [[0, 0], [1, 1], [1, 0], [0, 2]] {
            do {
                try FirewallProbe.verify(dedicatedPort: 1) { Int32($0 == 1 ? simulated[0] : simulated[1]) }
                fatalError("an inconclusive local probe was accepted")
            } catch FirewallProbe.ProbeError.unavailable {}
        }
        // A directory or an unbounded input must fail before JSON parsing.
        precondition((try? DesktopRoute.read(from: FileManager.default.temporaryDirectory)) == nil)
        precondition((try? DesktopRoute.decode(Data(repeating: 32, count: 8193))) == nil)
        precondition(!ClaudeDiscovery.official(URL(fileURLWithPath: "/usr/bin/true")))
        if CommandLine.arguments.count == 2 {
            let discovered = ClaudeDiscovery.installations()
            precondition(discovered.contains(CommandLine.arguments[1]))
        }
    }
}
