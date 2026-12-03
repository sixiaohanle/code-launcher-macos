import Foundation

@main
struct FirewallOnboardingChecks {
    static func checkPhysicalDeviceDiscovery() throws {
        let hardware = ["deviceType": "iPhone", "platform": "iOS", "reality": "physical", "udid": "test-device"]
        let software: [String: Any] = ["developerModeStatus": "enabled", "ddiServicesAvailable": true]
        let connection = ["transportType": "wired", "pairingState": "paired", "tunnelState": "connected",
                          "tunnelIPAddress": "fd12:3456:0:0:0:0:0:7"]
        func inventory(_ h: [String: String], _ s: [String: Any], _ c: [String: String]) throws -> [String] {
            let device: [String: Any] = ["identifier": "78511111-2222-4333-8444-555555555555", "hardwareProperties": h,
                                         "deviceProperties": s, "connectionProperties": c]
            let data = try JSONSerialization.data(withJSONObject: ["result": ["devices": [device]]])
            return AppleDeviceInventory.devices(data).map(\.address)
        }
        let wired = try inventory(hardware, software, connection)
        let wireless = try inventory(hardware, software, connection.merging(["transportType": "localNetwork"]) { $1 })
        precondition(wired == ["fd12:3456::7"] && wireless == wired)
        for change in [["transportType": "sameMachine"], ["pairingState": "unpaired"],
                       ["tunnelState": "disconnected"], ["tunnelIPAddress": "2001:db8::7"],
                       ["tunnelIPAddress": "phone.local"]] {
            let endpoints = try inventory(hardware, software, connection.merging(change) { $1 })
            precondition(endpoints.isEmpty)
        }
        for change in [["reality": "virtual"], ["platform": "macOS"]] {
            let endpoints = try inventory(hardware.merging(change) { $1 }, software, connection)
            precondition(endpoints.isEmpty)
        }
        let disabled = try inventory(hardware, ["developerModeStatus": "disabled", "ddiServicesAvailable": true], connection)
        precondition(disabled.isEmpty)
        let show = "\tState: connected (connectable)\n\t\tUniqueDeviceID => test-device\n\t\tInterfaceName => utun7\n\t\tcom.apple.coredevice.appservice"
        precondition(AppleDeviceInventory.deviceInterface(show, udid: "test-device") == "utun7")
        precondition(AppleDeviceInventory.deviceInterface(show, udid: "other-device") == nil)
        precondition(AppleDeviceInventory.deviceInterface(show.replacingOccurrences(of: "appservice", with: "other"), udid: "test-device") == nil)
    }

    static func main() throws {
        let deviceLog = AppleDeviceLog()
        precondition(deviceLog.shouldRecord(.verified(interface: "utun7", port: 50123), at: 100))
        precondition(!deviceLog.shouldRecord(.verified(interface: "utun7", port: 50123), at: 129))
        precondition(deviceLog.shouldRecord(.verified(interface: "utun7", port: 50124), at: 129))
        precondition(deviceLog.shouldRecord(.verified(interface: "utun7", port: 50123), at: 130))
        precondition(deviceLog.shouldRecord(.denied(.wrongInterface), at: 131))
        precondition(AppleDeviceLog.decodePorts(Data("[1,65535]".utf8)) == [1,65535])
        for invalid in ["[0]", "[65536]", "[true]", "[5.5]", "[\"50123\"]", "{}", "[1e100]"] {
            precondition(AppleDeviceLog.decodePorts(Data(invalid.utf8)) == nil)
        }
        var deviceEvents: [AppleDeviceEvent] = []
        let expired = AppleDeviceInventory.snapshot(address: "fd12::1", by: .now() - 1) { deviceEvents.append($0) }
        precondition(deviceEvents == [.denied(.timedOut)] && expired == Data("[]".utf8))

        try checkPhysicalDeviceDiscovery()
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
