import Foundation

// This peer uses the app's Swift declarations. The other end imports the
// filter's Objective-C header and connects using an anonymous local endpoint.
@objc(CEDeviceXPCTestHost)
final class DeviceXPCTestHost: NSObject, DeviceResolving {
    private var recordedDecision = false

    @objc(connectToEndpoint:completion:)
    static func connect(to endpoint: NSXPCListenerEndpoint, completion: @escaping (Bool) -> Void) -> NSXPCConnection {
        let connection = NSXPCConnection(listenerEndpoint: endpoint)
        connection.exportedInterface = NSXPCInterface(with: DeviceResolving.self)
        connection.exportedObject = DeviceXPCTestHost()
        connection.remoteObjectInterface = NSXPCInterface(with: DeviceRegistration.self)
        connection.resume()

        if let registration = connection.remoteObjectProxyWithErrorHandler({ error in
            fputs("XPC registration failed: \(error)\n", stderr)
            completion(false)
        }) as? DeviceRegistration {
            registration.registerDeviceResolver(withReply: completion)
        } else {
            completion(false)
        }
        return connection
    }

    func resolveDeviceAddress(_ address: String, withReply reply: @escaping (Data) -> Void) {
        guard recordedDecision else { reply(Data()); return }
        let snapshot = [["address": address, "ports": [51042]]] as [[String: Any]]
        reply((try? JSONSerialization.data(withJSONObject: snapshot)) ?? Data())
    }

    func recordDeviceDecision(onPort port: Int, allowed: Bool, reason: String, verifiedPorts: Data) {
        let ports = try? JSONSerialization.jsonObject(with: verifiedPorts) as? [Int]
        recordedDecision = port == 51042 && allowed && reason == "matched_service" && ports == [51042]
    }
}
