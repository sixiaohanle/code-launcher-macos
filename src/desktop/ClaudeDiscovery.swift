import AppKit
import Security

enum ClaudeDiscovery {
    static let identifier = "com.anthropic.claudefordesktop"

    static var running: [NSRunningApplication] {
        NSRunningApplication.runningApplications(withBundleIdentifier: identifier)
    }

    // Run off the main thread. Check the executable identity without traversing
    // the multi-GB Electron resource tree. Never execute the discovered app.
    static func installations() -> [String] {
        let manager = FileManager.default
        let standard = [URL(fileURLWithPath: "/Applications/Claude.app"),
                        manager.homeDirectoryForCurrentUser.appendingPathComponent("Applications/Claude.app")]
        let registered = NSWorkspace.shared.urlsForApplications(withBundleIdentifier: identifier)
        let candidates = standard + running.compactMap(\.bundleURL) + registered.sorted { $0.path < $1.path }
        var seen = Set<String>()
        return candidates.compactMap { candidate in
            let url = candidate.resolvingSymlinksInPath().standardizedFileURL
            guard url.pathExtension.lowercased() == "app", seen.insert(url.path).inserted,
                  !url.pathComponents.contains(".Trash"), !url.pathComponents.contains(".Trashes"),
                  !url.pathComponents.contains("AppTranslocation"), manager.fileExists(atPath: url.path),
                  official(url) else { return nil }
            return url.path
        }
    }

    static func official(_ url: URL, verifyResources: Bool = false) -> Bool {
        var code: SecStaticCode?
        var requirement: SecRequirement?
        let expression = #"anchor apple generic and identifier "com.anthropic.claudefordesktop" and certificate leaf[subject.OU] = "Q6L2SF6YDW""#
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code,
              SecRequirementCreateWithString(expression as CFString, [], &requirement) == errSecSuccess,
              let requirement else { return false }
        let flags = verifyResources ? kSecCSStrictValidate : kSecCSDoNotValidateResources
        return SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: flags), requirement) == errSecSuccess
    }
}

enum FirewallStep: Equatable {
    case waitingForClaude, paused, waitingForExit, waitingForApproval, needsRetry, activate, configure, ready

    static func next(found: Bool, optedOut: Bool, running: Bool, extensionEnabled: Bool,
                     awaitingApproval: Bool, configMatches: Bool, triedActivation: Bool,
                     triedSave: Bool) -> Self {
        if optedOut { return .paused }
        if !found { return .waitingForClaude }
        if extensionEnabled && configMatches { return .ready }
        if awaitingApproval { return .waitingForApproval }
        if running { return .waitingForExit }
        if extensionEnabled { return triedSave ? .needsRetry : .configure }
        return triedActivation ? .needsRetry : .activate
    }
}
