import AppKit
import NetworkExtension
import SystemExtensions

final class EntryFirewall: NSObject, OSSystemExtensionRequestDelegate {
    private let identifier = (Bundle.main.bundleIdentifier ?? "org.example.claudeentry") + ".firewall"
    private let version = Bundle.main.object(forInfoDictionaryKey: "EntryFirewallBuild") as? String ?? ""
    private let legacyGate: Bool
    init(legacyGate: Bool = false) { self.legacyGate = legacyGate; super.init() }
    private let manager = NEFilterManager.shared()
    private let deviceResolver = AppleDeviceResolver()
    private let defaults = UserDefaults.standard
    private let pausedKey = "firewall.manuallyDisabled"
    private let activationKey = "firewall.lastActivation"
    private let saveKey = "firewall.lastSave"
    private var observing = false
    private var busy = false
    private var query: OSSystemExtensionRequest?
    private var activation: OSSystemExtensionRequest?
    private var discovered = [String]()
    private(set) var installations = [String]()
    private(set) var ready = false
    private var waiting = [(Bool) -> Void]()
    private var monitor: Timer?
    private var rescan = false
    var report: (String) -> Void = { _ in }

    @objc func revealDeviceDebugLog() {
        let url = DeviceDebugLog.logURL
        if FileManager.default.fileExists(atPath: url.path) {
            NSWorkspace.shared.activateFileViewerSelecting([url])
        } else {
            let alert = NSAlert()
            alert.messageText = "尚无真机调试日志"
            alert.informativeText = "从 Claude 发起苹果真机调试后，可以在这里查看端口和放行结果。"
            alert.runModal()
        }
    }

    func start() {
        guard !observing else { return }
        observing = true
        let center = NSWorkspace.shared.notificationCenter
        for event in [NSWorkspace.didLaunchApplicationNotification, NSWorkspace.didTerminateApplicationNotification] {
            center.addObserver(self, selector: #selector(appChanged(_:)), name: event, object: nil)
        }
        // Also notice an installation or move in Finder before Claude is opened.
        monitor = Timer.scheduledTimer(withTimeInterval: 30, repeats: true) { [weak self] _ in self?.refresh() }
        refresh()
    }

    @objc private func appChanged(_ note: Notification) {
        guard let app = note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication,
              app.bundleIdentifier == ClaudeDiscovery.identifier else { return }
        if busy { rescan = true } else { refresh() }
    }

    func checkBeforeEntry(_ completion: @escaping (Bool) -> Void) {
        guard observing, activation == nil else { completion(false); return }
        waiting.append(completion)
        refresh()
    }

    func refresh() {
        guard observing, !busy else { return }
        busy = true
        DispatchQueue.global(qos: .utility).async {
            let paths = ClaudeDiscovery.installations()
            DispatchQueue.main.async {
                self.discovered = paths
                self.manager.loadFromPreferences { error in
                    DispatchQueue.main.async {
                        if let error { self.finish("读取过滤配置失败 · " + error.localizedDescription); return }
                        if let problem = self.ownershipProblem { self.finish(problem); return }
                        if paths.isEmpty { self.finish("等待安装官方 Claude 桌面端"); return }
                        let request = OSSystemExtensionRequest.propertiesRequest(forExtensionWithIdentifier: self.identifier, queue: .main)
                        self.query = request
                        request.delegate = self
                        OSSystemExtensionManager.shared.submitRequest(request)
                    }
                }
            }
        }
    }

    private var ownershipProblem: String? {
        guard let config = manager.providerConfiguration else { return nil }
        guard config.filterDataProviderBundleIdentifier == identifier,
              (config.vendorConfiguration?["owner"] as? NSNumber)?.uint32Value == getuid() else {
            return "现有配置属于其他应用或用户，无法设置 Claude 保护"
        }
        return nil
    }

    private var configMatches: Bool {
        guard let config = manager.providerConfiguration, let stored = config.vendorConfiguration else { return false }
        return manager.isEnabled && config.filterSockets && !config.filterPackets &&
            (stored["legacyGate"] as? Bool) == legacyGate &&
            (stored["home"] as? String) == FileManager.default.homeDirectoryForCurrentUser.path &&
            (stored["apps"] as? [String]) == discovered.sorted() && ownershipProblem == nil
    }

    func request(_ request: OSSystemExtensionRequest, foundProperties properties: [OSSystemExtensionProperties]) {
        guard request === query else { return }
        query = nil
        let current = properties.filter { $0.bundleIdentifier == identifier && $0.bundleVersion == version && !$0.isUninstalling }
        let step = FirewallStep.next(found: !discovered.isEmpty, optedOut: defaults.bool(forKey: pausedKey),
                                     running: !ClaudeDiscovery.running.isEmpty,
                                     extensionEnabled: current.contains(where: \.isEnabled),
                                     awaitingApproval: current.contains(where: \.isAwaitingUserApproval),
                                     configMatches: configMatches,
                                     triedActivation: defaults.string(forKey: activationKey) == version,
                                     triedSave: defaults.string(forKey: saveKey) == saveAttempt)
        switch step {
        case .ready:
            defaults.removeObject(forKey: activationKey)
            finish("已识别官方 Claude · 系统扩展和过滤配置已启用", ready: true)
        case .paused: finish("已手动停用 · 可在应用菜单恢复")
        case .waitingForClaude: finish("等待安装官方 Claude 桌面端")
        case .waitingForExit: finish("等待 Claude 退出后自动配置 · 当前会话继续使用")
        case .waitingForApproval: finish("等待在系统设置中批准网络扩展")
        case .needsRetry: finish("保护尚未就绪 · 可在应用菜单重试授权")
        case .activate:
            defaults.set(version, forKey: activationKey)
            let action = OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: identifier, queue: .main)
            activation = action
            action.delegate = self
            ready = false
            report("已识别官方 Claude · 正在向 macOS 申请网络扩展")
            OSSystemExtensionManager.shared.submitRequest(action)
        case .configure: save(true)
        }
    }

    private var saveAttempt: String { ([version] + discovered.sorted()).joined(separator: "\n") }

    func setEnabled(_ enable: Bool) {
        guard !busy else { return }
        if enable {
            defaults.removeObject(forKey: pausedKey)
            defaults.removeObject(forKey: activationKey)
            defaults.removeObject(forKey: saveKey)
            refresh()
        } else {
            busy = true
            ready = false
            manager.loadFromPreferences { error in
                DispatchQueue.main.async {
                    if let error { self.finish("读取过滤配置失败 · " + error.localizedDescription); return }
                    if let problem = self.ownershipProblem { self.finish(problem); return }
                    if self.manager.isEnabled { self.save(false) }
                    else { self.defaults.set(true, forKey: self.pausedKey); self.finish("已手动停用") }
                }
            }
        }
    }

    private func save(_ enable: Bool) {
        // A user may open Claude while the system approval dialog is on screen.
        if enable && !ClaudeDiscovery.running.isEmpty { finish("等待 Claude 退出后自动配置"); return }
        if enable {
            defaults.set(saveAttempt, forKey: saveKey)
            let config = NEFilterProviderConfiguration()
            config.filterSockets = true
            config.filterPackets = false
            config.filterDataProviderBundleIdentifier = identifier
            config.vendorConfiguration = ["owner": NSNumber(value: getuid()),
                                          "home": FileManager.default.homeDirectoryForCurrentUser.path,
                                          "apps": discovered.sorted(), "legacyGate": legacyGate]
            manager.localizedDescription = "Claude 专用出站保护"
            manager.providerConfiguration = config
        }
        manager.isEnabled = enable
        ready = false
        manager.saveToPreferences { error in
            DispatchQueue.main.async {
                if let error { self.finish("保存过滤配置失败，可从菜单重试 · " + error.localizedDescription); return }
                if !enable { self.defaults.set(true, forKey: self.pausedKey) }
                self.defaults.removeObject(forKey: self.saveKey)
                self.finish(enable ? "正在核对系统过滤配置" : "已手动停用")
                if enable { self.refresh() }
            }
        }
    }

    private func finish(_ message: String, ready: Bool = false) {
        self.ready = ready
        deviceResolver.setAvailable(ready)
        installations = discovered
        busy = false
        report(message)
        let completions = waiting
        waiting.removeAll()
        for action in completions { action(ready) }
        if rescan { rescan = false; refresh() }
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        guard request === activation else { return }
        report("请在系统设置中批准 Claude 专用入口的网络扩展")
        let completions = waiting
        waiting.removeAll()
        for action in completions { action(false) }
    }
    func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension replacement: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        replacement.bundleVersion.compare(existing.bundleVersion, options: .numeric) == .orderedAscending ? .cancel : .replace
    }
    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        guard request === activation else { return }
        activation = nil
        finish(result == .completed ? "正在准备过滤配置" : "系统扩展等待重启")
        if result == .completed { refresh() }
    }
    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        guard request === activation || request === query else { return }
        let failure = error as NSError
        if request === query && failure.domain == OSSystemExtensionErrorDomain &&
            failure.code == OSSystemExtensionError.Code.extensionNotFound.rawValue {
            self.request(request, foundProperties: [])
            return
        }
        activation = nil; query = nil
        finish("系统扩展未就绪，可从菜单重试 · " + error.localizedDescription)
    }
}
