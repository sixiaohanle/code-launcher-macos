import AppKit
import Network
import Security
import UniformTypeIdentifiers

struct DesktopRoute: Codable, Equatable {
    let serverIPv4: String
    let port: UInt16
    let expectedIPv4: String
    let tlsServerName: String?
    let username: String?
    let referenceTimeZone: String?
    let verifyDNS: Bool?

    private static func publicIPv4(_ value: String) -> Bool {
        let parts = value.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count == 4 && parts.allSatisfy { part in
            guard let byte = UInt8(part) else { return false }
            return String(byte) == part
        } && ResidentialTarget.allows(value)
    }

    static func decode(_ data: Data) throws -> DesktopRoute {
        guard data.count <= 8192 else { throw LauncherError.message("线路文件过大。") }
        let route = try JSONDecoder().decode(Self.self, from: data)
        guard route.port > 0,
              [route.serverIPv4, route.expectedIPv4].allSatisfy(publicIPv4),
              route.tlsServerName.map({ name in
                  name.utf8.count <= 253 && name.first != "." && name.last != "." &&
                      name.utf8.allSatisfy { (65...90).contains($0) || (97...122).contains($0) ||
                          (48...57).contains($0) || $0 == 45 || $0 == 46 } && ResidentialTarget.allows(name)
              }) ?? true,
              route.referenceTimeZone.map({ TimeZone(identifier: $0) != nil }) ?? true,
              !(route.username ?? "").contains(":") else {
            throw LauncherError.message("请填写专用 HTTPS 代理的公网 IPv4、端口和预期公网出口。")
        }
        return route
    }

    static func read(from url: URL) throws -> DesktopRoute {
        let fd = open(url.path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw LauncherError.message("请先导入专用线路文件。") }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? handle.close() }
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_size <= 8192 else {
            throw LauncherError.message("请选择 8 KiB 以内的普通 JSON 文件。")
        }
        return try decode(handle.read(upToCount: 8193) ?? Data())
    }

    func profile(password: String, interface: NWInterface) throws -> ProxyProfile {
        var result = try ProxyProfile(address: "https://" + serverIPv4 + ":" + String(port),
                                      expectedIP: expectedIPv4, username: username ?? "", password: password)
        result.physicalInterface = interface
        result.tlsServerName = tlsServerName
        return result
    }

    func proxyPassword() throws -> String {
        guard let username, !username.isEmpty else { return "" }
        let key = [serverIPv4, String(port), tlsServerName ?? serverIPv4, username].joined(separator: "|")
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: (Bundle.main.bundleIdentifier ?? "claudeentry") + ".dedicated-proxy",
            kSecAttrAccount as String: key
        ]
        var read = query
        read[kSecReturnData as String] = true
        var item: CFTypeRef?
        let status = SecItemCopyMatching(read as CFDictionary, &item)
        if status == errSecSuccess, let data = item as? Data { return String(decoding: data, as: UTF8.self) }
        guard status == errSecItemNotFound else { throw LauncherError.message("无法读取此线路的钥匙串密码。") }
        let alert = NSAlert()
        alert.messageText = "专用 HTTPS 代理密码"
        alert.informativeText = "\(username) · \(tlsServerName ?? serverIPv4):\(port)"
        let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 280, height: 26))
        alert.accessoryView = field
        alert.window.initialFirstResponder = field
        alert.addButton(withTitle: "保存到钥匙串")
        alert.addButton(withTitle: "取消")
        guard alert.runModal() == .alertFirstButtonReturn else { throw LauncherError.message("已取消连接。") }
        var add = query
        add[kSecValueData as String] = Data(field.stringValue.utf8)
        guard SecItemAdd(add as CFDictionary, nil) == errSecSuccess else { throw LauncherError.message("无法保存线路密码。") }
        return field.stringValue
    }
}

// Clean installations use this bundled gate. No personal route, Python runtime,
// LaunchAgent or third-party firewall is required.
final class PublicDesktopEntry: NSObject, NSApplicationDelegate, NSWindowDelegate {
    private let firewall = EntryFirewall()
    private let network = NWPathMonitor()
    private let window = DesktopWindow()
    private var state: NSTextField { window.detail }
    private var connect: NSButton { window.connect }
    private var cancel: NSButton { window.disconnect }
    private var confirmationTimer: Timer?
    private var gate: ProxyGate?
    private var generation = UUID()
    private var pending = false
    private var session = false
    private var checking = false
    private var approvedUntil: ContinuousClock.Instant?
    private var recheck: Timer?
    private var proxy: LocalProxy?
    private var route: DesktopRoute?
    private var lastDNS: ContinuousClock.Instant?
    private var configuredFile: URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/Claude专用入口/route.json")
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        let menu = NSMenu()
        let root = NSMenuItem(); menu.addItem(root)
        let actions = NSMenu(); root.submenu = actions
        actions.addItem(withTitle: "导入专用线路…", action: #selector(importRoute), keyEquivalent: "o").target = self
        actions.addItem(withTitle: "重试或恢复自动保护…", action: #selector(retry), keyEquivalent: "").target = self
        actions.addItem(withTitle: "停用 Claude 出站保护…", action: #selector(pauseProtection), keyEquivalent: "").target = self
        actions.addItem(withTitle: "在访达显示真机调试日志", action: #selector(EntryFirewall.revealDeviceDebugLog), keyEquivalent: "").target = firewall
        actions.addItem(withTitle: "退出专用入口", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        NSApp.mainMenu = menu

        window.delegate = self
        window.importRoute.target = self; window.importRoute.action = #selector(importRoute)
        connect.target = self; connect.action = #selector(enter)
        cancel.target = self; cancel.action = #selector(disconnect)
        showRoute(try? DesktopRoute.read(from: configuredFile))
        state.stringValue = FileManager.default.fileExists(atPath: configuredFile.path) ? "可以检查已保存的专用线路。" : "首次使用请导入自己的 HTTPS 代理与预期出口 IP。"
        firewall.report = { [weak self] text in
            guard let self else { return }
            self.window.protection.stringValue = "禁止绕行：" + text
            if self.gate != nil && !self.firewall.ready { self.stop("系统保护尚未就绪，专线已关闭。") }
        }
        network.start(queue: DispatchQueue(label: "claudeentry.interfaces"))
        window.center(); window.makeKeyAndOrderFront(nil); NSApp.activate(ignoringOtherApps: true)
        firewall.start()
    }

    func applicationDidBecomeActive(_ notification: Notification) {
        firewall.refresh()
        showRoute(route ?? (try? DesktopRoute.read(from: configuredFile)))
    }
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        window.makeKeyAndOrderFront(nil)
        return true
    }

    private func showRoute(_ route: DesktopRoute?) {
        window.showExpected(route?.expectedIPv4, timeZone: route?.referenceTimeZone)
        if gate == nil {
            window.dns.stringValue = route?.verifyDNS == true ? "DNS 出口：等待检查" : "DNS 出口：未启用检测"
        }
    }
    func applicationWillTerminate(_ notification: Notification) { stop(""); network.cancel() }
    func windowShouldClose(_ sender: NSWindow) -> Bool { NSApp.terminate(nil); return false }
    @objc private func retry() { firewall.setEnabled(true) }
    @objc private func pauseProtection() {
        let prompt = NSAlert()
        prompt.messageText = "停用 Claude 的系统出站保护？"
        prompt.informativeText = "专线将关闭，其他方式打开的 Claude 将失去这组系统限制。"
        prompt.addButton(withTitle: "保留保护"); prompt.addButton(withTitle: "停用")
        if prompt.runModal() == .alertSecondButtonReturn { disconnect(); firewall.setEnabled(false) }
    }

    @objc private func importRoute() {
        guard gate == nil, !checking else { state.stringValue = "请先断开，再更换专用线路。"; return }
        let panel = NSOpenPanel(); panel.allowedContentTypes = [.json]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let value = try DesktopRoute.read(from: url)
            let folder = configuredFile.deletingLastPathComponent()
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            try JSONEncoder().encode(value).write(to: configuredFile, options: .atomic)
            showRoute(value)
            state.stringValue = "已保存线路，可以检查专线。"
        } catch { state.stringValue = error.localizedDescription }
    }

    @objc private func disconnect() { stop("已断开专线。Claude 的系统出站规则继续有效。") }

    private func stop(_ message: String) {
        generation = UUID()
        recheck?.invalidate(); recheck = nil
        confirmationTimer?.invalidate(); confirmationTimer = nil
        lastDNS = nil
        gate?.stop(); gate = nil; route = nil; proxy = nil
        approvedUntil = nil; pending = false; session = false; checking = false
        connect.isEnabled = true; connect.title = "检查网络"; state.stringValue = message
        window.status.stringValue = "尚未进入"
        window.measured.stringValue = "专用出口：尚未确认"
        window.check.stringValue = "进入检查：等待开始"
        window.check.textColor = .labelColor
        window.checked.stringValue = "每次进入前重新检查，只通过专用通道检测。"
        showRoute(try? DesktopRoute.read(from: configuredFile))
    }

    @objc private func enter() {
        if session {
            ClaudeDiscovery.running.first?.activate()
            return
        }
        guard !checking else { return }
        checking = true; connect.isEnabled = false
        let current = generation
        firewall.checkBeforeEntry { [weak self] ready in
            guard let self, self.generation == current, self.checking else { return }
            guard ready, let app = self.firewall.installations.first else { self.stop("请先完成上方的系统保护设置。"); return }
            guard ClaudeDiscovery.running.isEmpty else { self.stop("请保存工作并退出已打开的 Claude，再从专线进入。"); return }
            if let gate = self.gate, let proxy = self.proxy, let route = self.route, self.pending {
                guard let deadline = self.approvedUntil, ContinuousClock().now < deadline else { self.stop("检查已过期，请重新检查。"); return }
                self.check(gate, proxy, route, launch: app)
            } else {
                do {
                    let route = try DesktopRoute.read(from: self.configuredFile)
                    let path = self.network.currentPath
                    let physical = path.availableInterfaces.filter { $0.type == .wifi || $0.type == .wiredEthernet }
                    guard let interface = physical.first(where: { path.usesInterfaceType($0.type) }) ?? physical.first else {
                        throw LauncherError.message("未找到可用 Wi-Fi 或以太网接口。")
                    }
                    let password = try route.proxyPassword()
                    guard self.generation == current, self.checking, self.firewall.ready else { return }
                    let profile = try route.profile(password: password, interface: interface)
                    let candidate = ProxyGate(profile: profile, allowBrowser: true, allowDNSProbe: route.verifyDNS == true, listenPort: 19199) { [weak self] in
                        if self?.generation == current && self?.gate?.isAuthorized == false { self?.stop("出口验证已过期，专线已关闭。") }
                    }
                    self.gate = candidate; self.route = route
                    self.showRoute(route)
                    self.window.status.stringValue = "正在检查"
                    self.window.check.stringValue = "进入检查：核对专用出口…"
                    self.state.stringValue = "正在用专线核对出口…"
                    candidate.start { result in
                        guard self.gate === candidate else { return }
                        switch result {
                        case .failure(let error): self.stop(error.localizedDescription)
                        case .success(let local):
                            self.proxy = local; self.check(candidate, local, route, launch: nil)
                        }
                    }
                } catch { self.stop(error.localizedDescription) }
            }
        }
    }

    private func check(_ candidate: ProxyGate, _ local: LocalProxy, _ route: DesktopRoute, launch: String?) {
        let renewing = session
        let needsDNS = route.verifyDNS == true && (!renewing || lastDNS.map { $0.duration(to: .now) >= .seconds(300) } ?? true)
        if needsDNS { window.dns.stringValue = "DNS 出口：正在检测…" }
        DispatchQueue.global(qos: .userInitiated).async {
            let result = Result {
                if let app = launch, !ClaudeDiscovery.official(URL(fileURLWithPath: app), verifyResources: true) {
                    throw LauncherError.message("Claude 签名或应用资源校验失败。")
                }
                try FirewallProbe.verify()
                let dns = needsDNS ? try DesktopDNS.check(local, expected: route.expectedIPv4) : nil
                let verified = try LauncherSupport.measure(local, expected: route.expectedIPv4, checkAPI: !renewing)
                return (verified, dns)
            }
            DispatchQueue.main.async {
                guard self.gate === candidate else { return }
                do {
                    let (verified, dns) = try result.get()
                    if let dns {
                        self.lastDNS = .now
                        self.window.dns.stringValue = "DNS 出口：" + dns.joined(separator: "、")
                    }
                    self.window.measured.stringValue = "专用实测：" + route.expectedIPv4
                    self.window.check.stringValue = "进入检查：已通过"
                    self.window.check.textColor = .systemGreen
                    self.window.checked.stringValue = "最近实测 " + Date().formatted(date: .omitted, time: .standard)
                    guard self.firewall.ready else { throw LauncherError.message("系统保护状态发生变化，已阻止进入。") }
                    if let app = launch {
                        guard let deadline = self.approvedUntil, ContinuousClock().now < deadline,
                              ClaudeDiscovery.running.isEmpty, ClaudeDiscovery.official(URL(fileURLWithPath: app)) else {
                            throw LauncherError.message("确认已过期或 Claude 状态已变化，请重新检查。")
                        }
                    }
                    if renewing || launch != nil {
                        guard candidate.authorize(at: verified, renewing: renewing) else { throw LauncherError.message("出口验证已过期。") }
                    }
                    if let app = launch {
                        self.session = true; self.pending = false
                        self.confirmationTimer?.invalidate(); self.confirmationTimer = nil
                        self.window.status.stringValue = "通道已连接"
                        self.connect.title = "打开 Claude 窗口"; self.connect.isEnabled = true
                        let config = NSWorkspace.OpenConfiguration()
                        config.arguments = ["--proxy-server=http://127.0.0.1:19199", "--disable-quic",
                                            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"]
                        config.environment = LauncherSupport.proxyEnvironment("http://127.0.0.1:19199")
                        NSWorkspace.shared.openApplication(at: URL(fileURLWithPath: app), configuration: config) { _, error in
                            DispatchQueue.main.async { if self.gate === candidate, let error { self.stop(error.localizedDescription) } }
                        }
                        self.state.stringValue = "固定出口已核对，专线已连接。"
                        self.recheck = Timer.scheduledTimer(withTimeInterval: 10, repeats: true) { [weak self] _ in
                            guard let self, !self.checking, self.gate === candidate else { return }
                            self.checking = true
                            self.check(candidate, local, route, launch: nil)
                        }
                    } else if !renewing {
                        self.pending = true; self.approvedUntil = verified.advanced(by: .seconds(60))
                        self.confirmationTimer?.invalidate()
                        self.confirmationTimer = Timer.scheduledTimer(withTimeInterval: 60, repeats: false) { [weak self, weak candidate] _ in
                            guard let self, let candidate, self.gate === candidate, self.pending else { return }
                            guard !self.checking else { return }
                            self.pending = false; self.approvedUntil = nil
                            self.checking = true; self.connect.isEnabled = false
                            self.window.status.stringValue = "正在重新检查"
                            self.state.stringValue = "确认已过期，正在重新核对专用出口。"
                            self.check(candidate, local, route, launch: nil)
                        }
                        self.window.status.stringValue = "等待确认"
                        self.connect.title = "确认进入 Claude"; self.connect.isEnabled = true
                        self.state.stringValue = "已核对固定出口，请在 60 秒内确认。"
                    }
                    self.checking = false
                } catch {
                    self.stop(error.localizedDescription)
                    self.window.status.stringValue = "已阻止进入"
                    self.window.check.stringValue = "进入检查：未通过"
                    self.window.check.textColor = .systemRed
                    if needsDNS, error is DesktopDNS.Failure {
                        self.window.dns.stringValue = "DNS 出口：无法验证"
                    }
                }
            }
        }
    }
}
