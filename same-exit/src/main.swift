import AppKit
import Foundation
import Darwin

#if !PUBLIC_DESKTOP_ENTRY
#if CLAUDE_SECOND_ENTRY
private let fixedExitIP = (try? SecondCore.expectedIPv4(in: LauncherSupport.secondaryRoot.appendingPathComponent("route"))) ?? ""
private let fixedExitRegion = "US"
private let fixedExitCountry = "美国"
private let entryBundleID = "local.code-launcher.secondary"
private let entryTitle = "Claude Code 第二套专用入口"
#else
private let deploymentPins: [String: String] = {
    guard let file = Bundle.main.url(forResource: "route-pins", withExtension: "json"),
          let bytes = try? Data(contentsOf: file),
          let pins = try? JSONDecoder().decode([String: String].self, from: bytes) else { return [:] }
    return pins
}()
private let fixedExitIP = deploymentPins["expected_ip"] ?? ""
private let fixedExitRegion = deploymentPins["expected_region"] ?? ""
private let fixedExitCountry = Locale(identifier: "zh_CN").localizedString(forRegionCode: fixedExitRegion) ?? fixedExitRegion
private let entryBundleID = Bundle.main.bundleIdentifier ?? "org.example.claudeentry"
private let entryTitle = "Claude 专用入口"
#endif

private final class IPDisplayField: NSTextField {
    private var fullText: String?
    var hidesIP = true {
        didSet { stringValue = fullText ?? super.stringValue }
    }

    override var stringValue: String {
        get { super.stringValue }
        set {
            fullText = newValue
            super.stringValue = hidesIP ? newValue.replacingOccurrences(
                of: #"(?<![0-9.])([0-9]{1,3})\.[0-9]{1,3}\.[0-9]{1,3}\.([0-9]{1,3})(?![0-9.])"#,
                with: "$1.•••.•••.$2", options: .regularExpression
            ) : newValue
        }
    }
}

private final class StatusCard: NSView {
    override var wantsUpdateLayer: Bool { true }

    override func updateLayer() {
        layer?.backgroundColor = NSColor.controlBackgroundColor.cgColor
        layer?.cornerRadius = 10
    }

    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        needsDisplay = true
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    var window: NSWindow!
    let statusLabel = NSTextField(labelWithString: "尚未进入")
    private let detailLabel = IPDisplayField(wrappingLabelWithString: "先检查专用出口，再由你确认进入。")
    private let ipLabel = IPDisplayField(labelWithString: "专用出口：未连接")
    private let expectedLabel = IPDisplayField(labelWithString: "")
    private let ipVisibilityButton = NSButton()
    let checkLabel = NSTextField(labelWithString: "进入检查：等待开始")
    let checkedLabel = NSTextField(labelWithString: "每次进入前重新检查，只通过专用通道检测。")
    var enterButton: NSButton!
    var exitButton: NSButton!
    var active = false
    var busy = false
    var quitting = false
    var polling = false
    private var operationGeneration: UInt64 = 0
    var phase = "off"
    var sessionID = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
    var probeToken = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
    var confirmationExpires = 0.0
    var heartbeat: Timer?
    var monitor: Timer?
    var lockFD: Int32 = -1
    #if CLAUDE_SECOND_ENTRY
    let guardDir = LauncherSupport.secondaryRoot
    @MainActor private lazy var secondSession = SecondSession(expectedIP: fixedExitIP)
    @MainActor private lazy var secondDesktopTest = SecondDesktopTest()
    private var openingDesktopTest = false
    #else
    let guardDir = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".claude-guard")
    let python = "/Library/Frameworks/Python.framework/Versions/3.12/bin/python3"
    private lazy var cageMode = CageEntryMode.load(from: guardDir)
    private var cageRequest = UUID()
    private var cageCheckedIP: String?
    private var cageMayNeedStop = false
    private var nativeRouteReady = false
    private var openingNativeBrowser = false
    private var ordinaryClaudePIDs: [pid_t] = []
    private var checkStartedAt: TimeInterval = 0
    private let dnsLabel = IPDisplayField(wrappingLabelWithString: "DNS 出口：等待检查")
    private let protectionLabel = NSTextField(labelWithString: "禁止绕行：正在读取防火墙状态")
    #if EMBEDDED_EGRESS_FILTER
    private let firewall = EntryFirewall(legacyGate: true)
    #else
    private var readingProtection = false
    #endif
    private let timeZoneLabel = NSTextField(wrappingLabelWithString: "")
    #endif

    private var usesCage: Bool {
        #if CLAUDE_SECOND_ENTRY || CLAUDE_RESIDENTIAL_ENTRY
        false
        #else
        cageMode != .legacy
        #endif
    }

    private var checkButtonTitle: String {
        "检查网络"
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        let lock = guardDir.appendingPathComponent("session-app.lock").path
        lockFD = Darwin.open(lock, O_CREAT | O_RDWR, 0o600)
        guard lockFD >= 0, flock(lockFD, LOCK_EX | LOCK_NB) == 0 else {
            if lockFD >= 0 { Darwin.close(lockFD); lockFD = -1 }
            NSRunningApplication.runningApplications(withBundleIdentifier: entryBundleID)
                .first(where: { $0.processIdentifier != ProcessInfo.processInfo.processIdentifier })?.activate()
            NSApp.terminate(nil)
            return
        }
        buildWindow()
        #if EMBEDDED_EGRESS_FILTER
        firewall.start()
        #endif
        #if !CLAUDE_SECOND_ENTRY
        if usesCage {
            monitor = Timer.scheduledTimer(withTimeInterval: 4, repeats: true) { [weak self] _ in
                self?.refreshCage()
            }
            refreshCage()
            return
        }
        #endif
        #if !CLAUDE_SECOND_ENTRY
        let leaseTimer = Timer(timeInterval: 2, repeats: true) { [weak self] _ in
            guard let self, self.active else { return }
            do { try self.writePermit(true) }
            catch {
                self.active = false
                if !self.busy { self.disconnectThenShow("本地保护状态无法保存，已断开通道。") }
            }
        }
        RunLoop.main.add(leaseTimer, forMode: .common)
        heartbeat = leaseTimer
        let statusTimer = Timer(timeInterval: 4, repeats: true) { [weak self] _ in self?.refresh() }
        RunLoop.main.add(statusTimer, forMode: .common)
        monitor = statusTimer
        #else
        monitor = Timer.scheduledTimer(withTimeInterval: 4, repeats: true) { [weak self] _ in self?.refresh() }
        refresh()
        #endif
    }

    func buildWindow() {
        NSApp.setActivationPolicy(.regular)
        let menu = NSMenu()
        let item = NSMenuItem(); menu.addItem(item)
        let appMenu = NSMenu(); item.submenu = appMenu
        appMenu.addItem(withTitle: "退出专用入口（断开网络）", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        #if CLAUDE_SECOND_ENTRY
        appMenu.addItem(withTitle: "打开第二套登录浏览器", action: #selector(openSecondBrowser), keyEquivalent: "")
        appMenu.addItem(withTitle: "测试启动外置 Claude 桌面版", action: #selector(openExternalDesktopTest), keyEquivalent: "")
        let windowHeight: CGFloat = 505
        #else
        let windowHeight: CGFloat = usesCage ? 450 : 546
        #if EMBEDDED_EGRESS_FILTER
        firewall.report = { [weak self] text in
            guard let self else { return }
            self.protectionLabel.stringValue = "禁止绕行：" + text
            self.protectionLabel.toolTip = text
            if self.active && (self.phase == "entered" || self.phase == "confirming") && !self.firewall.ready {
                self.active = false
                try? self.writePermit(false)
                if !self.busy { self.disconnectThenShow("系统防火墙尚未就绪，已关闭专线。") }
            }
        }
        appMenu.addItem(withTitle: "重试或恢复自动保护…", action: #selector(enableFirewall), keyEquivalent: "").target = self
        appMenu.addItem(withTitle: "在访达显示真机调试日志", action: #selector(EntryFirewall.revealDeviceDebugLog), keyEquivalent: "").target = firewall
        appMenu.addItem(withTitle: "停用内置防火墙…", action: #selector(disableFirewall), keyEquivalent: "").target = self
        #endif
        if !usesCage {
            let browserItem = appMenu.addItem(withTitle: "打开专用浏览器…", action: #selector(openNativeBrowser), keyEquivalent: "")
            browserItem.target = self
        }
        #endif
        if !usesCage {
            appMenu.addItem(NSMenuItem.separator())
            appMenu.addItem(withTitle: "紧急关闭 Claude…", action: #selector(emergencyStop), keyEquivalent: "")
        }
        NSApp.mainMenu = menu
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 470, height: windowHeight),
                          styleMask: [.titled, .closable, .miniaturizable], backing: .buffered, defer: false)
        window.title = entryTitle
        window.delegate = self
        window.isReleasedWhenClosed = false
        window.center()
        let content = NSView()
        window.contentView = content
        let icon = NSImageView()
        icon.image = NSImage(systemSymbolName: "door.left.hand.open", accessibilityDescription: nil)
        icon.contentTintColor = NSColor(calibratedRed: 0.76, green: 0.39, blue: 0.27, alpha: 1)
        icon.symbolConfiguration = .init(pointSize: 33, weight: .medium)
        icon.translatesAutoresizingMaskIntoConstraints = false
        content.addSubview(icon)
        statusLabel.font = .systemFont(ofSize: 24, weight: .semibold)
        statusLabel.alignment = .center
        statusLabel.translatesAutoresizingMaskIntoConstraints = false
        content.addSubview(statusLabel)
        detailLabel.font = .systemFont(ofSize: 13)
        detailLabel.textColor = .secondaryLabelColor
        detailLabel.alignment = .center
        detailLabel.maximumNumberOfLines = 3
        detailLabel.translatesAutoresizingMaskIntoConstraints = false
        content.addSubview(detailLabel)
        let card = StatusCard()
        card.wantsLayer = true
        card.translatesAutoresizingMaskIntoConstraints = false
        content.addSubview(card)
        if usesCage {
            expectedLabel.stringValue = "指定出口：印度尼西亚 · Cage"
            detailLabel.stringValue = "检查专用网络后，再确认进入 Cage 中的 Claude。"
        } else {
            expectedLabel.stringValue = fixedExitIP.isEmpty ? "指定出口：尚未配置" : "指定出口：\(fixedExitIP) · \(fixedExitCountry)"
            #if !CLAUDE_SECOND_ENTRY
            detailLabel.stringValue = "点击「检查网络」核对专用出口。检查通过后，由你打开 Claude。"
            #endif
        }
        ipLabel.font = .monospacedSystemFont(ofSize: 13, weight: .medium)
        expectedLabel.font = .monospacedSystemFont(ofSize: 12, weight: .regular)
        expectedLabel.textColor = .secondaryLabelColor
        checkLabel.font = .systemFont(ofSize: 13, weight: .medium)
        checkedLabel.font = .systemFont(ofSize: 11)
        checkedLabel.textColor = .secondaryLabelColor
        for label in [expectedLabel, ipLabel, checkLabel, checkedLabel] {
            label.translatesAutoresizingMaskIntoConstraints = false
            card.addSubview(label)
        }
        let checkLabelAnchor: NSLayoutYAxisAnchor
        let cardHeight: CGFloat
        #if CLAUDE_SECOND_ENTRY
        checkLabelAnchor = ipLabel.bottomAnchor
        cardHeight = 114
        #else
        if usesCage {
            checkLabelAnchor = ipLabel.bottomAnchor
            cardHeight = 114
        } else {
            dnsLabel.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
            dnsLabel.textColor = .secondaryLabelColor
            dnsLabel.maximumNumberOfLines = 2
            dnsLabel.translatesAutoresizingMaskIntoConstraints = false
            card.addSubview(dnsLabel)
            timeZoneLabel.font = .systemFont(ofSize: 11)
            timeZoneLabel.textColor = .secondaryLabelColor
            timeZoneLabel.maximumNumberOfLines = 2
            timeZoneLabel.translatesAutoresizingMaskIntoConstraints = false
            card.addSubview(timeZoneLabel)
            refreshTimeZones()
            protectionLabel.font = .systemFont(ofSize: 11)
            protectionLabel.textColor = .secondaryLabelColor
            protectionLabel.translatesAutoresizingMaskIntoConstraints = false
            card.addSubview(protectionLabel)
            NSLayoutConstraint.activate([
                protectionLabel.topAnchor.constraint(equalTo: timeZoneLabel.bottomAnchor, constant: 6),
                protectionLabel.leadingAnchor.constraint(equalTo: ipLabel.leadingAnchor),
                protectionLabel.trailingAnchor.constraint(equalTo: ipLabel.trailingAnchor),
                dnsLabel.topAnchor.constraint(equalTo: ipLabel.bottomAnchor, constant: 6),
                dnsLabel.leadingAnchor.constraint(equalTo: ipLabel.leadingAnchor),
                dnsLabel.trailingAnchor.constraint(equalTo: ipLabel.trailingAnchor),
                timeZoneLabel.topAnchor.constraint(equalTo: dnsLabel.bottomAnchor, constant: 6),
                timeZoneLabel.leadingAnchor.constraint(equalTo: ipLabel.leadingAnchor),
                timeZoneLabel.trailingAnchor.constraint(equalTo: ipLabel.trailingAnchor)
            ])
            checkLabelAnchor = protectionLabel.bottomAnchor
            cardHeight = 210
        }
        #endif
        ipVisibilityButton.isBordered = false
        ipVisibilityButton.imagePosition = .imageOnly
        ipVisibilityButton.contentTintColor = .secondaryLabelColor
        ipVisibilityButton.target = self
        ipVisibilityButton.action = #selector(toggleIPVisibility)
        ipVisibilityButton.translatesAutoresizingMaskIntoConstraints = false
        updateIPVisibilityButton()
        card.addSubview(ipVisibilityButton)
        enterButton = NSButton(title: checkButtonTitle, target: self, action: #selector(enter))
        exitButton = NSButton(title: "断开通道", target: self, action: #selector(exitSession))
        for button in [enterButton!, exitButton!] {
            button.bezelStyle = .rounded
            button.controlSize = .large
            button.font = .systemFont(ofSize: 15, weight: .medium)
            button.translatesAutoresizingMaskIntoConstraints = false
            content.addSubview(button)
        }
        enterButton.bezelColor = NSColor(calibratedRed: 0.76, green: 0.39, blue: 0.27, alpha: 1)
        enterButton.keyEquivalent = "\r"
        #if CLAUDE_SECOND_ENTRY
        let noteText = "此处仅检测 Claude 专用通道，普通浏览器使用自己的出口。\n检查完成后不会自动进入。断开保留窗口、任务和登录状态。"
        #else
        let noteText = usesCage
            ? "断开通道会暂停 Cage 的外网，保留虚拟机、窗口和任务。"
            : "先检查网络，再确认进入。断开通道会保留窗口、任务和登录状态。"
        #endif
        let note = NSTextField(wrappingLabelWithString: noteText)
        note.font = .systemFont(ofSize: 11)
        note.textColor = .secondaryLabelColor
        note.alignment = .center
        note.translatesAutoresizingMaskIntoConstraints = false
        content.addSubview(note)
        NSLayoutConstraint.activate([
            icon.topAnchor.constraint(equalTo: content.topAnchor, constant: 27), icon.centerXAnchor.constraint(equalTo: content.centerXAnchor),
            icon.widthAnchor.constraint(equalToConstant: 44), icon.heightAnchor.constraint(equalToConstant: 44),
            statusLabel.topAnchor.constraint(equalTo: icon.bottomAnchor, constant: 13), statusLabel.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 22), statusLabel.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -22),
            detailLabel.topAnchor.constraint(equalTo: statusLabel.bottomAnchor, constant: 9), detailLabel.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 28), detailLabel.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -28), detailLabel.heightAnchor.constraint(equalToConstant: 46),
            card.topAnchor.constraint(equalTo: detailLabel.bottomAnchor, constant: 5), card.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 30), card.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -30), card.heightAnchor.constraint(equalToConstant: cardHeight),
            expectedLabel.topAnchor.constraint(equalTo: card.topAnchor, constant: 12), expectedLabel.leadingAnchor.constraint(equalTo: card.leadingAnchor, constant: 14), expectedLabel.trailingAnchor.constraint(equalTo: ipVisibilityButton.leadingAnchor, constant: -4),
            ipVisibilityButton.centerYAnchor.constraint(equalTo: expectedLabel.centerYAnchor),
            ipVisibilityButton.trailingAnchor.constraint(equalTo: card.trailingAnchor, constant: -10),
            ipVisibilityButton.widthAnchor.constraint(equalToConstant: 28),
            ipVisibilityButton.heightAnchor.constraint(equalToConstant: 24),
            ipLabel.topAnchor.constraint(equalTo: expectedLabel.bottomAnchor, constant: 7), ipLabel.leadingAnchor.constraint(equalTo: expectedLabel.leadingAnchor), ipLabel.trailingAnchor.constraint(equalTo: expectedLabel.trailingAnchor),
            checkLabel.topAnchor.constraint(equalTo: checkLabelAnchor, constant: 6), checkLabel.leadingAnchor.constraint(equalTo: ipLabel.leadingAnchor), checkLabel.trailingAnchor.constraint(equalTo: ipLabel.trailingAnchor),
            checkedLabel.topAnchor.constraint(equalTo: checkLabel.bottomAnchor, constant: 6), checkedLabel.leadingAnchor.constraint(equalTo: ipLabel.leadingAnchor), checkedLabel.trailingAnchor.constraint(equalTo: ipLabel.trailingAnchor),
            enterButton.topAnchor.constraint(equalTo: card.bottomAnchor, constant: 17), enterButton.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 40), enterButton.widthAnchor.constraint(equalToConstant: 176), enterButton.heightAnchor.constraint(equalToConstant: 40),
            exitButton.topAnchor.constraint(equalTo: enterButton.topAnchor), exitButton.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -40), exitButton.widthAnchor.constraint(equalToConstant: 176), exitButton.heightAnchor.constraint(equalTo: enterButton.heightAnchor),
            note.topAnchor.constraint(equalTo: enterButton.bottomAnchor, constant: 16), note.centerXAnchor.constraint(equalTo: content.centerXAnchor), note.widthAnchor.constraint(equalToConstant: 390)
        ])
        #if CLAUDE_SECOND_ENTRY
        let desktopTest = NSButton(title: "测试启动外置 Claude 桌面版", target: self, action: #selector(openExternalDesktopTest))
        desktopTest.bezelStyle = .rounded
        desktopTest.controlSize = .large
        desktopTest.translatesAutoresizingMaskIntoConstraints = false
        content.addSubview(desktopTest)
        NSLayoutConstraint.activate([
            desktopTest.centerXAnchor.constraint(equalTo: content.centerXAnchor),
            desktopTest.topAnchor.constraint(equalTo: note.bottomAnchor, constant: 13)
        ])
        #endif
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc private func toggleIPVisibility() {
        let hidden = !expectedLabel.hidesIP
        for label in [expectedLabel, ipLabel, detailLabel] { label.hidesIP = hidden }
        #if !CLAUDE_SECOND_ENTRY
        if !usesCage { dnsLabel.hidesIP = hidden }
        #endif
        updateIPVisibilityButton()
    }

    private func updateIPVisibilityButton() {
        let hidden = expectedLabel.hidesIP
        let title = hidden ? "显示完整 IP" : "隐藏 IP 中间两段"
        ipVisibilityButton.image = NSImage(systemSymbolName: hidden ? "eye" : "eye.slash", accessibilityDescription: nil)
        ipVisibilityButton.toolTip = title
        ipVisibilityButton.setAccessibilityLabel(title)
    }

    func writePermit(_ value: Bool) throws {
        #if !CLAUDE_SECOND_ENTRY
        let payload: [String: Any] = ["version": 1, "active": value,
            "pid": Int(ProcessInfo.processInfo.processIdentifier),
            "phase": phase, "session_id": sessionID, "probe_token": probeToken,
            "expires": value ? Date().timeIntervalSince1970 + 12 : 0]
        let file = guardDir.appendingPathComponent("session-permit.json")
        let data = try JSONSerialization.data(withJSONObject: payload)
        let temporary = guardDir.appendingPathComponent(".permit-" + UUID().uuidString + ".tmp")
        guard FileManager.default.createFile(atPath: temporary.path, contents: data,
                                             attributes: [.posixPermissions: 0o600]) else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(EIO))
        }
        if Darwin.rename(temporary.path, file.path) != 0 {
            let code = errno
            try? FileManager.default.removeItem(at: temporary)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(code))
        }
        #endif
    }

    func operation(_ mode: String, completion: @escaping ([String: Any]) -> Void) {
        #if CLAUDE_SECOND_ENTRY
        Task { @MainActor in completion(await secondSession.perform(mode)) }
        #else
        let arguments = [guardDir.appendingPathComponent("runtime/session_backend.py").path, mode]
            + (["prepare", "confirm", "stop", "progress"].contains(mode) ? [sessionID] : [])
        DispatchQueue.global(qos: .userInitiated).async {
            let proc = Process(); proc.executableURL = URL(fileURLWithPath: self.python)
            proc.arguments = arguments
            let output = Pipe(); proc.standardOutput = output; proc.standardError = FileHandle.nullDevice
            proc.standardInput = FileHandle.nullDevice
            var env = ProcessInfo.processInfo.environment
            for key in Array(env.keys) where key.hasPrefix("ANTHROPIC_") || key.hasPrefix("CLAUDE_") || key.hasPrefix("DYLD_") { env.removeValue(forKey: key) }
            proc.environment = env
            var result: [String: Any]
            do {
                try proc.run()
                let bytes = output.fileHandleForReading.readDataToEndOfFile()
                proc.waitUntilExit()
                result = (try? JSONSerialization.jsonObject(with: bytes)) as? [String: Any] ?? ["ok": false, "message": "操作未完成，请退出后重试。"]
            } catch { result = ["ok": false, "message": "无法连接本机保护服务，请退出后重试。"] }
            DispatchQueue.main.async { completion(result) }
        }
        #endif
    }

    #if CLAUDE_SECOND_ENTRY
    @MainActor @objc private func openExternalDesktopTest() {
        guard !openingDesktopTest else { return }
        openingDesktopTest = true
        Task { @MainActor in
            defer { openingDesktopTest = false }
            do {
                try await secondDesktopTest.open()
                detailLabel.stringValue = "已启动「剪辑 2T」上的 Claude 桌面版。\n当前仅测试启动，请暂时不要登录。"
            } catch {
                let alert = NSAlert()
                alert.messageText = "外置 Claude 启动测试未完成"
                alert.informativeText = error.localizedDescription
                alert.runModal()
            }
        }
    }

    @objc private func openSecondBrowser() {
        guard !busy else { return }
        operation("browser") { response in
            if response["ok"] as? Bool != true {
                let alert = NSAlert()
                alert.messageText = "暂时无法打开第二套登录浏览器"
                alert.informativeText = response["message"] as? String ?? "请先检查网络并确认进入。"
                alert.runModal()
            }
        }
    }
    #endif

    func setBusy(_ value: Bool) {
        if value { operationGeneration &+= 1 }
        busy = value
        enterButton.isEnabled = !value && phase != "entered"
        exitButton.isEnabled = !value || canCancelCheck
    }

    private var canCancelCheck: Bool {
        #if CLAUDE_SECOND_ENTRY
        false
        #else
        !usesCage && active && !quitting && phase == "checking"
        #endif
    }

    func showMeasurement(_ measurement: [String: Any]) {
        guard let ip = measurement["ip"] as? String, !ip.isEmpty else {
            ipLabel.stringValue = "专用出口：尚未确认"
            return
        }
        let code = measurement["region"] as? String ?? ""
        let region = ["US": "美国", "ID": "印度尼西亚", "TW": "台湾"][code] ?? (code.isEmpty ? "未知地区" : code)
        ipLabel.stringValue = "专用实测：\(ip) · \(region)"
        if let seconds = measurement["checked_at"] as? Double {
            let formatter = DateFormatter(); formatter.dateFormat = "HH:mm:ss"
            checkedLabel.stringValue = "最近实测 " + formatter.string(from: Date(timeIntervalSince1970: seconds)) + " · 通道持续监测中"
        }
    }

    func showCheck(_ report: [String: Any]) {
        if report["status"] as? String == "passed" {
            let challenge = report["login"] as? String == "browser_verification"
            checkLabel.stringValue = challenge ? "检查通过 · 登录网页可能需要验证" : "检查通过 · 登录连接正常"
            checkLabel.textColor = .systemGreen
        } else if report["status"] as? String == "failed" {
            checkLabel.stringValue = "检查未通过 · 已阻止进入"
            checkLabel.textColor = .systemRed
        }
    }

    #if !CLAUDE_SECOND_ENTRY
    private func refreshTimeZones() {
        let now = Date()
        let local = TimeZone.autoupdatingCurrent
        let taipeiIdentifier = deploymentPins["timezone"] ?? "UTC"
        let locale = Locale(identifier: "zh_CN")
        let localName = local.localizedName(for: .generic, locale: locale) ?? local.identifier

        func utcOffset(_ zone: TimeZone) -> String {
            let seconds = zone.secondsFromGMT(for: now)
            let minutes = abs(seconds) / 60
            let hours = minutes / 60
            let remainder = minutes % 60
            let suffix = remainder == 0 ? "" : String(format: ":%02d", remainder)
            return "UTC\(seconds < 0 ? "-" : "+")\(hours)\(suffix)"
        }

        let taipeiOffset = TimeZone(identifier: taipeiIdentifier).map(utcOffset) ?? "暂不可读"
        timeZoneLabel.stringValue = "本机时区 \(localName)（\(utcOffset(local))） · 参考时区 \(taipeiOffset)"
        timeZoneLabel.toolTip = "本机 \(local.identifier) · 参考 \(taipeiIdentifier)"
    }

    #if EMBEDDED_EGRESS_FILTER
    @objc private func enableFirewall() { firewall.setEnabled(true) }
    @objc private func disableFirewall() {
        let alert = NSAlert()
        alert.messageText = "停用 Claude 的出站限制？"
        alert.informativeText = "停用后系统将停止执行 Claude 出站规则。下次通过入口进入前需要恢复保护。"
        alert.addButton(withTitle: "保留保护")
        alert.addButton(withTitle: "停用")
        if alert.runModal() == .alertSecondButtonReturn { firewall.setEnabled(false) }
    }
    func applicationDidBecomeActive(_ notification: Notification) { firewall.refresh() }
    #else
    func applicationDidBecomeActive(_ notification: Notification) {
        guard !usesCage, !readingProtection else { return }
        readingProtection = true
        DispatchQueue.global(qos: .utility).async {
            let task = Process()
            let pipe = Pipe()
            task.executableURL = URL(fileURLWithPath: "/usr/bin/systemextensionsctl")
            task.arguments = ["list"]
            task.standardOutput = pipe
            task.standardError = FileHandle.nullDevice
            var status = "禁止绕行：暂时无法确认"
            if (try? task.run()) != nil {
                let data = pipe.fileHandleForReading.readDataToEndOfFile()
                task.waitUntilExit()
                if task.terminationStatus == 0, let output = String(data: data, encoding: .utf8) {
                    let active = output.split(separator: "\n").contains { line in
                        let fields = line.split(whereSeparator: { $0.isWhitespace })
                        return fields.count >= 4 && fields[0] == "*" && fields[1] == "*"
                            && fields[3] == "com.objective-see.lulu.extension"
                    }
                    status = active ? "禁止绕行：LuLu 已启用，规则效果待核验"
                                    : "禁止绕行：规则已准备，LuLu 未启用"
                }
            }
            let message = status
            DispatchQueue.main.async {
                self.readingProtection = false
                self.protectionLabel.stringValue = message
            }
        }
    }

    #endif

    private func showDNS(_ report: [String: Any]?) {
        dnsLabel.toolTip = (report?["message"] as? String) ?? "通过当前专用通道观测到的 DNS 解析器地址。点击眼睛查看完整 IPv4。"
        switch report?["status"] as? String {
        case "checking":
            dnsLabel.stringValue = "DNS 出口：正在检测…"
        case "verified":
            let locale = Locale(identifier: "zh_CN")
            var seen = Set<String>()
            let resolvers = (report?["resolvers"] as? [[String: Any]] ?? []).compactMap { resolver -> String? in
                guard let address = resolver["ip"] as? String else { return nil }
                var ipv4 = in_addr()
                var ipv6 = in6_addr()
                guard inet_pton(AF_INET, address, &ipv4) == 1 || inet_pton(AF_INET6, address, &ipv6) == 1,
                      seen.insert(address).inserted else { return nil }
                let country = (resolver["country"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                guard !country.isEmpty else { return address }
                let name = country.count == 2 ? locale.localizedString(forRegionCode: country.uppercased()) ?? country : country
                return "\(address)（\(name)）"
            }
            guard !resolvers.isEmpty else {
                dnsLabel.stringValue = "DNS 出口：暂时无法确认"
                return
            }
            let summary = resolvers.prefix(2).joined(separator: "、")
            let extra = resolvers.count > 2 ? " 等 \(resolvers.count) 个" : ""
            dnsLabel.stringValue = "DNS 出口：\(summary)\(extra)"
        default:
            dnsLabel.stringValue = "DNS 出口：暂时无法确认"
        }
    }

    private func resetDNS(_ text: String) {
        dnsLabel.toolTip = nil
        dnsLabel.stringValue = text
    }

    private func updateOrdinaryClaude(_ response: [String: Any]) {
        ordinaryClaudePIDs = (response["desktop_conflicts"] as? [Int] ?? []).compactMap {
            $0 > 1 ? pid_t(exactly: $0) : nil
        }
    }

    private func showNativeEnterAction(waitingForRoute: Bool = false) {
        if ordinaryClaudePIDs.isEmpty {
            enterButton.title = "进入 Claude"
            detailLabel.stringValue = waitingForRoute
                ? "备用线路正在核对。点击「进入 Claude」后会等线路验证通过。"
                : "点击「进入 Claude」，再次核对出口后打开桌面版。"
        } else {
            enterButton.title = "重开 Claude"
            detailLabel.stringValue = "当前 Claude 由普通图标打开。点击「重开 Claude」，正常退出后从专用通道打开。"
        }
    }

    private func reopenOrdinaryClaude() {
        let applications = NSRunningApplication.runningApplications(withBundleIdentifier: "com.anthropic.claudefordesktop")
            .filter { ordinaryClaudePIDs.contains($0.processIdentifier)
                && $0.bundleURL?.standardizedFileURL.path == "/Applications/Claude.app" }
        ordinaryClaudePIDs = []
        if applications.isEmpty { confirmEntry(); return }
        setBusy(true)
        statusLabel.stringValue = "正在退出普通 Claude…"
        detailLabel.stringValue = "等待当前 Claude 正常退出。退出后会重新核对指定出口。"
        for application in applications where !application.isTerminated {
            application.terminate()
        }
        waitForOrdinaryClaudeExit(applications, until: Date().addingTimeInterval(10))
    }

    private func waitForOrdinaryClaudeExit(_ applications: [NSRunningApplication], until deadline: Date) {
        if quitting {
            disconnectThenShow(nil)
        } else if applications.allSatisfy(\.isTerminated) {
            setBusy(false)
            confirmEntry()
        } else if Date() >= deadline {
            setBusy(false)
            ordinaryClaudePIDs = applications.filter { !$0.isTerminated }.map(\.processIdentifier)
            showNativeEnterAction()
            statusLabel.stringValue = "Claude 正在退出"
            detailLabel.stringValue = "请先保存当前工作，完成退出后再继续进入专用线路。"
        } else {
            DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(200)) { [weak self] in
                self?.waitForOrdinaryClaudeExit(applications, until: deadline)
            }
        }
    }
    #endif

    @objc func enter() {
        guard !busy else { return }
        #if !CLAUDE_SECOND_ENTRY
        guard !quitting else { return }
        if usesCage { enterCage(); return }
        if phase == "entered" {
            if nativeRouteReady, let application = nativeClaudeApplication {
                if !application.activate() { detailLabel.stringValue = "暂时无法将 Claude 窗口切到前台。" }
            } else {
                disconnectThenShow(nil, recheck: true)
            }
            return
        }
        #endif
        if phase == "awaiting" { confirmEntry(); return }
        guard phase != "entered" else { return }
        prepareEntry()
    }

    private func prepareEntry(renewing: Bool = false) {
        guard !quitting else { return }
        phase = "checking"
        if !renewing { sessionID = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased() }
        probeToken = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        active = true
        do { try writePermit(true) } catch { disconnectThenShow("无法保存检查许可，已关闭专用通道。"); return }
        setBusy(true)
        #if !CLAUDE_SECOND_ENTRY
        checkStartedAt = ProcessInfo.processInfo.systemUptime
        #endif
        let generation = operationGeneration
        statusLabel.stringValue = renewing ? "检查到期，正在自动复查…" : "正在检查专用出口…"
        exitButton.title = "取消检查"
        #if CLAUDE_SECOND_ENTRY
        detailLabel.stringValue = "核对固定 IP、美国地区和登录连接。\n检查完成后等待你确认，不会自动进入。"
        #else
        detailLabel.stringValue = "正在核对指定 IP、\(fixedExitCountry)地区和登录连接。"
        resetDNS("DNS 出口：正在检测…")
        #endif
        ipLabel.stringValue = "专用实测：正在检测…"
        checkLabel.stringValue = "进入检查：进行中"; checkLabel.textColor = .secondaryLabelColor
        checkedLabel.stringValue = "检查未通过时会阻止进入。"
        operation("prepare") { response in
            guard self.operationGeneration == generation else { return }
            if self.quitting { self.disconnectThenShow(nil); return }
            let report = response["preflight"] as? [String: Any] ?? [:]
            self.showCheck(report)
            if response["ok"] as? Bool == true && self.active {
                guard report["ip"] as? String == fixedExitIP, report["region"] as? String == fixedExitRegion, report["status"] as? String == "passed" else {
                    self.disconnectThenShow("检测结果不符，已阻止进入。"); return
                }
                guard let expiry = response["expires"] as? Double, expiry.isFinite, expiry > 0 else {
                    self.disconnectThenShow("未能读取本次检查的有效期，已阻止进入。"); return
                }
                self.phase = "awaiting"
                do { try self.writePermit(true) } catch { self.disconnectThenShow("无法保存确认状态，已阻止进入。"); return }
                self.confirmationExpires = expiry
                self.showMeasurement(report)
                #if CLAUDE_SECOND_ENTRY
                self.setBusy(false); self.statusLabel.stringValue = "检查完成，等待确认"
                self.detailLabel.stringValue = "已核对完整出口 IP。\n你点击“确认进入”后，才会开放通道并打开 Claude。"
                self.checkedLabel.stringValue = "本次结果 60 秒内有效 · Claude 通道尚未开放"
                self.enterButton.title = "确认进入 Claude"
                self.enterButton.keyEquivalent = ""
                self.exitButton.title = "取消检查"
                #else
                self.setBusy(false)
                self.statusLabel.stringValue = "网络检查通过"
                self.checkedLabel.stringValue = "等待你确认进入 · 结果到期会自动复查"
                self.updateOrdinaryClaude(response)
                self.showNativeEnterAction()
                self.enterButton.keyEquivalent = ""
                self.exitButton.title = "取消检查"
                self.showDNS(report["dns"] as? [String: Any])
                #endif
            } else {
                #if CLAUDE_SECOND_ENTRY
                let unavailable = "专用通道暂时不可用。"
                #else
                let unavailable = "专用通道暂时不可用。"
                #endif
                self.disconnectThenShow(response["message"] as? String ?? unavailable)
            }
        }
    }

    private func confirmationExpired() {
        #if CLAUDE_SECOND_ENTRY
        disconnectThenShow("检查结果已过期，请重新检查后确认。")
        #else
        guard active, !quitting else { disconnectThenShow(nil); return }
        prepareEntry(renewing: true)
        #endif
    }

    func confirmEntry() {
        guard !busy, active, !quitting, phase == "awaiting" else { return }
        if confirmationExpires <= Date().timeIntervalSince1970 { confirmationExpired(); return }
        #if EMBEDDED_EGRESS_FILTER
        setBusy(true)
        firewall.checkBeforeEntry { [weak self] ready in
            guard let self else { return }
            self.setBusy(false)
            guard !self.quitting, ready else {
                self.disconnectThenShow("防火墙尚未就绪，已阻止进入。请查看「禁止绕行」状态。")
                return
            }
            guard self.firewall.installations.contains("/Applications/Claude.app") else {
                self.disconnectThenShow("这套既有专线需要位于系统「应用程序」中的官方 Claude。")
                return
            }
            self.setBusy(true)
            DispatchQueue.global(qos: .userInitiated).async {
                let proof = Result { try FirewallProbe.verify() }
                DispatchQueue.main.async {
                    self.setBusy(false)
                    guard !self.quitting, self.firewall.ready, case .success = proof else {
                        self.disconnectThenShow("系统拦截自检未通过，已阻止进入。")
                        return
                    }
                    self.confirmProtectedEntry()
                }
            }
        }
        #else
        confirmProtectedEntry()
        #endif
    }

    private func confirmProtectedEntry() {
        guard active, !quitting, phase == "awaiting" else { disconnectThenShow(nil); return }
        if confirmationExpires <= Date().timeIntervalSince1970 { confirmationExpired(); return }
        #if !CLAUDE_SECOND_ENTRY
        if !ordinaryClaudePIDs.isEmpty {
            reopenOrdinaryClaude()
            return
        }
        #endif
        phase = "confirming"
        do { try writePermit(true) } catch { disconnectThenShow("无法保存本次确认，已阻止进入。"); return }
        setBusy(true); statusLabel.stringValue = "正在重新核对出口…"
        #if CLAUDE_SECOND_ENTRY
        detailLabel.stringValue = "收到你的确认。只有重新实测仍符合指定 IP，才会进入。"
        #else
        detailLabel.stringValue = "再次实测符合指定出口后，才会开放通道并打开 Claude。"
        resetDNS("DNS 出口：正在检测…")
        #endif
        operation("confirm") { response in
            if self.quitting { self.disconnectThenShow(nil); return }
            #if !CLAUDE_SECOND_ENTRY
            if response["ok"] as? Bool == false, response["state"] as? String == "confirmation_expired" {
                self.confirmationExpired()
                return
            }
            #endif
            let report = response["preflight"] as? [String: Any] ?? [:]
            let verified = response["ok"] as? Bool == true && self.active &&
                report["ip"] as? String == fixedExitIP && report["region"] as? String == fixedExitRegion
            #if CLAUDE_SECOND_ENTRY
            let confirmed = verified
            #else
            let confirmed = verified && report["status"] as? String == "passed"
            #endif
            if confirmed {
                self.phase = "entered"
                do { try self.writePermit(true) } catch { self.disconnectThenShow("确认状态无法保存，已断开通道。"); return }
                self.setBusy(false); self.statusLabel.stringValue = "已进入"
                self.showMeasurement(report); self.showCheck(report)
                self.exitButton.title = "断开通道"
                #if CLAUDE_SECOND_ENTRY
                self.detailLabel.stringValue = "已使用你确认的固定出口。离开时点击退出。"
                self.enterButton.title = "已确认进入"
                #else
                self.nativeRouteReady = true
                self.detailLabel.stringValue = "专线已连接"
                self.enterButton.title = "打开 Claude 窗口"
                self.enterButton.isEnabled = true
                self.showDNS(report["dns"] as? [String: Any])
                self.nativeClaudeApplication?.activate()
                #endif
            } else { self.disconnectThenShow(response["message"] as? String ?? "确认时检查失败，已阻止进入。") }
        }
    }

    #if !CLAUDE_SECOND_ENTRY
    private var nativeClaudeApplication: NSRunningApplication? {
        NSRunningApplication.runningApplications(withBundleIdentifier: "com.anthropic.claudefordesktop")
            .first(where: { $0.bundleURL?.standardizedFileURL.path == "/Applications/Claude.app" })
    }

    @objc private func openNativeBrowser() {
        guard !usesCage, !quitting, !openingNativeBrowser else { return }
        guard !busy, phase == "entered", nativeRouteReady else {
            showBrowserError("请先通过专用入口打开 Claude，等专用线路检查通过后再试。")
            return
        }
        openingNativeBrowser = true
        let launcher = guardDir.appendingPathComponent("bin/claude-login-browser")
        DispatchQueue.global(qos: .userInitiated).async {
            let process = Process()
            process.executableURL = launcher
            process.arguments = ["https://duckduckgo.com/"]
            process.environment = ["HOME": FileManager.default.homeDirectoryForCurrentUser.path,
                                   "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
            process.standardInput = FileHandle.nullDevice
            process.standardOutput = FileHandle.nullDevice
            process.standardError = FileHandle.nullDevice
            let opened: Bool
            do {
                try process.run()
                process.waitUntilExit()
                opened = process.terminationStatus == 0
            } catch {
                opened = false
            }
            DispatchQueue.main.async {
                self.openingNativeBrowser = false
                if !opened && !self.quitting {
                    self.showBrowserError("请检查专用通道和 Google Chrome，再试一次。")
                }
            }
        }
    }

    private func showBrowserError(_ message: String) {
        let alert = NSAlert()
        alert.messageText = "暂时无法打开专用浏览器"
        alert.informativeText = message
        alert.runModal()
    }
    #endif

    @objc func exitSession() {
        guard !busy || canCancelCheck else { return }
        #if !CLAUDE_SECOND_ENTRY
        if usesCage { stopCage(); return }
        #endif
        disconnectThenShow(nil)
    }

    @objc func emergencyStop() {
        guard !busy else { return }
        let alert = NSAlert()
        alert.messageText = "紧急关闭 Claude？"
        alert.informativeText = "这会先阻断专用网络，再关闭 Claude 与专用浏览器，正在运行的任务会停止。"
        alert.addButton(withTitle: "取消")
        alert.addButton(withTitle: "紧急关闭")
        guard alert.runModal() == .alertSecondButtonReturn else { return }
        active = false; phase = "off"; try? writePermit(false)
        #if !CLAUDE_SECOND_ENTRY
        resetDNS("DNS 出口：未连接")
        #endif
        setBusy(true)
        operation("emergency-stop") { response in
            self.setBusy(false)
            self.statusLabel.stringValue = response["ok"] as? Bool == true ? "已紧急关闭" : "请检查紧急关闭结果"
            self.detailLabel.stringValue = response["message"] as? String ?? "请检查专用网络与 Claude 窗口的关闭结果。"
            self.enterButton.title = self.checkButtonTitle; self.enterButton.keyEquivalent = "\r"
            self.ipLabel.stringValue = "专用出口：已断开"
            if self.quitting {
                if response["ok"] as? Bool == true { NSApp.reply(toApplicationShouldTerminate: true) }
                else { self.quitting = false; NSApp.reply(toApplicationShouldTerminate: false) }
            }
        }
    }

    func disconnectThenShow(_ failure: String?, recheck: Bool = false) {
        #if !CLAUDE_SECOND_ENTRY
        nativeRouteReady = false
        resetDNS("DNS 出口：未连接")
        #endif
        active = false; phase = "off"; try? writePermit(false)
        setBusy(true); statusLabel.stringValue = "正在断开通道…"; detailLabel.stringValue = "正在撤销联网许可，保留 Claude 窗口和任务。"
        ipLabel.stringValue = "专用出口：已断开"
        enterButton.title = checkButtonTitle; enterButton.keyEquivalent = "\r"; exitButton.title = "断开通道"
        checkLabel.stringValue = failure == nil ? "进入检查：下次进入时重新检查" : "检查未通过 · 已阻止进入"
        checkLabel.textColor = failure == nil ? .secondaryLabelColor : .systemRed
        checkedLabel.stringValue = "专用通道关闭后，不会切换到其他出口。"
        operation("stop") { response in
            self.setBusy(false)
            if response["ok"] as? Bool == true {
                self.statusLabel.stringValue = failure == nil ? "通道已断开" : "暂时无法进入"
                self.detailLabel.stringValue = failure ?? "Claude 窗口和任务已保留。可重新检查并确认连接。"
                if self.quitting { NSApp.reply(toApplicationShouldTerminate: true) }
                else if recheck { self.enter() }
            } else {
                self.statusLabel.stringValue = "断开结果尚未确认"
                self.ipLabel.stringValue = "专用出口：暂时无法确认"
                self.detailLabel.stringValue = response["message"] as? String ?? "专用网络状态尚未核对完成，请重试断开通道。"
                if self.quitting { self.quitting = false; NSApp.reply(toApplicationShouldTerminate: false) }
            }
        }
    }

    #if !CLAUDE_SECOND_ENTRY
    private func refreshCheckProgress() {
        guard !polling else { return }
        polling = true
        let generation = operationGeneration
        operation("progress") { response in
            self.polling = false
            guard self.busy, self.active, !self.quitting, self.phase == "checking",
                  self.operationGeneration == generation, response["ok"] as? Bool == true else { return }
            let title: String
            switch response["stage"] as? String {
            case "route": title = "正在核对指定出口…"
            case "dns": title = "出口已核对，正在验证 DNS…"
            case "backup": title = "正在验证同一出口的备用协议…"
            case "services": title = "出口和 DNS 已通过，正在检查 Claude 服务…"
            default: return
            }
            self.statusLabel.stringValue = title
            let elapsed = max(0, Int(ProcessInfo.processInfo.systemUptime - self.checkStartedAt))
            self.checkedLabel.stringValue = "本次检查已用 " + String(elapsed) + " 秒"
        }
    }
    #endif

    func refresh() {
        #if !CLAUDE_SECOND_ENTRY
        if !usesCage { refreshTimeZones() }
        if busy, active, !quitting, phase == "checking" { refreshCheckProgress(); return }
        #endif
        guard !busy, !quitting else { return }
        if active, phase == "awaiting", confirmationExpires <= Date().timeIntervalSince1970 {
            confirmationExpired()
            return
        }
        guard !polling else { return }
        polling = true
        let generation = operationGeneration
        operation("status-v2") { response in
            self.polling = false
            guard !self.busy, !self.quitting, self.operationGeneration == generation else { return }
            #if !CLAUDE_SECOND_ENTRY
            self.updateOrdinaryClaude(response)
            if self.active && self.phase == "entered" && !self.ordinaryClaudePIDs.isEmpty {
                self.disconnectThenShow("检测到 Claude 已从普通图标重开。请重新检查网络，再从专用入口打开。")
                return
            }
            #endif
            if self.active {
                guard response["ok"] as? Bool == true else { self.disconnectThenShow("无法核对保护状态，已阻止联网。"); return }
                if self.phase == "awaiting" {
                    if Date().timeIntervalSince1970 >= self.confirmationExpires { self.confirmationExpired(); return }
                    #if CLAUDE_SECOND_ENTRY
                    if response["route_ready"] as? Bool != true { self.disconnectThenShow("等待确认期间通道已断开，请重新检查。"); return }
                    #else
                    if response["route_ready"] as? Bool == true {
                        let report = response["preflight"] as? [String: Any] ?? [:]
                        self.statusLabel.stringValue = "网络检查通过"
                        self.showNativeEnterAction()
                        self.showMeasurement(response["exit"] as? [String: Any] ?? [:])
                        self.showCheck(report)
                        self.checkedLabel.stringValue = "等待你确认进入 · 结果到期会自动复查"
                        self.showDNS(response["dns"] as? [String: Any] ?? report["dns"] as? [String: Any])
                    } else if let dns = response["dns"] as? [String: Any],
                              ["checking", "unavailable"].contains(dns["status"] as? String ?? "") {
                        self.statusLabel.stringValue = "正在核验专线 DNS"
                        self.enterButton.title = "进入 Claude"
                        self.detailLabel.stringValue = "正在等待指定出口的 DNS 验证。"
                        self.checkLabel.stringValue = "DNS 验证中 · 等待确认"
                        self.checkLabel.textColor = .secondaryLabelColor
                        self.showDNS(dns)
                    } else {
                        self.statusLabel.stringValue = "正在等待线路恢复"
                        self.showNativeEnterAction(waitingForRoute: true)
                        self.ipLabel.stringValue = "专用出口：正在核对"
                        self.checkLabel.stringValue = "正在核对备用线路"
                        self.checkLabel.textColor = .secondaryLabelColor
                        self.checkedLabel.stringValue = "等待验证 · 专用通道尚未开放"
                        self.resetDNS("DNS 出口：等待线路恢复")
                    }
                    #endif
                    return
                }
                if response["desktop"] as? Bool == false && response["browser"] as? Bool != true { self.disconnectThenShow(nil) }
                else if response["ready"] as? Bool == true {
                    let measurement = response["exit"] as? [String: Any] ?? [:]
                    guard measurement["ip"] as? String == fixedExitIP, measurement["region"] as? String == fixedExitRegion else { self.disconnectThenShow("当前实测出口无法确认，已断开通道。"); return }
                    self.statusLabel.stringValue = "已进入"
                    #if CLAUDE_SECOND_ENTRY
                    self.detailLabel.stringValue = "固定使用专用通道。离开时点击退出。"
                    #else
                    self.nativeRouteReady = true
                    self.detailLabel.stringValue = "专线已连接"
                    self.enterButton.title = response["desktop"] as? Bool == true ? "打开 Claude 窗口" : self.checkButtonTitle
                    self.enterButton.isEnabled = true
                    self.showDNS(response["dns"] as? [String: Any])
                    #endif
                    self.showMeasurement(response["exit"] as? [String: Any] ?? [:])
                    self.showCheck(response["preflight"] as? [String: Any] ?? [:])
                } else {
                    self.statusLabel.stringValue = "通道暂时断开"
                    #if CLAUDE_SECOND_ENTRY
                    self.detailLabel.stringValue = "Claude 窗口和任务已保留，正在等待专用通道恢复。"
                    #else
                    self.nativeRouteReady = false
                    self.detailLabel.stringValue = "正在自动重试专线，Claude 窗口和任务已保留。"
                    self.enterButton.title = self.checkButtonTitle
                    self.enterButton.isEnabled = true
                    self.resetDNS("DNS 出口：等待线路恢复")
                    #endif
                    self.ipLabel.stringValue = "专用出口：暂时无法确认"
                    self.checkLabel.stringValue = "连接异常 · 已阻断联网"; self.checkLabel.textColor = .systemRed
                    self.checkedLabel.stringValue = "不会回退到其他 IP，恢复后核对固定出口，再自动恢复连接。"
                }
            } else if response["desktop"] as? Bool == true || response["browser"] as? Bool == true {
                #if !CLAUDE_SECOND_ENTRY
                if !self.ordinaryClaudePIDs.isEmpty {
                    self.statusLabel.stringValue = "专线未连接"
                    self.detailLabel.stringValue = "当前 Claude 是普通方式打开的。请点「检查网络」，再从专用入口重开。"
                    return
                }
                #endif
                self.statusLabel.stringValue = "尚未确认"; self.detailLabel.stringValue = "窗口已保留。请检查网络，再确认恢复专用连接。"
            }
        }
    }

    #if !CLAUDE_SECOND_ENTRY
    private func runCage(_ action: CageEntryAction, completion: @escaping (CageEntryReply) -> Void) {
        let directory = guardDir
        DispatchQueue.global(qos: .userInitiated).async {
            let reply = CageEntryReply.run(action, directory: directory)
            DispatchQueue.main.async { completion(reply) }
        }
    }

    private func enterCage() {
        guard cageMode == .cage, phase != "entered" else { return }
        let action: CageEntryAction = phase == "awaiting" ? .confirm : .prepare
        if action == .confirm && confirmationExpires <= Date().timeIntervalSince1970 {
            stopCage(failure: "检查结果已过期，请重新检查。")
            return
        }

        cageRequest = UUID()
        cageMayNeedStop = true
        setBusy(true)
        statusLabel.stringValue = action == .prepare ? "正在检查专用出口…" : "正在确认并打开 Claude…"
        checkLabel.stringValue = "正在核对印度尼西亚出口"
        checkLabel.textColor = .secondaryLabelColor
        detailLabel.stringValue = "正在通过 Cage 检查专用网络。"
        runCage(action) { reply in
            self.setBusy(false)
            if self.quitting { self.stopCage(); return }
            guard reply.ok, let ip = reply.preflight?.verifiedIPv4 else {
                self.stopCage(failure: reply.message ?? "未能验证 Cage 的印度尼西亚出口。")
                return
            }

            switch action {
            case .prepare:
                guard reply.state == .awaiting, let expiry = reply.expires,
                      expiry.isFinite, expiry > Date().timeIntervalSince1970 else {
                    self.stopCage(failure: "检查结果无法确认或已过期，请重新检查。")
                    return
                }
                self.phase = "awaiting"
                self.confirmationExpires = expiry
                self.cageCheckedIP = ip
                self.enterButton.title = "确认进入 Claude"
                self.statusLabel.stringValue = "网络检查通过"
                self.detailLabel.stringValue = reply.message ?? "请确认进入 Cage 中的 Claude。"
            case .confirm:
                guard reply.state == .on, ip == self.cageCheckedIP else {
                    self.stopCage(failure: "确认时的 Cage 出口与检查结果不一致。")
                    return
                }
                self.phase = "entered"
                self.enterButton.title = "已进入 Claude"
                self.enterButton.isEnabled = false
                self.statusLabel.stringValue = "已进入"
                self.detailLabel.stringValue = reply.message ?? "Claude 正在 Cage 中运行。"
            default:
                return
            }
            self.checkLabel.stringValue = "检查通过 · 印度尼西亚"
            self.checkLabel.textColor = .systemGreen
            self.showMeasurement(["ip": ip, "region": "ID"])
        }
    }

    private func stopCage(failure: String? = nil) {
        cageRequest = UUID()
        phase = "off"
        confirmationExpires = 0
        cageCheckedIP = nil
        setBusy(true)
        statusLabel.stringValue = "正在断开通道…"
        runCage(.stop) { reply in
            let stopped = reply.ok && reply.state == .off
            self.cageMayNeedStop = !stopped
            self.setBusy(false)
            self.enterButton.title = "检查网络"
            self.statusLabel.stringValue = stopped ? (failure == nil ? "通道已断开" : "暂时无法进入") : "断开结果尚未确认"
            self.ipLabel.stringValue = stopped ? "专用出口：已断开" : "专用出口：暂时无法确认"
            self.detailLabel.stringValue = failure ?? reply.message ?? (stopped
                ? "Cage 的窗口和任务已保留。"
                : "请在 Cage 中核对网络状态。")
            self.checkLabel.stringValue = failure == nil ? "进入检查：等待开始" : "检查未通过"
            self.checkLabel.textColor = failure == nil ? .secondaryLabelColor : .systemRed
            if self.quitting {
                self.quitting = false
                NSApp.reply(toApplicationShouldTerminate: stopped)
            }
        }
    }

    private func refreshCage() {
        guard cageMode == .cage else {
            enterButton.isEnabled = false
            exitButton.isEnabled = false
            statusLabel.stringValue = "Cage 模式配置无效"
            detailLabel.stringValue = "请检查专用入口的配置。"
            return
        }
        guard !busy, !polling, !quitting else { return }
        if phase == "awaiting" && confirmationExpires <= Date().timeIntervalSince1970 {
            stopCage(failure: "检查结果已过期，请重新检查。")
            return
        }
        let request = cageRequest
        polling = true
        runCage(.status) { reply in
            self.polling = false
            guard !self.busy, !self.quitting, self.cageRequest == request else { return }
            if self.phase == "entered" {
                guard reply.ok, reply.state == .on, reply.preflight?.verifiedIPv4 == self.cageCheckedIP else {
                    self.stopCage(failure: reply.message ?? "Cage 的专用连接已无法确认。")
                    return
                }
            } else if self.phase == "off", let message = reply.message {
                self.detailLabel.stringValue = message
            }
        }
    }
    #endif

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if lockFD < 0 { return .terminateNow }
        if quitting { return .terminateLater }
        #if !CLAUDE_SECOND_ENTRY
        if usesCage {
            guard cageMode == .cage, busy || cageMayNeedStop else { return .terminateNow }
            quitting = true
            if !busy { stopCage() }
            return .terminateLater
        }
        #endif
        quitting = true; active = false; try? writePermit(false)
        if !busy { disconnectThenShow(nil) }
        return .terminateLater
    }
    func applicationWillTerminate(_ notification: Notification) {
        heartbeat?.invalidate(); monitor?.invalidate()
        if lockFD >= 0 { flock(lockFD, LOCK_UN); Darwin.close(lockFD) }
    }
    func windowShouldClose(_ sender: NSWindow) -> Bool { NSApp.terminate(nil); return false }
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        window.makeKeyAndOrderFront(nil)
        return true
    }
}
#endif
let application = NSApplication.shared
#if PUBLIC_DESKTOP_ENTRY
let delegate = PublicDesktopEntry()
#elseif EMBEDDED_EGRESS_FILTER
// Existing private installations retain their original gate and exit checks.
let legacyState = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".claude-guard/state.json")
let delegate: NSApplicationDelegate = FileManager.default.fileExists(atPath: legacyState.path)
    ? AppDelegate() : PublicDesktopEntry()
#else
let delegate = AppDelegate()
#endif
application.delegate = delegate
application.run()
