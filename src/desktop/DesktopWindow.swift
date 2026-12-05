import AppKit

final class IPDisplayField: NSTextField {
    private var unmaskedValue: String?
    var hidesAddress = true {
        didSet { stringValue = unmaskedValue ?? super.stringValue }
    }

    override var stringValue: String {
        get { super.stringValue }
        set {
            unmaskedValue = newValue
            super.stringValue = hidesAddress ? Self.masked(newValue) : newValue
        }
    }

    static func masked(_ text: String) -> String {
        text.replacingOccurrences(of: #"(?<![0-9.])([0-9]{1,3})\.[0-9]{1,3}\.[0-9]{1,3}\.([0-9]{1,3})(?![0-9.])"#,
                                  with: "$1.•••.•••.$2", options: .regularExpression)
            .replacingOccurrences(of: #"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])"#,
                                  with: "•••:•••", options: .regularExpression)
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

final class DesktopWindow: NSWindow {
    let status = NSTextField(labelWithString: "尚未进入")
    let detail = IPDisplayField(wrappingLabelWithString: "先检查专用出口，再由你确认进入。")
    let expected = IPDisplayField(labelWithString: "指定出口：尚未配置")
    let measured = IPDisplayField(labelWithString: "专用出口：尚未确认")
    let dns = IPDisplayField(wrappingLabelWithString: "DNS 出口：等待检查")
    let timeZones = NSTextField(wrappingLabelWithString: "")
    let protection = NSTextField(wrappingLabelWithString: "禁止绕行：正在读取防火墙状态")
    let check = NSTextField(labelWithString: "进入检查：等待开始")
    let checked = NSTextField(labelWithString: "每次进入前重新检查，只通过专用通道检测。")
    let connect = NSButton(title: "检查网络", target: nil, action: nil)
    let disconnect = NSButton(title: "断开通道", target: nil, action: nil)
    let importRoute = NSButton(title: "导入线路…", target: nil, action: nil)
    private let visibility = NSButton()
    private let accent = NSColor(calibratedRed: 0.76, green: 0.39, blue: 0.27, alpha: 1)

    init() {
        super.init(contentRect: NSRect(x: 0, y: 0, width: 470, height: 546),
                   styleMask: [.titled, .closable, .miniaturizable], backing: .buffered, defer: false)
        title = "Claude 专用入口"
        isReleasedWhenClosed = false
        let view = NSView()
        contentView = view
        let icon = NSImageView()
        icon.image = NSImage(systemSymbolName: "door.left.hand.open", accessibilityDescription: nil)
        icon.symbolConfiguration = .init(pointSize: 33, weight: .medium)
        icon.contentTintColor = accent

        status.font = .systemFont(ofSize: 24, weight: .semibold)
        status.alignment = .center
        detail.font = .systemFont(ofSize: 13)
        detail.textColor = .secondaryLabelColor
        detail.alignment = .center
        detail.maximumNumberOfLines = 3
        expected.font = .monospacedSystemFont(ofSize: 12, weight: .regular)
        expected.textColor = .secondaryLabelColor
        measured.font = .monospacedSystemFont(ofSize: 13, weight: .medium)
        dns.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        for label in [dns, timeZones, protection, checked] {
            label.textColor = .secondaryLabelColor
            label.font = label === dns ? .monospacedSystemFont(ofSize: 11, weight: .regular) : .systemFont(ofSize: 11)
            label.maximumNumberOfLines = 2
        }
        check.font = .systemFont(ofSize: 13, weight: .medium)
        visibility.isBordered = false
        visibility.imagePosition = .imageOnly
        visibility.contentTintColor = .secondaryLabelColor
        visibility.target = self
        visibility.action = #selector(toggleVisibility)
        applyVisibility()
        for button in [connect, disconnect] {
            button.bezelStyle = .rounded
            button.controlSize = .large
            button.font = .systemFont(ofSize: 15, weight: .medium)
        }
        connect.bezelColor = accent
        connect.keyEquivalent = "\r"
        importRoute.bezelStyle = .inline

        let note = NSTextField(wrappingLabelWithString: "先检查网络，再确认进入。断开通道会保留 Claude 窗口和登录状态。")
        note.font = .systemFont(ofSize: 11)
        note.textColor = .secondaryLabelColor
        note.alignment = .center

        let card = StatusCard()
        for item in [icon, status, detail, card, connect, disconnect, importRoute, note] {
            item.translatesAutoresizingMaskIntoConstraints = false
            view.addSubview(item)
        }
        let rows = [expected, measured, dns, timeZones, protection, check, checked]
        for item in rows + [visibility] {
            item.translatesAutoresizingMaskIntoConstraints = false
            card.addSubview(item)
        }
        NSLayoutConstraint.activate([
            icon.topAnchor.constraint(equalTo: view.topAnchor, constant: 27),
            icon.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            icon.widthAnchor.constraint(equalToConstant: 44),
            icon.heightAnchor.constraint(equalToConstant: 44),
            status.topAnchor.constraint(equalTo: icon.bottomAnchor, constant: 13),
            status.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 22),
            status.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -22),
            detail.topAnchor.constraint(equalTo: status.bottomAnchor, constant: 9),
            detail.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 28),
            detail.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -28),
            detail.heightAnchor.constraint(equalToConstant: 46),
            card.topAnchor.constraint(equalTo: detail.bottomAnchor, constant: 5),
            card.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 30),
            card.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -30),
            card.heightAnchor.constraint(greaterThanOrEqualToConstant: 210),
            expected.topAnchor.constraint(equalTo: card.topAnchor, constant: 12),
            visibility.centerYAnchor.constraint(equalTo: expected.centerYAnchor),
            visibility.trailingAnchor.constraint(equalTo: card.trailingAnchor, constant: -10),
            visibility.widthAnchor.constraint(equalToConstant: 28),
            visibility.heightAnchor.constraint(equalToConstant: 24),
            checked.bottomAnchor.constraint(lessThanOrEqualTo: card.bottomAnchor, constant: -12),
            connect.topAnchor.constraint(equalTo: card.bottomAnchor, constant: 17),
            connect.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 40),
            connect.widthAnchor.constraint(equalToConstant: 176),
            connect.heightAnchor.constraint(equalToConstant: 40),
            disconnect.topAnchor.constraint(equalTo: connect.topAnchor),
            disconnect.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -40),
            disconnect.widthAnchor.constraint(equalTo: connect.widthAnchor),
            disconnect.heightAnchor.constraint(equalTo: connect.heightAnchor),
            importRoute.topAnchor.constraint(equalTo: connect.bottomAnchor, constant: 9),
            importRoute.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            note.topAnchor.constraint(equalTo: importRoute.bottomAnchor, constant: 11),
            note.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            note.widthAnchor.constraint(equalToConstant: 390),
            note.bottomAnchor.constraint(lessThanOrEqualTo: view.bottomAnchor, constant: -14),
        ])
        let compactCard = card.heightAnchor.constraint(equalToConstant: 210)
        compactCard.priority = .defaultHigh
        compactCard.isActive = true
        for (i, row) in rows.enumerated() {
            let trailing = i < 2 ? visibility.leadingAnchor : card.trailingAnchor
            NSLayoutConstraint.activate([
                row.leadingAnchor.constraint(equalTo: card.leadingAnchor, constant: 14),
                row.trailingAnchor.constraint(equalTo: trailing, constant: i < 2 ? -4 : -14),
            ])
            if i > 0 { row.topAnchor.constraint(equalTo: rows[i - 1].bottomAnchor, constant: i == 1 ? 7 : 6).isActive = true }
        }
    }

    @objc private func toggleVisibility() {
        expected.hidesAddress.toggle()
        applyVisibility()
    }

    private func applyVisibility() {
        let hidden = expected.hidesAddress
        for field in [detail, measured, dns] { field.hidesAddress = hidden }
        let name = hidden ? "显示完整 IP" : "隐藏部分 IP"
        visibility.image = NSImage(systemSymbolName: hidden ? "eye" : "eye.slash", accessibilityDescription: nil)
        visibility.toolTip = name
        visibility.setAccessibilityLabel(name)
    }

    func showExpected(_ ip: String?, timeZone: String?) {
        expected.stringValue = ip.map { "指定出口：\($0)" } ?? "指定出口：尚未配置"
        let locale = Locale(identifier: "zh_CN")
        func label(_ zone: TimeZone) -> String {
            let minutes = zone.secondsFromGMT() / 60
            let offset = String(format: "%@%02d:%02d", minutes < 0 ? "-" : "+", abs(minutes) / 60, abs(minutes) % 60)
            return "\(zone.localizedName(for: .generic, locale: locale) ?? zone.identifier)（UTC\(offset)）"
        }
        let local = "本机时区 " + label(.autoupdatingCurrent)
        let reference = timeZone.flatMap(TimeZone.init(identifier:)).map { " · 出口参考时区 " + label($0) }
        timeZones.stringValue = local + (reference ?? "")
    }
}
