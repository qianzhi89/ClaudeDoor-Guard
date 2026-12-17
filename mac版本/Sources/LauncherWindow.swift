import Cocoa

// MARK: - Color Palette (exact match to Windows ClaudeDoor Guard)
enum Palette {
    static func rgba(_ r: UInt8, _ g: UInt8, _ b: UInt8, _ a: CGFloat = 1.0) -> NSColor {
        NSColor(srgbRed: CGFloat(r) / 255.0, green: CGFloat(g) / 255.0, blue: CGFloat(b) / 255.0, alpha: a)
    }

    static let ink = rgba(0x11, 0x11, 0x13, 0.93)
    static let edge = rgba(0xFF, 0xFF, 0xFF, 0.29)
    static let white = rgba(0xF8, 0xF5, 0xF2, 1.0)
    static let muted = rgba(0xC7, 0xBD, 0xB5, 1.0)
    static let orange = rgba(0xD9, 0x77, 0x57, 1.0)
    static let pass = rgba(0x5E, 0xC2, 0x8B, 1.0)
    static let warn = rgba(0xE6, 0xB4, 0x50, 1.0)
    static let fail = rgba(0xE0, 0x6C, 0x62, 1.0)

    static let rowBg = rgba(0x11, 0x11, 0x13, 0.72)
    static let rowWarnBg = rgba(0x22, 0x1C, 0x12, 0.76)
    static let rowFailBg = rgba(0x24, 0x14, 0x14, 0.80)
    static let rowBorder = rgba(0xFF, 0xFF, 0xFF, 0.13)
    static let rowWarnBorder = rgba(0xE6, 0xB4, 0x50, 0.35)
    static let rowFailBorder = rgba(0xE0, 0x6C, 0x62, 0.42)

    static let badgePassBg = rgba(0x5E, 0xC2, 0x8B, 0.18)
    static let badgeWarnBg = rgba(0xE6, 0xB4, 0x50, 0.18)
    static let badgeFailBg = rgba(0xE0, 0x6C, 0x62, 0.20)
    static let badgeBusyBg = rgba(0xFF, 0xFF, 0xFF, 0.14)
}

// MARK: - Custom Frameless Borderless Window (supports Key / Esc / Enter)
final class BorderlessKeyWindow: NSWindow {
    var onEscape: (() -> Void)?
    var onReturn: (() -> Void)?

    override var canBecomeKey: Bool { return true }
    override var canBecomeMain: Bool { return true }

    override func keyDown(with event: NSEvent) {
        if event.keyCode == 53 { // Escape
            onEscape?()
            return
        }
        if event.keyCode == 36 || event.keyCode == 76 { // Return / Enter
            onReturn?()
            return
        }
        super.keyDown(with: event)
    }
}

// MARK: - Flipped Helper Views
final class FlippedView: NSView {
    override var isFlipped: Bool { return true }
}

final class DragHeaderView: NSView {
    override var isFlipped: Bool { return true }
    override func mouseDown(with event: NSEvent) {
        window?.performDrag(with: event)
    }
}

// MARK: - Glass Card Surface View
final class GlassCardView: NSView {
    override var isFlipped: Bool { return true }

    override func draw(_ dirtyRect: NSRect) {
        let rect = bounds.insetBy(dx: 0.5, dy: 0.5)
        let path = NSBezierPath(roundedRect: rect, xRadius: 22, yRadius: 22)

        // Base dark translucent gradient
        if let grad = NSGradient(colorsAndLocations:
            (Palette.rgba(0x2B, 0x2B, 0x2F, 0.84), 0.0),
            (Palette.rgba(0x15, 0x15, 0x17, 0.88), 0.47),
            (Palette.rgba(0x07, 0x07, 0x08, 0.94), 1.0)) {
            grad.draw(in: path, angle: 310)
        }

        // Top-left soft glass specular glow
        NSGraphicsContext.saveGraphicsState()
        path.addClip()
        if let ctx = NSGraphicsContext.current?.cgContext {
            let colors = [Palette.rgba(0xFF, 0xFF, 0xFF, 0.14).cgColor,
                          Palette.rgba(0xFF, 0xFF, 0xFF, 0.0).cgColor] as CFArray
            if let radial = CGGradient(colorsSpace: CGColorSpaceCreateDeviceRGB(), colors: colors, locations: [0.0, 1.0]) {
                let center = CGPoint(x: bounds.width * 0.22, y: 0)
                ctx.drawRadialGradient(radial, startCenter: center, startRadius: 0, endCenter: center, endRadius: bounds.width * 0.85, options: [])
            }
        }
        NSGraphicsContext.restoreGraphicsState()

        // Outer glass edge highlight
        Palette.rgba(0xFF, 0xFF, 0xFF, 0.26).setStroke()
        path.lineWidth = 1.0
        path.stroke()
    }
}

// MARK: - Custom Styled Glass Button
final class GlassButton: NSButton {
    enum Variant {
        case standard
        case primaryEnter
        case primaryFix
        case syncAmber
        case closeIcon
    }

    var variant: Variant = .standard { didSet { needsDisplay = true } }
    private var isHovered = false
    private var trackingAreaRef: NSTrackingArea?

    override var isFlipped: Bool { return true }

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        isBordered = false
        title = ""
        focusRingType = .none
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) not supported") }

    override func updateTrackingAreas() {
        super.updateTrackingAreas()
        if let existing = trackingAreaRef { removeTrackingArea(existing) }
        let area = NSTrackingArea(rect: bounds, options: [.mouseEnteredAndExited, .activeAlways, .inVisibleRect], owner: self, userInfo: nil)
        addTrackingArea(area)
        trackingAreaRef = area
    }

    override func mouseEntered(with event: NSEvent) { isHovered = true; needsDisplay = true }
    override func mouseExited(with event: NSEvent) { isHovered = false; needsDisplay = true }

    override func draw(_ dirtyRect: NSRect) {
        let alpha: CGFloat = isEnabled ? 1.0 : 0.58
        let rect = bounds.insetBy(dx: 0.5, dy: 0.5)
        let radius: CGFloat = (variant == .closeIcon) ? 8 : 9
        let path = NSBezierPath(roundedRect: rect, xRadius: radius, yRadius: radius)

        var bg: NSColor
        var border: NSColor
        var textCol: NSColor

        switch variant {
        case .standard, .closeIcon:
            bg = isHighlighted ? Palette.rgba(0x30, 0x24, 0x1F, alpha) : (isHovered ? Palette.rgba(0x21, 0x1D, 0x1B, alpha) : Palette.ink.withAlphaComponent(0.92 * alpha))
            border = isHovered ? Palette.rgba(0x78, 0x54, 0x47, alpha) : Palette.edge.withAlphaComponent(0.32 * alpha)
            textCol = Palette.white.withAlphaComponent(alpha)
        case .primaryEnter:
            bg = isHighlighted ? Palette.rgba(0x30, 0x24, 0x1F, alpha) : (isHovered ? Palette.rgba(0x21, 0x1D, 0x1B, alpha) : Palette.ink.withAlphaComponent(0.95 * alpha))
            border = isHovered ? Palette.orange.withAlphaComponent(alpha) : Palette.edge.withAlphaComponent(0.40 * alpha)
            textCol = Palette.white.withAlphaComponent(alpha)
        case .primaryFix:
            bg = isHighlighted ? Palette.rgba(0x36, 0x20, 0x1A, alpha) : (isHovered ? Palette.rgba(0x30, 0x1C, 0x16, alpha) : Palette.rgba(0x28, 0x18, 0x14, 0.96 * alpha))
            border = Palette.orange.withAlphaComponent(alpha)
            textCol = Palette.white.withAlphaComponent(alpha)
        case .syncAmber:
            bg = isHighlighted ? Palette.rgba(0x38, 0x2F, 0x1B, alpha) : (isHovered ? Palette.rgba(0x2F, 0x28, 0x18, alpha) : Palette.rgba(0x26, 0x20, 0x14, 0.95 * alpha))
            border = Palette.warn.withAlphaComponent(alpha)
            textCol = Palette.warn.withAlphaComponent(alpha)
        }

        bg.setFill()
        path.fill()
        border.setStroke()
        path.lineWidth = 1.0
        path.stroke()

        if variant == .closeIcon {
            let xPath = NSBezierPath()
            let cx = bounds.midX, cy = bounds.midY
            xPath.move(to: NSPoint(x: cx - 3.5, y: cy - 3.5))
            xPath.line(to: NSPoint(x: cx + 3.5, y: cy + 3.5))
            xPath.move(to: NSPoint(x: cx + 3.5, y: cy - 3.5))
            xPath.line(to: NSPoint(x: cx - 3.5, y: cy + 3.5))
            Palette.muted.withAlphaComponent(alpha).setStroke()
            xPath.lineWidth = 1.3
            xPath.lineCapStyle = .round
            xPath.stroke()
            return
        }

        let fontSize: CGFloat = (variant == .primaryEnter || variant == .primaryFix) ? 13 : ((variant == .syncAmber) ? 10.5 : 11)
        let weight: NSFont.Weight = (variant == .primaryEnter || variant == .primaryFix) ? .semibold : .regular
        let attrs: [NSAttributedString.Key: Any] = [
            .font: NSFont.systemFont(ofSize: fontSize, weight: weight),
            .foregroundColor: textCol
        ]
        let attrStr = NSAttributedString(string: title, attributes: attrs)
        let sz = attrStr.size()

        if variant == .primaryEnter || variant == .primaryFix {
            attrStr.draw(at: NSPoint(x: 14, y: (bounds.height - sz.height) / 2.0 - 0.5))
            let iconX = bounds.width - 26
            let iconY = bounds.height / 2.0
            Palette.orange.withAlphaComponent(alpha).setStroke()

            if variant == .primaryEnter {
                let arrow = NSBezierPath()
                arrow.move(to: NSPoint(x: iconX, y: iconY))
                arrow.line(to: NSPoint(x: iconX + 11, y: iconY))
                arrow.move(to: NSPoint(x: iconX + 7, y: iconY - 4))
                arrow.line(to: NSPoint(x: iconX + 11, y: iconY))
                arrow.line(to: NSPoint(x: iconX + 7, y: iconY + 4))
                arrow.lineWidth = 1.6
                arrow.lineCapStyle = .round
                arrow.lineJoinStyle = .round
                arrow.stroke()
            } else {
                let shield = NSBezierPath()
                let ox = iconX - 1
                let oy = iconY - 6.5
                shield.move(to: NSPoint(x: ox + 6, y: oy + 0.5))
                shield.line(to: NSPoint(x: ox + 11, y: oy + 2.7))
                shield.line(to: NSPoint(x: ox + 11, y: oy + 6.7))
                shield.curve(to: NSPoint(x: ox + 6, y: oy + 12.6),
                             controlPoint1: NSPoint(x: ox + 11, y: oy + 9.6),
                             controlPoint2: NSPoint(x: ox + 8.8, y: oy + 11.6))
                shield.curve(to: NSPoint(x: ox + 1, y: oy + 6.7),
                             controlPoint1: NSPoint(x: ox + 3.2, y: oy + 11.6),
                             controlPoint2: NSPoint(x: ox + 1, y: oy + 9.6))
                shield.line(to: NSPoint(x: ox + 1, y: oy + 2.7))
                shield.close()
                shield.lineWidth = 1.4
                shield.lineJoinStyle = .round
                shield.stroke()
            }
        } else {
            attrStr.draw(at: NSPoint(x: (bounds.width - sz.width) / 2.0, y: (bounds.height - sz.height) / 2.0 - 0.5))
        }
    }
}

// MARK: - Main Launcher Window Controller
final class LauncherController {
    let window: BorderlessKeyWindow

    private let doorView = DoorVisualView(frame: NSRect(x: 170, y: 6, width: 96, height: 102))
    private let summaryBadge = FlippedView()
    private let summaryBadgeLabel = NSTextField(labelWithString: "检测中…")
    private let syncLangButton = GlassButton()
    private let refreshButton = GlassButton()

    private let exitCard = FlippedView()
    private let exitDot = NSView()
    private let exitIpLabel = NSTextField(labelWithString: "正在检测代理内核、出口与设备…")
    private let exitSubLabel = NSTextField(labelWithString: "")

    private let scrollView = NSScrollView()
    private let listDocView = FlippedView()

    private let startButton = GlassButton()
    private let fixButton = GlassButton()
    private let statusLabel = NSTextField(labelWithString: "")

    private var busy = false
    private var lastReport: ScanReport?

    init() {
        let winWidth: CGFloat = 444
        let winHeight: CGFloat = 606

        window = BorderlessKeyWindow(
            contentRect: NSRect(x: 0, y: 0, width: winWidth, height: winHeight),
            styleMask: [.borderless],
            backing: .buffered,
            defer: false
        )
        window.title = "Claude 桌面端安全启动器"
        window.isOpaque = false
        window.backgroundColor = .clear
        window.hasShadow = true
        window.level = .normal
        window.center()

        buildUI(width: winWidth, height: winHeight)

        window.onEscape = { [weak self] in
            self?.window.close()
            NSApp.terminate(nil)
        }
        window.onReturn = { [weak self] in
            self?.handleDefaultAction()
        }
    }

    func showAndStartScan() {
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        runScan()
    }

    private func buildUI(width: CGFloat, height: CGFloat) {
        let root = FlippedView(frame: NSRect(x: 0, y: 0, width: width, height: height))
        root.wantsLayer = true
        window.contentView = root

        // macOS native vibrancy blur backdrop clipped to rounded card
        let visual = NSVisualEffectView(frame: NSRect(x: 4, y: 4, width: width - 8, height: height - 8))
        visual.material = .hudWindow
        visual.blendingMode = .behindWindow
        visual.state = .active
        visual.wantsLayer = true
        visual.layer?.cornerRadius = 22
        visual.layer?.masksToBounds = true
        root.addSubview(visual)

        let card = GlassCardView(frame: NSRect(x: 4, y: 4, width: width - 8, height: height - 8))
        card.wantsLayer = true
        root.addSubview(card)

        let cw = card.bounds.width // 436

        // Draggable Header with animated Door + "Claude" title
        let header = DragHeaderView(frame: NSRect(x: 0, y: 0, width: cw, height: 134))
        card.addSubview(header)
        header.addSubview(doorView)

        let titleLabel = NSTextField(labelWithString: "Claude")
        titleLabel.font = NSFont.systemFont(ofSize: 25, weight: .semibold)
        titleLabel.textColor = Palette.white
        titleLabel.alignment = .center
        titleLabel.frame = NSRect(x: 0, y: 98, width: cw, height: 32)
        header.addSubview(titleLabel)

        // Close Button (top-right)
        let closeBtn = GlassButton(frame: NSRect(x: cw - 37, y: 11, width: 26, height: 26))
        closeBtn.variant = .closeIcon
        closeBtn.toolTip = "关闭 (Esc)"
        closeBtn.target = self
        closeBtn.action = #selector(onCloseClicked)
        card.addSubview(closeBtn)

        let padX: CGFloat = 24
        let innerW = cw - padX * 2 // 388

        // Row 0: Section Header + Badge + SyncLang + Refresh (y: 138, h: 28)
        let secTitle = NSTextField(labelWithString: "安全环境自检")
        secTitle.font = NSFont.systemFont(ofSize: 12, weight: .semibold)
        secTitle.textColor = Palette.white
        secTitle.frame = NSRect(x: padX, y: 143, width: 78, height: 18)
        card.addSubview(secTitle)

        summaryBadge.wantsLayer = true
        summaryBadge.layer?.cornerRadius = 6
        summaryBadge.layer?.backgroundColor = Palette.badgeBusyBg.cgColor
        summaryBadge.frame = NSRect(x: padX + 82, y: 142, width: 142, height: 20)
        card.addSubview(summaryBadge)

        summaryBadgeLabel.font = NSFont.systemFont(ofSize: 10.5, weight: .regular)
        summaryBadgeLabel.textColor = Palette.muted
        summaryBadgeLabel.alignment = .center
        summaryBadgeLabel.frame = NSRect(x: 6, y: 2, width: 130, height: 16)
        summaryBadge.addSubview(summaryBadgeLabel)

        refreshButton.frame = NSRect(x: padX + innerW - 52, y: 140, width: 52, height: 24)
        refreshButton.variant = .standard
        refreshButton.title = "重检"
        refreshButton.toolTip = "重新执行全部 17 项检测"
        refreshButton.target = self
        refreshButton.action = #selector(onRefreshClicked)
        card.addSubview(refreshButton)

        syncLangButton.frame = NSRect(x: padX + innerW - 52 - 78, y: 140, width: 72, height: 24)
        syncLangButton.variant = .syncAmber
        syncLangButton.title = "同步语言"
        syncLangButton.toolTip = "将 Claude 与浏览器语言对齐到当前出口国家（无该国语言包时默认英语）"
        syncLangButton.isHidden = true
        syncLangButton.target = self
        syncLangButton.action = #selector(onSyncLangClicked)
        card.addSubview(syncLangButton)

        // Row 1: Compact 3-column Exit Card (y: 170, h: 38)
        exitCard.frame = NSRect(x: padX, y: 170, width: innerW, height: 38)
        exitCard.wantsLayer = true
        exitCard.layer?.cornerRadius = 9
        exitCard.layer?.backgroundColor = Palette.ink.cgColor
        exitCard.layer?.borderWidth = 1
        exitCard.layer?.borderColor = Palette.edge.cgColor
        card.addSubview(exitCard)

        exitDot.frame = NSRect(x: 12, y: 15, width: 8, height: 8)
        exitDot.wantsLayer = true
        exitDot.layer?.cornerRadius = 4
        exitDot.layer?.backgroundColor = Palette.orange.cgColor
        exitCard.addSubview(exitDot)

        exitIpLabel.frame = NSRect(x: 28, y: 10, width: 224, height: 18)
        exitIpLabel.font = NSFont.systemFont(ofSize: 12.5, weight: .regular)
        exitIpLabel.textColor = Palette.white
        exitIpLabel.lineBreakMode = .byTruncatingTail
        exitCard.addSubview(exitIpLabel)

        exitSubLabel.frame = NSRect(x: 256, y: 11, width: innerW - 266, height: 16)
        exitSubLabel.font = NSFont.systemFont(ofSize: 10.5, weight: .regular)
        exitSubLabel.textColor = Palette.muted
        exitSubLabel.alignment = .right
        exitSubLabel.lineBreakMode = .byTruncatingTail
        exitCard.addSubview(exitSubLabel)

        // Row 2: Scrollable 17-item Check List Container (y: 216, h: 294)
        let listBox = FlippedView(frame: NSRect(x: padX, y: 216, width: innerW, height: 294))
        listBox.wantsLayer = true
        listBox.layer?.cornerRadius = 10
        listBox.layer?.backgroundColor = Palette.rgba(0x0B, 0x0B, 0x0D, 0.44).cgColor
        listBox.layer?.borderWidth = 1
        listBox.layer?.borderColor = Palette.rgba(0xFF, 0xFF, 0xFF, 0.14).cgColor
        card.addSubview(listBox)

        scrollView.frame = NSRect(x: 6, y: 6, width: innerW - 10, height: 282)
        scrollView.drawsBackground = false
        scrollView.hasVerticalScroller = true
        scrollView.hasHorizontalScroller = false
        scrollView.scrollerStyle = .overlay
        scrollView.autohidesScrollers = true
        scrollView.documentView = listDocView
        listBox.addSubview(scrollView)

        // Row 3: Dynamic Primary Action Button (y: 520, h: 42)
        startButton.frame = NSRect(x: padX, y: 520, width: innerW, height: 42)
        startButton.variant = .primaryEnter
        startButton.title = "进入 Claude 桌面端"
        startButton.isHidden = true
        startButton.target = self
        startButton.action = #selector(onStartClaudeClicked)
        card.addSubview(startButton)

        fixButton.frame = NSRect(x: padX, y: 520, width: innerW, height: 42)
        fixButton.variant = .primaryFix
        fixButton.title = "一键修复并重检"
        fixButton.isHidden = true
        fixButton.target = self
        fixButton.action = #selector(onFixClicked)
        card.addSubview(fixButton)

        // Row 4: Status Text (y: 570, h: 18)
        statusLabel.frame = NSRect(x: padX, y: 570, width: innerW, height: 18)
        statusLabel.font = NSFont.systemFont(ofSize: 11, weight: .regular)
        statusLabel.textColor = Palette.muted
        statusLabel.lineBreakMode = .byTruncatingTail
        card.addSubview(statusLabel)
    }

    // MARK: - Actions
    @objc private func onCloseClicked() {
        window.close()
        NSApp.terminate(nil)
    }

    @objc private func onRefreshClicked() {
        runScan()
    }

    private func handleDefaultAction() {
        if busy { return }
        if !startButton.isHidden && startButton.isEnabled {
            onStartClaudeClicked()
        } else if !fixButton.isHidden && fixButton.isEnabled {
            onFixClicked()
        }
    }

    private func runScan() {
        if busy { return }
        busy = true
        refreshButton.isEnabled = false
        syncLangButton.isHidden = true
        startButton.isHidden = true
        fixButton.isHidden = true
        doorView.setOpen(false)

        updateBadge(text: "检测中…", textColor: Palette.muted, bgColor: Palette.badgeBusyBg)
        exitDot.layer?.backgroundColor = Palette.orange.cgColor
        exitCard.layer?.borderColor = Palette.edge.cgColor
        exitIpLabel.stringValue = "正在并发执行 17 项网络与设备检测…"
        exitIpLabel.toolTip = nil
        exitSubLabel.stringValue = ""
        setStatus("正在自动识别代理内核、IP 纯净度、DNS/DoH、TLS、QUIC、防火墙与语言匹配…")

        renderCheckItems(SecurityScanner.createPendingSkeleton())

        SecurityScanner.runFullScan { [weak self] report in
            guard let self = self else { return }
            self.lastReport = report
            self.applyReport(report)
            self.busy = false
            self.refreshButton.isEnabled = true
        }
    }

    private func applyReport(_ report: ScanReport) {
        renderCheckItems(report.items)

        let kernelTag = report.proxyInfo.detected
            ? report.proxyInfo.kernelName
            : (report.canEnter ? "透明代理" : "无内核")

        let cityOrColo: String = {
            if let c = report.geoInfo.cityName, !c.isEmpty { return c }
            return report.exitColo ?? ""
        }()

        if let ip = report.exitIp, !ip.isEmpty {
            let locPart = (report.exitCountry?.isEmpty == false) ? " · \(report.exitCountry!)" : ""
            let cityPart = cityOrColo.isEmpty ? "" : " (\(cityOrColo))"
            exitIpLabel.stringValue = ip + locPart + cityPart
            exitIpLabel.toolTip = exitIpLabel.stringValue
            let locSuffix = report.targetRegion.map { " · \($0.claudeLocale)" } ?? ""
            exitSubLabel.stringValue = kernelTag + locSuffix
        } else {
            exitIpLabel.stringValue = "未检测到海外出口"
            exitIpLabel.toolTip = nil
            exitSubLabel.stringValue = kernelTag
        }

        if report.hasLanguageWarn, let tr = report.targetRegion {
            syncLangButton.title = "同步 \(tr.claudeLocale)"
            syncLangButton.isHidden = false
            syncLangButton.isEnabled = true
        } else {
            syncLangButton.isHidden = true
        }

        let df = DateFormatter()
        df.dateFormat = "HH:mm:ss"
        let timeStr = df.string(from: report.checkedAt)

        if report.canEnter {
            exitDot.layer?.backgroundColor = Palette.pass.cgColor
            exitCard.layer?.borderColor = Palette.pass.cgColor
            if report.warnCount > 0 {
                updateBadge(text: "通过 \(report.passCount)/\(report.items.count) · \(report.warnCount) 提醒", textColor: Palette.warn, bgColor: Palette.badgeWarnBg)
                setStatus("安全通过 (\(timeStr)) · \(report.warnCount) 项柔和提醒不阻拦进入（悬停条目查看详情）")
            } else {
                updateBadge(text: "\(report.passCount)/\(report.items.count) 全绿通过", textColor: Palette.pass, bgColor: Palette.badgePassBg)
                setStatus("检测完成 (\(timeStr)) · 全部网络与设备安全项已通过")
            }
            fixButton.isHidden = true
            showButtonFadeIn(startButton)
        } else {
            exitDot.layer?.backgroundColor = Palette.fail.cgColor
            exitCard.layer?.borderColor = Palette.rowFailBorder.cgColor
            updateBadge(text: "通过 \(report.passCount)/\(report.items.count) · 异常 \(report.failCount)", textColor: Palette.fail, bgColor: Palette.badgeFailBg)

            if let firstFail = report.items.first(where: { $0.status == .fail }) {
                setStatus("\(firstFail.title)：\(firstFail.summary)")
            }

            let autoCount = report.autoFixableFailCount
            if autoCount == 0 {
                fixButton.title = "有 \(report.failCount) 项需手动处理 · 点击重新检测"
            } else if autoCount < report.failCount {
                fixButton.title = report.anyFailNeedsAdmin
                    ? "一键修复 \(autoCount)/\(report.failCount) 项可修复异常（需管理员授权）"
                    : "一键修复 \(autoCount)/\(report.failCount) 项可修复异常并重检"
            } else {
                fixButton.title = report.anyFailNeedsAdmin
                    ? "一键修复 \(report.failCount) 项异常并重检（需管理员授权）"
                    : "一键修复 \(report.failCount) 项异常并重检"
            }
            startButton.isHidden = true
            showButtonFadeIn(fixButton)
        }
    }

    @objc private func onFixClicked() {
        guard !busy, let report = lastReport else { return }
        if report.autoFixableFailCount == 0 {
            runScan()
            return
        }

        busy = true
        refreshButton.isEnabled = false
        syncLangButton.isEnabled = false
        fixButton.isEnabled = false
        setStatus(report.anyFailNeedsAdmin ? "正在执行加固修复（请在弹出的 macOS 管理员弹窗验证 Touch ID / 密码）…" : "正在执行本地修复…")

        SecurityHardener.fixFailedAsync(report: report) { [weak self] outcome in
            guard let self = self else { return }
            self.fixButton.isEnabled = true
            self.busy = false

            if outcome.userCancelledAuth {
                self.refreshButton.isEnabled = true
                self.syncLangButton.isEnabled = true
                self.setStatus(outcome.message)
                return
            }

            self.setStatus(outcome.message)
            self.runScan()
        }
    }

    @objc private func onSyncLangClicked() {
        guard !busy, let report = lastReport else { return }
        busy = true
        refreshButton.isEnabled = false
        syncLangButton.isEnabled = false
        startButton.isEnabled = false
        fixButton.isEnabled = false
        setStatus("正在按出口国家同步 Claude 与浏览器语言…")

        SecurityHardener.syncLanguagesAsync(report: report) { [weak self] outcome in
            guard let self = self else { return }
            self.startButton.isEnabled = true
            self.fixButton.isEnabled = true
            self.busy = false
            self.setStatus(outcome.message)
            self.runScan()
        }
    }

    @objc private func onStartClaudeClicked() {
        guard !busy, let report = lastReport, report.canEnter else { return }
        busy = true
        startButton.isEnabled = false
        refreshButton.isEnabled = false
        syncLangButton.isEnabled = false
        setStatus("正在启动 Claude 桌面端…")

        do {
            let alreadyRunning = DesktopApp.findRunningClaude() != nil
            try DesktopApp.startDirectProtected(claudeInfo: report.claudeInfo)
            doorView.setOpen(true)
            setStatus(alreadyRunning ? "Claude 桌面端已在运行，正在唤起窗口…" : "已安全进入 Claude 桌面端")
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.72) {
                self.window.close()
                NSApp.terminate(nil)
            }
        } catch {
            doorView.setOpen(false)
            setStatus("启动失败：\(error.localizedDescription)")
            startButton.isEnabled = true
            refreshButton.isEnabled = true
            syncLangButton.isEnabled = true
            busy = false
        }
    }

    // MARK: - List Rendering
    private func renderCheckItems(_ items: [CheckItemResult]) {
        listDocView.subviews.forEach { $0.removeFromSuperview() }
        let w = scrollView.bounds.width - 4
        var y: CGFloat = 2

        y = appendCategory("网络防泄露与线路检测（10）", category: .network, items: items, width: w, startY: y)
        y += 6
        y = appendCategory("设备与本地 Claude 检测（7）", category: .device, items: items, width: w, startY: y)
        y += 4

        listDocView.frame = NSRect(x: 0, y: 0, width: w, height: max(y, scrollView.bounds.height))
    }

    private func appendCategory(_ title: String, category: CheckCategory, items: [CheckItemResult], width: CGFloat, startY: CGFloat) -> CGFloat {
        var y = startY
        let hdr = NSTextField(labelWithString: title)
        hdr.font = NSFont.systemFont(ofSize: 10.5, weight: .semibold)
        hdr.textColor = Palette.muted
        hdr.frame = NSRect(x: 4, y: y, width: width - 8, height: 16)
        listDocView.addSubview(hdr)
        y += 20

        for item in items where item.category == category {
            let row = buildCheckRow(item, width: width, y: y)
            listDocView.addSubview(row)
            y += 30
        }
        return y
    }

    private func buildCheckRow(_ item: CheckItemResult, width: CGFloat, y: CGFloat) -> NSView {
        let row = FlippedView(frame: NSRect(x: 0, y: y, width: width, height: 26))
        row.wantsLayer = true
        row.layer?.cornerRadius = 7
        row.layer?.borderWidth = 1

        let bg: NSColor
        let border: NSColor
        let dotCol: NSColor
        let sumCol: NSColor
        switch item.status {
        case .pass:
            bg = Palette.rowBg; border = Palette.rowBorder; dotCol = Palette.pass; sumCol = Palette.muted
        case .warn:
            bg = Palette.rowWarnBg; border = Palette.rowWarnBorder; dotCol = Palette.warn; sumCol = Palette.warn
        case .fail:
            bg = Palette.rowFailBg; border = Palette.rowFailBorder; dotCol = Palette.fail; sumCol = Palette.fail
        case .pending, .running:
            bg = Palette.rowBg; border = Palette.rowBorder; dotCol = Palette.orange; sumCol = Palette.orange
        }
        row.layer?.backgroundColor = bg.cgColor
        row.layer?.borderColor = border.cgColor
        row.toolTip = "\(item.title)\n\(item.detail)"

        let dot = NSView(frame: NSRect(x: 9, y: 9.75, width: 6.5, height: 6.5))
        dot.wantsLayer = true
        dot.layer?.cornerRadius = 3.25
        dot.layer?.backgroundColor = dotCol.cgColor
        row.addSubview(dot)

        let titleLbl = NSTextField(labelWithString: item.title)
        titleLbl.font = NSFont.systemFont(ofSize: 11.5, weight: .regular)
        titleLbl.textColor = Palette.white
        titleLbl.lineBreakMode = .byTruncatingTail
        titleLbl.frame = NSRect(x: 22, y: 5, width: width - 208, height: 16)
        row.addSubview(titleLbl)

        let sumLbl = NSTextField(labelWithString: item.summary)
        sumLbl.font = NSFont.systemFont(ofSize: 10.5, weight: .regular)
        sumLbl.textColor = sumCol
        sumLbl.alignment = .right
        sumLbl.lineBreakMode = .byTruncatingTail
        sumLbl.frame = NSRect(x: width - 182, y: 5.5, width: 173, height: 15)
        row.addSubview(sumLbl)

        return row
    }

    private func updateBadge(text: String, textColor: NSColor, bgColor: NSColor) {
        summaryBadgeLabel.stringValue = text
        summaryBadgeLabel.textColor = textColor
        summaryBadge.layer?.backgroundColor = bgColor.cgColor

        let attrs: [NSAttributedString.Key: Any] = [.font: NSFont.systemFont(ofSize: 10.5)]
        let measured = (text as NSString).size(withAttributes: attrs).width
        let badgeW = min(158, max(58, measured + 16))
        summaryBadge.frame.size.width = badgeW
        summaryBadgeLabel.frame = NSRect(x: 4, y: 2, width: badgeW - 8, height: 16)
    }

    private func setStatus(_ text: String) {
        statusLabel.stringValue = text
        statusLabel.toolTip = text
    }

    private func showButtonFadeIn(_ btn: GlassButton) {
        btn.isEnabled = true
        btn.needsDisplay = true
        if btn.isHidden {
            btn.alphaValue = 0
            btn.isHidden = false
            NSAnimationContext.runAnimationGroup { ctx in
                ctx.duration = 0.18
                btn.animator().alphaValue = 1.0
            }
        }
    }
}
