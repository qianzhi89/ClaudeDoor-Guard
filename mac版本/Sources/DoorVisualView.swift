import Cocoa
import QuartzCore

final class DoorVisualView: NSView {
    private var openAmount: CGFloat = 0.0
    private var targetOpen: CGFloat = 0.0
    private var startOpen: CGFloat = 0.0
    private var animStartTime: TimeInterval = 0
    private var animDuration: TimeInterval = 0.45
    private var animTimer: Timer?

    private let coral = NSColor(srgbRed: 0xD9 / 255.0, green: 0x77 / 255.0, blue: 0x57 / 255.0, alpha: 1.0)
    private let coralLight = NSColor(srgbRed: 0xF0 / 255.0, green: 0x9C / 255.0, blue: 0x7B / 255.0, alpha: 1.0)
    private let coralShade = NSColor(srgbRed: 0xA9 / 255.0, green: 0x50 / 255.0, blue: 0x35 / 255.0, alpha: 1.0)
    private let coal = NSColor(srgbRed: 0x16 / 255.0, green: 0x12 / 255.0, blue: 0x11 / 255.0, alpha: 1.0)
    private let handle = NSColor(srgbRed: 0x52 / 255.0, green: 0x2A / 255.0, blue: 0x1F / 255.0, alpha: 1.0)
    private let innerGlow = NSColor(srgbRed: 0x36 / 255.0, green: 0x24 / 255.0, blue: 0x1D / 255.0, alpha: 1.0)

    override var isFlipped: Bool { return true }

    func setOpen(_ open: Bool, animated: Bool = true) {
        let nextTarget: CGFloat = open ? 1.0 : 0.0
        if abs(targetOpen - nextTarget) < 0.001 { return }
        targetOpen = nextTarget
        animTimer?.invalidate()
        animTimer = nil

        if !animated {
            openAmount = nextTarget
            needsDisplay = true
            return
        }

        startOpen = openAmount
        animDuration = open ? 0.49 : 0.35
        animStartTime = CACurrentMediaTime()
        animTimer = Timer.scheduledTimer(withTimeInterval: 1.0 / 60.0, repeats: true) { [weak self] timer in
            guard let self = self else { timer.invalidate(); return }
            let elapsed = CACurrentMediaTime() - self.animStartTime
            let t = min(1.0, max(0.0, elapsed / self.animDuration))
            // Cubic EaseInOut matching Windows CubicEase
            let eased: Double = t < 0.5 ? (4.0 * t * t * t) : (1.0 - pow(-2.0 * t + 2.0, 3.0) / 2.0)
            self.openAmount = self.startOpen + (self.targetOpen - self.startOpen) * CGFloat(eased)
            self.needsDisplay = true
            if t >= 1.0 {
                timer.invalidate()
                self.animTimer = nil
            }
        }
        if let t = animTimer {
            RunLoop.main.add(t, forMode: .common)
        }
    }

    override func draw(_ dirtyRect: NSRect) {
        guard let ctx = NSGraphicsContext.current?.cgContext else { return }
        ctx.setAllowsAntialiasing(true)
        ctx.setShouldAntialias(true)

        let open = openAmount

        // Door frame background + coral border
        let frameRect = CGRect(x: 23, y: 12, width: 50, height: 73)
        let framePath = NSBezierPath(roundedRect: frameRect, xRadius: 4, yRadius: 4)
        coal.setFill()
        framePath.fill()
        coral.setStroke()
        framePath.lineWidth = 3.0
        framePath.lineCapStyle = .round
        framePath.stroke()

        // Warm inner glow behind opening door leaf
        let glowPath = NSBezierPath(roundedRect: CGRect(x: 45, y: 18, width: 22, height: 61), xRadius: 2, yRadius: 2)
        innerGlow.setFill()
        glowPath.fill()

        // Threshold baseline
        let baseLine = NSBezierPath()
        baseLine.move(to: NSPoint(x: 16, y: 85))
        baseLine.line(to: NSPoint(x: 80, y: 85))
        baseLine.lineWidth = 3.0
        baseLine.lineCapStyle = .round
        coral.setStroke()
        baseLine.stroke()

        // Swinging 3D perspective door leaf
        let hingeTop = NSPoint(x: 29.5, y: 18.5)
        let hingeBottom = NSPoint(x: 29.5, y: 79.5)
        let edgeTop = NSPoint(x: 66.5 - 17.0 * open, y: 18.5 - 11.0 * open)
        let edgeBottom = NSPoint(x: edgeTop.x, y: 79.5 + 12.0 * open)

        let leaf = NSBezierPath()
        leaf.move(to: hingeTop)
        leaf.line(to: edgeTop)
        leaf.line(to: edgeBottom)
        leaf.line(to: hingeBottom)
        leaf.close()
        coral.setFill()
        leaf.fill()
        coralLight.setStroke()
        leaf.lineWidth = 1.1
        leaf.lineJoinStyle = .round
        leaf.stroke()

        // Inner vertical groove
        let groove = NSBezierPath()
        groove.move(to: NSPoint(x: 35, y: 25 - 2.0 * open))
        groove.line(to: NSPoint(x: 35, y: 73 + 2.0 * open))
        coralShade.setStroke()
        groove.lineWidth = 1.0
        groove.lineCapStyle = .round
        groove.stroke()

        // Door handle knob
        let rx = 2.15 - 0.55 * open
        let ry: CGFloat = 2.15
        let cx = edgeTop.x - 7.5 + 2.5 * open
        let cy: CGFloat = 51.0
        let knob = NSBezierPath(ovalIn: CGRect(x: cx - rx, y: cy - ry, width: rx * 2, height: ry * 2))
        handle.setFill()
        knob.fill()
    }
}
