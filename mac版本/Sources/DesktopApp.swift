import Cocoa

enum DesktopApp {
    static func findRunningClaude() -> NSRunningApplication? {
        let apps = NSWorkspace.shared.runningApplications
        return apps.first { app in
            if app.bundleIdentifier == "com.anthropic.claudefordesktop" { return true }
            if let url = app.bundleURL, url.lastPathComponent.caseInsensitiveCompare("Claude.app") == .orderedSame {
                return true
            }
            return false
        }
    }

    static func startDirectProtected(claudeInfo: ClaudeInstallInfo) throws {
        let info = claudeInfo.installed ? claudeInfo : EnvironmentDiscovery.discoverClaude()
        guard info.installed, !info.executablePath.isEmpty,
              FileManager.default.fileExists(atPath: info.executablePath) else {
            throw NSError(domain: "ClaudeDoor", code: 1, userInfo: [NSLocalizedDescriptionKey: "未找到已安装的 Claude.app"])
        }

        if let existing = findRunningClaude() {
            existing.activate(options: [.activateIgnoringOtherApps])
            return
        }

        // Launch Claude.app directly with Chromium QUIC & WebRTC hardening flags (respecting user's chosen language)
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/open")
        proc.arguments = [
            "-a", info.appBundlePath,
            "--args",
            "--disable-quic",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"
        ]
        try proc.run()
    }
}
