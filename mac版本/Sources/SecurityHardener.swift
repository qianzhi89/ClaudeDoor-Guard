import Foundation
import Darwin

enum SecurityHardener {

    static func fixFailedAsync(report: ScanReport, completion: @escaping (FixOutcome) -> Void) {
        DispatchQueue.global(qos: .userInitiated).async {
            let outcome = fixFailedSync(report: report)
            DispatchQueue.main.async { completion(outcome) }
        }
    }

    static func syncLanguagesAsync(report: ScanReport, completion: @escaping (FixOutcome) -> Void) {
        DispatchQueue.global(qos: .userInitiated).async {
            let outcome = syncLanguagesOnlySync(report: report)
            DispatchQueue.main.async { completion(outcome) }
        }
    }

    // MARK: - Optional Non-Blocking Language Sync
    private static func syncLanguagesOnlySync(report: ScanReport) -> FixOutcome {
        let region = report.targetRegion ?? RegionMatcher.resolve(
            geo: report.geoInfo,
            fallbackCountry: report.exitCountry,
            fallbackColo: report.exitColo,
            claudeBundlePath: report.claudeInfo.appBundlePath
        )

        var notes: [String] = []
        if let m1 = syncClaudeLocale(region: region, claudeInfo: report.claudeInfo) { notes.append(m1) }
        if let m2 = syncBrowserLanguages(region: region) { notes.append(m2) }

        return FixOutcome(
            executed: true,
            userCancelledAuth: false,
            message: notes.isEmpty
                ? "已按出口 \(region.countryCode) 同步语言为 \(region.languageDisplay)，正在重检…"
                : notes.joined(separator: "；")
        )
    }

    // MARK: - 1-Click Auto Remediation (User-Space + Batched macOS Admin Elevation)
    private static func fixFailedSync(report: ScanReport) -> FixOutcome {
        let failedIds = Set(report.items.filter { $0.status == .fail }.map { $0.id })
        if failedIds.isEmpty {
            return FixOutcome(executed: false, userCancelledAuth: false, message: "所有安全检查已通过，无需修复")
        }

        let region = report.targetRegion ?? RegionMatcher.resolve(
            geo: report.geoInfo,
            fallbackCountry: report.exitCountry,
            fallbackColo: report.exitColo,
            claudeBundlePath: report.claudeInfo.appBundlePath
        )

        var notes: [String] = []
        var adminCmds: [String] = []

        // A. User-Space Fixes
        if failedIds.contains("proxy_core") || failedIds.contains("exit_ip") {
            if let appPath = EnvironmentDiscovery.findAnyInstalledProxyApp() {
                _ = EnvironmentDiscovery.runCommand("/usr/bin/open", args: ["-a", appPath], timeoutSec: 4.0)
                let appName = ((appPath as NSString).lastPathComponent as NSString).deletingPathExtension
                notes.append("已拉起 \(appName)")
            } else {
                notes.append("未找到已安装的代理客户端，请手动启动代理并开启 TUN")
            }
        }

        if failedIds.contains("auto_update") {
            _ = EnvironmentDiscovery.runCommand("/usr/bin/defaults", args: ["write", "com.anthropic.claudefordesktop", "SUEnableAutomaticChecks", "-bool", "false"], timeoutSec: 3.0)
            disableClaudeLaunchAgents()
        }

        if failedIds.contains("claude_sec") {
            if let msg = fixClaudeAndBrowserSecurityUserSpace(claudeInfo: report.claudeInfo) {
                notes.append(msg)
            }
        }

        // B. Admin-Level Fixes (Single native macOS Touch ID / Password UAC Prompt)
        if failedIds.contains("dns_ecs") {
            adminCmds.append("/usr/bin/dscacheutil -flushcache")
            adminCmds.append("/usr/bin/killall -HUP mDNSResponder || true")
        }

        if failedIds.contains("ipv6") {
            for nic in report.physicalNics {
                adminCmds.append("/usr/sbin/networksetup -setv6off \(shellQuote(nic.serviceName)) || true")
            }
        }

        if failedIds.contains("lan_hygiene") {
            adminCmds.append("/usr/bin/defaults write /Library/Preferences/com.apple.mDNSResponder.plist NoMulticastAdvertisements -bool YES")
            adminCmds.append("/usr/bin/killall -HUP mDNSResponder || true")
        }

        if failedIds.contains("fw_profiles") {
            adminCmds.append("/usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on")
            adminCmds.append("/usr/libexec/ApplicationFirewall/socketfilterfw --setstealthmode on")
        }

        if failedIds.contains("kernel_live") && !report.physicalNics.isEmpty {
            let bsdList = report.physicalNics.map { $0.bsdName }.filter { $0.hasPrefix("en") }
            if !bsdList.isEmpty {
                let ifList = bsdList.joined(separator: " ")
                let anchorScript = """
                cat <<'EOF' > /etc/pf.anchors/com.claudedoor.guard
                # ClaudeDoor Guard macOS PF anti-leak anchor
                # Blocks direct IPv6 (non-link-local) and direct public plaintext DNS 53 on physical NICs.
                # Keeps LAN/campus gateway DNS, proxy servers, and games unaffected.
                phys_ifs = "{ \(ifList) }"
                lan_nets = "{ 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 198.18.0.0/15 }"
                block drop out quick on $phys_ifs inet6 from any to !fe80::/10
                block drop out quick on $phys_ifs proto { tcp udp } from any to !$lan_nets port 53
                EOF
                chmod 644 /etc/pf.anchors/com.claudedoor.guard
                if [ ! -f /etc/pf.conf.claudedoor.bak ]; then cp /etc/pf.conf /etc/pf.conf.claudedoor.bak; fi
                if ! grep -q 'com.claudedoor.guard' /etc/pf.conf; then
                    printf '\\nanchor "com.claudedoor.guard"\\nload anchor "com.claudedoor.guard" from "/etc/pf.anchors/com.claudedoor.guard"\\n' >> /etc/pf.conf
                fi
                /sbin/pfctl -ef /etc/pf.conf || /sbin/pfctl -f /etc/pf.conf || true
                """
                adminCmds.append(anchorScript)
            }
        }

        if failedIds.contains("tz_clock") {
            let tz = region.ianaTimeZone.isEmpty ? "UTC" : region.ianaTimeZone
            adminCmds.append("/usr/sbin/systemsetup -settimezone \(shellQuote(tz)) || true")
            adminCmds.append("/usr/sbin/systemsetup -setusingnetworktime on || true")
            adminCmds.append("/usr/bin/sntp -sS time.apple.com || true")
        }

        if !adminCmds.isEmpty {
            let res = runAdminShellScript(adminCmds.joined(separator: "\n"))
            if res.cancelled {
                return FixOutcome(executed: false, userCancelledAuth: true, message: "已取消管理员授权，系统级加固未执行")
            }
        }

        if failedIds.contains("proxy_core") || failedIds.contains("exit_ip") {
            waitForAnyTun(maxWaitSec: 6.5)
        }

        return FixOutcome(
            executed: true,
            userCancelledAuth: false,
            message: notes.isEmpty ? "加固修复已执行，正在重新检测…" : notes.joined(separator: "；")
        )
    }

    private static func runAdminShellScript(_ scriptBody: String) -> (ok: Bool, cancelled: Bool) {
        let tmpPath = "/tmp/claudedoor_fix_\(UUID().uuidString).sh"
        let fullScript = "#!/bin/bash\nset -u\n\(scriptBody)\n"
        do {
            try fullScript.write(toFile: tmpPath, atomically: true, encoding: .utf8)
            chmod(tmpPath, 0o700)
        } catch {
            return (false, false)
        }
        defer { try? FileManager.default.removeItem(atPath: tmpPath) }

        let appleScript = "do shell script \"/bin/bash \(tmpPath)\" with administrator privileges"
        let r = EnvironmentDiscovery.runCommand("/usr/bin/osascript", args: ["-e", appleScript], timeoutSec: 60.0)
        if r.exitCode == 0 {
            return (true, false)
        }
        let cancelled = r.stderr.contains("-128") || r.stderr.localizedCaseInsensitiveContains("cancel")
        return (false, cancelled)
    }

    private static func waitForAnyTun(maxWaitSec: TimeInterval) {
        let deadline = Date().addingTimeInterval(maxWaitSec)
        while Date() < deadline {
            let p = EnvironmentDiscovery.detectProxyKernel()
            if p.tunActive {
                Thread.sleep(forTimeInterval: 0.8)
                return
            }
            Thread.sleep(forTimeInterval: 0.4)
        }
    }

    private static func disableClaudeLaunchAgents() {
        let laDir = "\(NSHomeDirectory())/Library/LaunchAgents"
        guard let files = try? FileManager.default.contentsOfDirectory(atPath: laDir) else { return }
        for f in files where f.localizedCaseInsensitiveContains("claude") || f.localizedCaseInsensitiveContains("anthropic") {
            let plist = (laDir as NSString).appendingPathComponent(f)
            _ = EnvironmentDiscovery.runCommand("/bin/launchctl", args: ["unload", "-w", plist], timeoutSec: 2.5)
            _ = EnvironmentDiscovery.runCommand("/usr/bin/defaults", args: ["write", plist, "RunAtLoad", "-bool", "false"], timeoutSec: 2.0)
        }
    }

    private static func fixClaudeAndBrowserSecurityUserSpace(claudeInfo: ClaudeInstallInfo) -> String? {
        var hints: [String] = []
        let home = NSHomeDirectory()
        let fm = FileManager.default

        let browsers: [(name: String, proc: String, bundleId: String, appPath: String, localState: String)] = [
            ("Edge", "Microsoft Edge", "com.microsoft.Edge", "/Applications/Microsoft Edge.app", "\(home)/Library/Application Support/Microsoft Edge/Local State"),
            ("Chrome", "Google Chrome", "com.google.Chrome", "/Applications/Google Chrome.app", "\(home)/Library/Application Support/Google/Chrome/Local State")
        ]

        for b in browsers {
            if !fm.fileExists(atPath: b.appPath) && !fm.fileExists(atPath: b.localState) { continue }
            _ = EnvironmentDiscovery.runCommand("/usr/bin/defaults", args: ["write", b.bundleId, "WebRtcIPHandling", "-string", "disable_non_proxied_udp"], timeoutSec: 2.5)
            if fm.fileExists(atPath: b.localState) {
                if !EnvironmentDiscovery.isProcessRunning(nameSubstring: b.proc) {
                    if let raw = try? String(contentsOfFile: b.localState, encoding: .utf8) {
                        let cleaned = replaceRegex(raw, pattern: #"("dns_over_https"\s*:\s*\{[^\}]*"mode"\s*:\s*")[^"]+(")"#, template: "$1off$2")
                        if cleaned != raw {
                            try? cleaned.write(toFile: b.localState, atomically: true, encoding: .utf8)
                        }
                    }
                } else {
                    hints.append("请先关闭 \(b.name) 以关闭 DoH")
                }
            }
        }

        if !claudeInfo.userDataDir.isEmpty {
            let desktopCfg = (claudeInfo.userDataDir as NSString).appendingPathComponent("claude_desktop_config.json")
            if fm.fileExists(atPath: desktopCfg), let raw = try? String(contentsOfFile: desktopCfg, encoding: .utf8) {
                if EnvironmentDiscovery.firstRegexCapture(raw, pattern: #""(coworkScheduledTasksEnabled|ccdScheduledTasksEnabled)"\s*:\s*true"#, options: [.caseInsensitive]) != nil {
                    if !EnvironmentDiscovery.isProcessRunning(nameSubstring: "/Claude.app/") {
                        let cleaned = replaceRegex(raw, pattern: #"("(?:coworkScheduledTasksEnabled|ccdScheduledTasksEnabled)"\s*:\s*)true"#, template: "$1false", options: [.caseInsensitive])
                        if cleaned != raw {
                            try? cleaned.write(toFile: desktopCfg, atomically: true, encoding: .utf8)
                        }
                    } else {
                        hints.append("请先退出 Claude 以关闭后台定时任务")
                    }
                }
            }
        }

        return hints.isEmpty ? nil : hints.joined(separator: "；")
    }

    private static func syncClaudeLocale(region: RegionProfile, claudeInfo: ClaudeInstallInfo) -> String? {
        if EnvironmentDiscovery.isProcessRunning(nameSubstring: "/Claude.app/") {
            return "请先彻底退出 Claude 后再同步其内置语言"
        }

        _ = EnvironmentDiscovery.runCommand("/usr/bin/defaults", args: ["write", "com.anthropic.claudefordesktop", "AppleLanguages", "-array", region.fullBcp47Locale], timeoutSec: 2.5)

        guard !claudeInfo.userDataDir.isEmpty else { return nil }
        let cfgPath = (claudeInfo.userDataDir as NSString).appendingPathComponent("config.json")
        guard FileManager.default.fileExists(atPath: cfgPath),
              let raw = try? String(contentsOfFile: cfgPath, encoding: .utf8), !raw.isEmpty else { return nil }

        let target = region.claudeLocale
        let updated: String
        if EnvironmentDiscovery.firstRegexCapture(raw, pattern: #""(locale)"\s*:\s*"[^"]+""#, options: [.caseInsensitive]) != nil {
            updated = replaceRegex(raw, pattern: #""locale"\s*:\s*"[^"]+""#, template: "\"locale\": \"\(target)\"", options: [.caseInsensitive])
        } else if let idx = raw.firstIndex(of: "{") {
            let emptyObj = raw.trimmingCharacters(in: .whitespacesAndNewlines) == "{}"
            let ins = emptyObj ? "\"locale\": \"\(target)\"" : "\"locale\": \"\(target)\", "
            var copy = raw
            copy.insert(contentsOf: ins, at: copy.index(after: idx))
            updated = copy
        } else {
            updated = raw
        }

        if updated != raw {
            try? updated.write(toFile: cfgPath, atomically: true, encoding: .utf8)
        }
        return nil
    }

    private static func syncBrowserLanguages(region: RegionProfile) -> String? {
        var hints: [String] = []
        let home = NSHomeDirectory()
        let fm = FileManager.default

        let chromium: [(String, String, String)] = [
            ("Edge", "Microsoft Edge", "\(home)/Library/Application Support/Microsoft Edge/Default/Preferences"),
            ("Chrome", "Google Chrome", "\(home)/Library/Application Support/Google/Chrome/Default/Preferences")
        ]
        for (name, proc, path) in chromium {
            guard fm.fileExists(atPath: path) else { continue }
            if !EnvironmentDiscovery.isProcessRunning(nameSubstring: proc) {
                if let raw = try? String(contentsOfFile: path, encoding: .utf8) {
                    let cleaned = replaceRegex(raw, pattern: #"("(?:accept_languages|selected_languages)"\s*:\s*")[^"]+(")"#, template: "$1\(region.acceptLanguages)$2")
                    if cleaned != raw {
                        try? cleaned.write(toFile: path, atomically: true, encoding: .utf8)
                    }
                }
            } else {
                hints.append("请先关闭 \(name) 再同步其语言")
            }
        }

        let ffRoot = "\(home)/Library/Application Support/Firefox/Profiles"
        if let dirs = try? fm.contentsOfDirectory(atPath: ffRoot) {
            if !EnvironmentDiscovery.isProcessRunning(nameSubstring: "firefox") {
                for d in dirs {
                    let fullDir = (ffRoot as NSString).appendingPathComponent(d)
                    let prefs = (fullDir as NSString).appendingPathComponent("prefs.js")
                    guard fm.fileExists(atPath: prefs) else { continue }
                    if let raw = try? String(contentsOfFile: prefs, encoding: .utf8) {
                        var cleaned = replaceRegex(raw, pattern: #"user_pref\("intl\.locale\.requested",\s*"[^"]+"\);"#, template: "user_pref(\"intl.locale.requested\", \"\(region.claudeLocale)\");")
                        cleaned = replaceRegex(cleaned, pattern: #"user_pref\("intl\.accept_languages",\s*"[^"]+"\);"#, template: "user_pref(\"intl.accept_languages\", \"\(region.acceptLanguages)\");")
                        if cleaned != raw {
                            try? cleaned.write(toFile: prefs, atomically: true, encoding: .utf8)
                        }
                    }
                    let ujs = (fullDir as NSString).appendingPathComponent("user.js")
                    let uRaw = (try? String(contentsOfFile: ujs, encoding: .utf8)) ?? ""
                    let line = "user_pref(\"intl.accept_languages\", \"\(region.acceptLanguages)\");"
                    let uUpdated: String
                    if EnvironmentDiscovery.firstRegexCapture(uRaw, pattern: #"(user_pref\("intl\.accept_languages",\s*"[^"]+"\);)"#) != nil {
                        uUpdated = replaceRegex(uRaw, pattern: #"user_pref\("intl\.accept_languages",\s*"[^"]+"\);"#, template: line)
                    } else {
                        uUpdated = uRaw.isEmpty ? line : (uRaw.trimmingCharacters(in: .whitespacesAndNewlines) + "\n" + line)
                    }
                    try? (uUpdated + "\n").write(toFile: ujs, atomically: true, encoding: .utf8)
                }
            } else {
                hints.append("请先关闭 Firefox 再同步浏览器语言")
            }
        }

        return hints.isEmpty ? nil : hints.joined(separator: "；")
    }

    private static func replaceRegex(_ text: String, pattern: String, template: String, options: NSRegularExpression.Options = []) -> String {
        guard let regex = try? NSRegularExpression(pattern: pattern, options: options) else { return text }
        let range = NSRange(location: 0, length: (text as NSString).length)
        return regex.stringByReplacingMatches(in: text, options: [], range: range, withTemplate: template)
    }

    private static func shellQuote(_ s: String) -> String {
        "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
}
