import Foundation
import Darwin

enum EnvironmentDiscovery {

    // MARK: - Command Runner (non-blocking pipe read + real timeout)
    static func runCommand(_ launchPath: String, args: [String], timeoutSec: TimeInterval = 4.0) -> (exitCode: Int32, stdout: String, stderr: String) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: launchPath)
        proc.arguments = args

        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe

        let outGroup = DispatchGroup()
        var outData = Data()
        var errData = Data()

        do {
            try proc.run()
        } catch {
            return (-1, "", error.localizedDescription)
        }

        outGroup.enter()
        DispatchQueue.global(qos: .utility).async {
            outData = outPipe.fileHandleForReading.readDataToEndOfFile()
            outGroup.leave()
        }

        outGroup.enter()
        DispatchQueue.global(qos: .utility).async {
            errData = errPipe.fileHandleForReading.readDataToEndOfFile()
            outGroup.leave()
        }

        let deadline = Date().addingTimeInterval(timeoutSec)
        while proc.isRunning && Date() < deadline {
            Thread.sleep(forTimeInterval: 0.03)
        }
        if proc.isRunning {
            proc.terminate()
            Thread.sleep(forTimeInterval: 0.1)
            if proc.isRunning { kill(proc.processIdentifier, SIGKILL) }
            _ = outGroup.wait(timeout: .now() + 0.5)
            return (-2, "", "timeout")
        }

        _ = outGroup.wait(timeout: .now() + 1.0)
        let stdout = String(data: outData, encoding: .utf8) ?? ""
        let stderr = String(data: errData, encoding: .utf8) ?? ""
        return (proc.terminationStatus, stdout, stderr)
    }

    // MARK: - Interface Enumeration via POSIX getifaddrs
    struct RawIfInfo {
        let name: String
        var isUp: Bool = false
        var ipv4s: [String] = []
        var globalIpv6s: [String] = []
    }

    static func enumerateInterfaces() -> [String: RawIfInfo] {
        var result: [String: RawIfInfo] = [:]
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return result }
        defer { freeifaddrs(ifaddr) }

        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let cur = ptr {
            defer { ptr = cur.pointee.ifa_next }
            let name = String(cString: cur.pointee.ifa_name)
            var entry = result[name] ?? RawIfInfo(name: name)
            let flags = Int32(cur.pointee.ifa_flags)
            if (flags & IFF_UP) != 0 && (flags & IFF_RUNNING) != 0 {
                entry.isUp = true
            }
            if let sa = cur.pointee.ifa_addr {
                let family = Int32(sa.pointee.sa_family)
                if family == AF_INET || family == AF_INET6 {
                    var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    if getnameinfo(sa, socklen_t(sa.pointee.sa_len), &hostBuf, socklen_t(hostBuf.count), nil, 0, NI_NUMERICHOST) == 0 {
                        let ip = String(cString: hostBuf).split(separator: "%").first.map(String.init) ?? ""
                        if family == AF_INET {
                            if !ip.isEmpty && !entry.ipv4s.contains(ip) { entry.ipv4s.append(ip) }
                        } else if family == AF_INET6 {
                            let lower = ip.lowercased()
                            if !lower.isEmpty && !lower.hasPrefix("fe80:") && lower != "::1" && !entry.globalIpv6s.contains(ip) {
                                entry.globalIpv6s.append(ip)
                            }
                        }
                    }
                }
            }
            result[name] = entry
        }
        return result
    }

    // MARK: - Physical Hardware Ports (Wi-Fi / Ethernet)
    static func discoverPhysicalNics() -> [PhysicalNicInfo] {
        let ifMap = enumerateInterfaces()
        let out = runCommand("/usr/sbin/networksetup", args: ["-listallhardwareports"], timeoutSec: 3.0).stdout
        var nics: [PhysicalNicInfo] = []
        var currentPort: String?

        let virtualMarkers = ["thunderbolt bridge", "bluetooth", "iphone", "ipad", "vpn", "tailscale", "wireguard", "mihomo", "clash", "utun", "virtual"]

        for rawLine in out.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("Hardware Port:") {
                currentPort = line.replacingOccurrences(of: "Hardware Port:", with: "").trimmingCharacters(in: .whitespaces)
            } else if line.hasPrefix("Device:"), let port = currentPort {
                let dev = line.replacingOccurrences(of: "Device:", with: "").trimmingCharacters(in: .whitespaces)
                currentPort = nil
                let lowerPort = port.lowercased()
                if virtualMarkers.contains(where: { lowerPort.contains($0) }) { continue }
                guard dev.hasPrefix("en") else { continue }
                let info = ifMap[dev]
                nics.append(PhysicalNicInfo(
                    serviceName: port,
                    bsdName: dev,
                    ipv4: info?.ipv4s.first,
                    globalIpv6s: info?.globalIpv6s ?? [],
                    isUp: (info?.isUp ?? false) && (info?.ipv4s.isEmpty == false)
                ))
            }
        }
        return nics
    }

    static func getPhysicalDnsServers() -> [String] {
        let out = runCommand("/usr/sbin/scutil", args: ["--dns"], timeoutSec: 3.0).stdout
        var servers: [String] = []
        let regex = try? NSRegularExpression(pattern: #"nameserver\[\d+\]\s*:\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)"#, options: [])
        let nsOut = out as NSString
        regex?.enumerateMatches(in: out, options: [], range: NSRange(location: 0, length: nsOut.length)) { match, _, _ in
            guard let m = match, m.numberOfRanges > 1 else { return }
            let ip = nsOut.substring(with: m.range(at: 1))
            if ip == "127.0.0.1" || ip.hasPrefix("198.18.") || ip.hasPrefix("198.19.") { return }
            if !servers.contains(ip) { servers.append(ip) }
        }
        return servers
    }

    // MARK: - Universal macOS Proxy Kernel & TUN Detection
    static func detectProxyKernel() -> ProxyKernelInfo {
        var info = ProxyKernelInfo()

        // 1. Check macOS System Proxy via scutil --proxy
        let scOut = runCommand("/usr/sbin/scutil", args: ["--proxy"], timeoutSec: 2.5).stdout
        let httpEn = scOut.contains("HTTPEnable : 1")
        let httpsEn = scOut.contains("HTTPSEnable : 1")
        let socksEn = scOut.contains("SOCKSEnable : 1")
        if httpEn || httpsEn || socksEn {
            info.systemProxyEnabled = true
            let host = firstRegexCapture(scOut, pattern: #"(?:HTTPSProxy|HTTPProxy|SOCKSProxy)\s*:\s*([^\s]+)"#) ?? "127.0.0.1"
            let port = firstRegexCapture(scOut, pattern: #"(?:HTTPSPort|HTTPPort|SOCKSPort)\s*:\s*(\d+)"#) ?? ""
            info.systemProxyServer = port.isEmpty ? host : "\(host):\(port)"
        }

        // 2. Detect running proxy/VPN kernel processes (ordered specific -> generic)
        let psOut = runCommand("/bin/ps", args: ["-eo", "comm="], timeoutSec: 2.5).stdout
        let runningLines = psOut.components(separatedBy: .newlines).map { $0.trimmingCharacters(in: .whitespaces) }

        let kernelSpecs: [(match: String, kernel: String, client: String)] = [
            ("verge-mihomo", "Mihomo", "Clash Verge"),
            ("mihomo-alpha", "Mihomo Alpha", "Mihomo"),
            ("mihomo", "Mihomo", "Mihomo / Party / FlClash"),
            ("FlClashCore", "Mihomo", "FlClash"),
            ("ClashX Meta", "Mihomo", "ClashX Meta"),
            ("ClashX Pro", "Clash Premium", "ClashX Pro"),
            ("clash-meta", "Mihomo (Clash Meta)", "Clash Meta"),
            ("Surge", "Surge", "Surge for Mac"),
            ("Stash", "Mihomo / Stash", "Stash"),
            ("sing-box", "sing-box", "sing-box / SFM / Hiddify"),
            ("HiddifyCli", "sing-box", "Hiddify"),
            ("nekobox_core", "sing-box", "NekoBox"),
            ("xray", "Xray", "Xray / v2rayN"),
            ("v2ray", "V2Ray", "V2Ray"),
            ("hysteria", "Hysteria2", "Hysteria"),
            ("tuic-client", "TUIC", "TUIC"),
            ("ss-local", "Shadowsocks", "Shadowsocks"),
            ("CloudflareWARP", "Cloudflare WARP", "Cloudflare WARP"),
            ("warp-svc", "Cloudflare WARP", "Cloudflare WARP"),
            ("mullvad-daemon", "WireGuard / OpenVPN", "Mullvad VPN"),
            ("wireguard-go", "WireGuard", "WireGuard"),
            ("Tailscale", "Tailscale", "Tailscale"),
            ("tailscaled", "Tailscale", "Tailscale"),
            ("openvpn", "OpenVPN", "OpenVPN"),
            ("ProtonVPN", "WireGuard / OpenVPN", "Proton VPN")
        ]

        for spec in kernelSpecs {
            if runningLines.contains(where: { $0.localizedCaseInsensitiveContains(spec.match) }) {
                info.detected = true
                info.processName = spec.match
                info.kernelName = spec.kernel
                info.clientName = detectGuiClient(runningLines: runningLines, fallback: spec.client)
                break
            }
        }

        // 3. Detect active utun / ipsec TUN virtual interface carrying IPv4 (ignore Apple IPv6-only system utuns)
        let ifMap = enumerateInterfaces()
        let tunNames = ifMap.keys.filter { $0.hasPrefix("utun") || $0.hasPrefix("ipsec") || $0.hasPrefix("ppp") }.sorted()
        let routeOut = runCommand("/usr/sbin/netstat", args: ["-rn", "-f", "inet"], timeoutSec: 2.5).stdout

        // Prefer utun interface that owns default / 0/1 / 128.0/1 route
        var activeTunName: String?
        for line in routeOut.components(separatedBy: .newlines) {
            let cols = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            if cols.count >= 4 {
                let dst = cols[0]
                let iface = cols[3]
                if (dst == "default" || dst == "0/1" || dst == "128.0/1") && (iface.hasPrefix("utun") || iface.hasPrefix("ipsec") || iface.hasPrefix("ppp")) {
                    activeTunName = iface
                    break
                }
            }
        }

        if activeTunName == nil {
            for t in tunNames {
                if let entry = ifMap[t], entry.isUp, let ip = entry.ipv4s.first {
                    if ip.hasPrefix("198.18.") || ip.hasPrefix("172.19.") || ip.hasPrefix("100.64.") || ip.hasPrefix("10.") {
                        activeTunName = t
                        break
                    }
                }
            }
        }

        if let tName = activeTunName, let entry = ifMap[tName], let ip = entry.ipv4s.first {
            info.tunActive = true
            info.tunAdapterName = tName
            info.tunAdapterIp = ip
            if ip.hasPrefix("198.18.") {
                info.tunDnsServer = "198.18.0.2"
            }
            if !info.detected {
                info.detected = true
                info.kernelName = "TUN VPN (\(tName))"
                info.clientName = tName
            }
        }

        // 4. Optional Mihomo / Clash Verge YAML audit
        if info.kernelName.localizedCaseInsensitiveContains("Mihomo") || info.clientName.localizedCaseInsensitiveContains("Clash") {
            auditMihomoConfig(&info)
        }

        return info
    }

    private static func detectGuiClient(runningLines: [String], fallback: String) -> String {
        let guis: [(String, String)] = [
            ("Clash Verge", "Clash Verge"),
            ("Mihomo Party", "Mihomo Party"),
            ("FlClash", "FlClash"),
            ("Clash Nyanpasu", "Clash Nyanpasu"),
            ("ClashX Meta", "ClashX Meta"),
            ("Surge", "Surge"),
            ("Stash", "Stash"),
            ("Hiddify", "Hiddify"),
            ("v2rayN", "v2rayN"),
            ("NekoBox", "NekoBox")
        ]
        for (match, label) in guis {
            if runningLines.contains(where: { $0.localizedCaseInsensitiveContains(match) }) {
                return label
            }
        }
        return fallback
    }

    private static func auditMihomoConfig(_ info: inout ProxyKernelInfo) {
        let home = NSHomeDirectory()
        let candidates = [
            "\(home)/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml",
            "\(home)/Library/Application Support/clash-verge/clash-verge.yaml",
            "\(home)/Library/Application Support/mihomo-party/work/config.yaml",
            "\(home)/Library/Application Support/clash-nyanpasu/clash-config.yaml",
            "\(home)/.config/clash/config.yaml",
            "\(home)/.config/mihomo/config.yaml"
        ]
        for path in candidates {
            guard FileManager.default.fileExists(atPath: path),
                  let yaml = try? String(contentsOfFile: path, encoding: .utf8) else { continue }
            info.configPath = path
            if firstRegexCapture(yaml, pattern: #"(?m)^\s*allow-lan\s*:\s*(true)\b"#) != nil {
                info.configIssues.append("allow-lan 已开启")
            }
            if firstRegexCapture(yaml, pattern: #"(?m)^\s*ipv6\s*:\s*(true)\b"#) != nil {
                info.configIssues.append("内核 IPv6 未关闭")
            }
            if info.tunActive && firstRegexCapture(yaml, pattern: #"(?m)^\s*strict-route\s*:\s*(true)\b"#) == nil {
                info.configIssues.append("TUN 未开启 strict-route")
            }
            break
        }
    }

    static func findAnyInstalledProxyApp() -> String? {
        let home = NSHomeDirectory()
        let appNames = [
            "Clash Verge.app",
            "Mihomo Party.app",
            "FlClash.app",
            "ClashX Meta.app",
            "Clash Nyanpasu.app",
            "Surge.app",
            "Stash.app",
            "Hiddify.app",
            "v2rayN.app",
            "NekoBox.app",
            "Cloudflare WARP.app",
            "Mullvad VPN.app",
            "Tailscale.app",
            "WireGuard.app"
        ]
        let roots = ["/Applications", "\(home)/Applications"]
        let fm = FileManager.default
        for root in roots {
            for name in appNames {
                let full = (root as NSString).appendingPathComponent(name)
                if fm.fileExists(atPath: full) {
                    return full
                }
            }
        }
        return nil
    }

    // MARK: - Claude Desktop Discovery on macOS
    static func discoverClaude() -> ClaudeInstallInfo {
        var info = ClaudeInstallInfo()
        let home = NSHomeDirectory()
        let fm = FileManager.default

        let bundleCandidates = [
            "/Applications/Claude.app",
            "\(home)/Applications/Claude.app"
        ]
        for bundle in bundleCandidates {
            let exe = (bundle as NSString).appendingPathComponent("Contents/MacOS/Claude")
            if fm.fileExists(atPath: exe) {
                info.installed = true
                info.appBundlePath = bundle
                info.executablePath = exe
                info.userDataDir = "\(home)/Library/Application Support/Claude"
                let plistPath = (bundle as NSString).appendingPathComponent("Contents/Info.plist")
                if let dict = NSDictionary(contentsOfFile: plistPath) as? [String: Any] {
                    info.version = (dict["CFBundleShortVersionString"] as? String) ??
                                   (dict["CFBundleVersion"] as? String) ?? "macOS"
                } else {
                    info.version = "macOS"
                }
                break
            }
        }
        return info
    }

    static func isProcessRunning(nameSubstring: String) -> Bool {
        let psOut = runCommand("/bin/ps", args: ["-eo", "comm="], timeoutSec: 2.0).stdout
        return psOut.components(separatedBy: .newlines).contains {
            $0.localizedCaseInsensitiveContains(nameSubstring)
        }
    }

    static func firstRegexCapture(_ text: String, pattern: String, options: NSRegularExpression.Options = []) -> String? {
        guard let regex = try? NSRegularExpression(pattern: pattern, options: options) else { return nil }
        let ns = text as NSString
        guard let m = regex.firstMatch(in: text, options: [], range: NSRange(location: 0, length: ns.length)),
              m.numberOfRanges > 1 else { return nil }
        let r = m.range(at: 1)
        return r.location != NSNotFound ? ns.substring(with: r) : nil
    }
}
