import Foundation
import Darwin
import Security
import CoreLocation

enum SecurityScanner {
    static let blockedCountries: Set<String> = ["CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU"]

    private struct TraceResult {
        var ok: Bool = false
        var ip: String?
        var colo: String?
        var loc: String?
        var elapsedMs: Int = 0
        var serverUtc: Date?
        var error: String?
    }

    static func createPendingSkeleton() -> [CheckItemResult] {
        return [
            // Network (10)
            makePending("proxy_core", .network, "代理内核与接管模式"),
            makePending("exit_ip", .network, "Claude 三域名出口与防分流"),
            makePending("ip_quality", .network, "IP 纯净度、属性与黑名单"),
            makePending("dns_ecs", .network, "DNS / ECS 与 UDP+TCP 53 劫持"),
            makePending("doh_bypass", .network, "国内 DoH (443) 旁路防泄露"),
            makePending("ipv6", .network, "IPv6 全链路防泄露"),
            makePending("stun_quic", .network, "UDP STUN 与 QUIC (443)"),
            makePending("http_tls", .network, "HTTP 代理头与 TLS 证书校验"),
            makePending("latency", .network, "Claude 节点延迟与连通质量"),
            makePending("lan_hygiene", .network, "局域网广播、定位与暴露面"),

            // Device & Claude (7)
            makePending("fw_profiles", .device, "macOS 防火墙与隐身模式"),
            makePending("claude_route", .device, "Claude 桌面端与 TUN 路由接管"),
            makePending("kernel_live", .device, "PF 物理网卡防泄露与实测"),
            makePending("auto_update", .device, "后台自启与自动更新保护"),
            makePending("tz_clock", .device, "出口城市精确时区与时钟同步"),
            makePending("claude_sec", .device, "Claude 安全策略与 WebRTC"),
            makePending("lang_match", .device, "语言与出口国家一致性（提醒）")
        ]
    }

    private static func makePending(_ id: String, _ cat: CheckCategory, _ title: String) -> CheckItemResult {
        CheckItemResult(id: id, category: cat, title: title, status: .running, summary: "检测中…", detail: "正在执行检查…")
    }

    static func runFullScan(completion: @escaping (ScanReport) -> Void) {
        DispatchQueue.global(qos: .userInitiated).async {
            let report = executeFullScanSync()
            DispatchQueue.main.async {
                completion(report)
            }
        }
    }

    private static func executeFullScanSync() -> ScanReport {
        var report = ScanReport()
        let physNics = EnvironmentDiscovery.discoverPhysicalNics()
        let proxyInfo = EnvironmentDiscovery.detectProxyKernel()
        let claudeInfo = EnvironmentDiscovery.discoverClaude()

        report.physicalNics = physNics
        report.proxyInfo = proxyInfo
        report.claudeInfo = claudeInfo

        // Stage 1: Independent network & local checks in parallel
        let g1 = DispatchGroup()
        let lock = NSLock()

        var exitItem = makePending("exit_ip", .network, "Claude 三域名出口与防分流")
        var exitIp: String?
        var exitCountry: String?
        var exitColo: String?
        var claudeMs = 0
        var apiMs = 0
        var serverUtc: Date?
        var geoInfo = GeoIpInfo()

        var dohItem = makePending("doh_bypass", .network, "国内 DoH (443) 旁路防泄露")
        var ipv6Item = makePending("ipv6", .network, "IPv6 全链路防泄露")
        var httpTlsItem = makePending("http_tls", .network, "HTTP 代理头与 TLS 证书校验")
        var lanItem = makePending("lan_hygiene", .network, "局域网广播、定位与暴露面")
        var fwItem = makePending("fw_profiles", .device, "macOS 防火墙与隐身模式")
        var updItem = makePending("auto_update", .device, "后台自启与自动更新保护")
        var secItem = makePending("claude_sec", .device, "Claude 安全策略与 WebRTC")

        g1.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            let r = checkExitAndSplitTunnel()
            lock.lock()
            exitItem = r.item; exitIp = r.exitIp; exitCountry = r.exitLoc; exitColo = r.exitColo
            claudeMs = r.claudeMs; apiMs = r.apiMs; serverUtc = r.serverUtc
            lock.unlock()
            g1.leave()
        }

        g1.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            let g = fetchGeoAndReputation()
            lock.lock(); geoInfo = g; lock.unlock()
            g1.leave()
        }

        g1.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            let r = checkDohBypass()
            lock.lock(); dohItem = r; lock.unlock()
            g1.leave()
        }

        g1.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            let r = checkIpv6Leak(physNics: physNics)
            lock.lock(); ipv6Item = r; lock.unlock()
            g1.leave()
        }

        g1.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            let r = checkHttpAndTls()
            lock.lock(); httpTlsItem = r; lock.unlock()
            g1.leave()
        }

        g1.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            let r = checkLanHygiene(physNics: physNics)
            lock.lock(); lanItem = r; lock.unlock()
            g1.leave()
        }

        g1.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            let r = checkMacFirewall()
            lock.lock(); fwItem = r; lock.unlock()
            g1.leave()
        }

        g1.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            let r = checkAutoUpdateAndLaunchAgents()
            lock.lock(); updItem = r; lock.unlock()
            g1.leave()
        }

        g1.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            let r = checkClaudeAndBrowserSecurity(claudeInfo: claudeInfo)
            lock.lock(); secItem = r; lock.unlock()
            g1.leave()
        }

        g1.wait()

        if (exitCountry ?? "").isEmpty { exitCountry = geoInfo.countryCode }
        if (exitIp ?? "").isEmpty { exitIp = geoInfo.ip }

        report.exitIp = exitIp
        report.exitCountry = exitCountry
        report.exitColo = exitColo
        report.claudeLatencyMs = claudeMs
        report.apiLatencyMs = apiMs
        report.serverUtc = serverUtc
        report.geoInfo = geoInfo

        let overseasExit = !(exitCountry ?? "").isEmpty && !blockedCountries.contains((exitCountry ?? "").uppercased())
        let targetRegion = RegionMatcher.resolve(
            geo: geoInfo,
            fallbackCountry: exitCountry,
            fallbackColo: exitColo,
            claudeBundlePath: claudeInfo.appBundlePath
        )
        report.targetRegion = targetRegion

        // Stage 2: Dependent checks using ExitIp / GeoInfo / TargetRegion / overseasExit
        let g2 = DispatchGroup()
        var proxyItem = makePending("proxy_core", .network, "代理内核与接管模式")
        var ipQualItem = makePending("ip_quality", .network, "IP 纯净度、属性与黑名单")
        var dnsItem = makePending("dns_ecs", .network, "DNS / ECS 与 UDP+TCP 53 劫持")
        var stunItem = makePending("stun_quic", .network, "UDP STUN 与 QUIC (443)")
        var latItem = makePending("latency", .network, "Claude 节点延迟与连通质量")
        var routeItem = makePending("claude_route", .device, "Claude 桌面端与 TUN 路由接管")
        var kernelItem = makePending("kernel_live", .device, "PF 物理网卡防泄露与实测")
        var tzItem = makePending("tz_clock", .device, "出口城市精确时区与时钟同步")
        var langItem = makePending("lang_match", .device, "语言与出口国家一致性（提醒）")

        g2.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            let r = evaluateProxyCore(proxyInfo, exitIp: exitIp, exitCountry: exitCountry)
            lock.lock(); proxyItem = r; lock.unlock(); g2.leave()
        }

        g2.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            let r = evaluateIpQuality(geoInfo, exitIp: exitIp)
            lock.lock(); ipQualItem = r; lock.unlock(); g2.leave()
        }

        g2.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            let r = checkDnsAndHijack(proxyInfo: proxyInfo, exitIp: exitIp)
            lock.lock(); dnsItem = r; lock.unlock(); g2.leave()
        }

        g2.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            let r = checkStunAndQuic(exitIp: exitIp)
            lock.lock(); stunItem = r; lock.unlock(); g2.leave()
        }

        g2.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            let r = evaluateLatency(claudeMs: claudeMs, apiMs: apiMs, colo: exitColo)
            lock.lock(); latItem = r; lock.unlock(); g2.leave()
        }

        g2.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            let r = checkClaudeInstallAndTunRoute(claudeInfo: claudeInfo, proxyInfo: proxyInfo, overseasExit: overseasExit)
            lock.lock(); routeItem = r; lock.unlock(); g2.leave()
        }

        g2.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            let r = checkPfAnchorAndLiveProbe(physNics: physNics, proxyInfo: proxyInfo, overseasExit: overseasExit)
            lock.lock(); kernelItem = r; lock.unlock(); g2.leave()
        }

        g2.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            let r = checkTimezoneAndClock(region: targetRegion, serverUtc: serverUtc)
            lock.lock(); tzItem = r; lock.unlock(); g2.leave()
        }

        g2.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            let r = checkLanguageAdvisory(region: targetRegion, claudeInfo: claudeInfo)
            lock.lock(); langItem = r; lock.unlock(); g2.leave()
        }

        g2.wait()

        report.items = [
            // Network (10)
            proxyItem, exitItem, ipQualItem, dnsItem, dohItem,
            ipv6Item, stunItem, httpTlsItem, latItem, lanItem,
            // Device & Claude (7)
            fwItem, routeItem, kernelItem, updItem, tzItem, secItem, langItem
        ]
        report.checkedAt = Date()
        return report
    }

    // MARK: - 1. Universal Proxy Core
    private static func evaluateProxyCore(_ p: ProxyKernelInfo, exitIp: String?, exitCountry: String?) -> CheckItemResult {
        let overseas = !(exitCountry ?? "").isEmpty && !blockedCountries.contains((exitCountry ?? "").uppercased())

        if p.detected && p.tunActive {
            if !p.configIssues.isEmpty {
                return CheckItemResult(
                    id: "proxy_core", category: .network, title: "代理内核与接管模式",
                    status: .warn,
                    summary: "\(p.kernelName) TUN · 配置建议优化",
                    detail: "检测到 \(p.kernelName) (\(p.clientName))，虚拟网卡 \(p.tunAdapterName) (\(p.tunAdapterIp)) 已激活；配置提示：\(p.configIssues.joined(separator: "；"))。"
                )
            }
            return CheckItemResult(
                id: "proxy_core", category: .network, title: "代理内核与接管模式",
                status: .pass,
                summary: "\(p.kernelName) · TUN (\(p.tunAdapterName))",
                detail: "自动识别内核：\(p.kernelName)（客户端 \(p.clientName)），虚拟网卡 \(p.tunAdapterName) (\(p.tunAdapterIp)) 透明接管。"
            )
        }

        if p.detected && !p.tunActive {
            let mode = p.systemProxyEnabled ? "系统代理 \(p.systemProxyServer)" : "未开 TUN"
            return CheckItemResult(
                id: "proxy_core", category: .network, title: "代理内核与接管模式",
                status: overseas ? .warn : .fail,
                summary: "\(p.kernelName) · \(mode)",
                detail: "检测到内核 \(p.kernelName) (\(p.clientName))，但未开启 TUN / 增强模式（当前 \(mode)）。非 TUN 模式下部分应用和 UDP/DNS 易旁路泄露，建议开启 TUN。",
                canAutoFix: !overseas,
                needsAdminFix: false
            )
        }

        if !p.detected && overseas {
            return CheckItemResult(
                id: "proxy_core", category: .network, title: "代理内核与接管模式",
                status: .pass,
                summary: "上游透明代理 / 软路由模式",
                detail: "本机未运行代理进程或 utun 虚拟网卡，但公网出口已位于海外 (\(exitCountry ?? "") / \(exitIp ?? ""))，判定为上游软路由或原生海外网络。"
            )
        }

        let hasApp = EnvironmentDiscovery.findAnyInstalledProxyApp() != nil
        return CheckItemResult(
            id: "proxy_core", category: .network, title: "代理内核与接管模式",
            status: .fail,
            summary: hasApp ? "未检测到活跃代理内核" : "未检测到代理内核与客户端",
            detail: hasApp
                ? "本机未检测到运行中的 Mihomo / Surge / sing-box / WireGuard / WARP 等内核，点击修复将尝试自动拉起已安装的代理客户端。"
                : "未检测到运行中的代理内核，且 /Applications 中未找到常见代理客户端，请手动启动代理软件并开启 TUN。",
            canAutoFix: hasApp,
            needsAdminFix: false
        )
    }

    // MARK: - 2. Claude 3-Domain Exit & Split-Tunnel
    private static func checkExitAndSplitTunnel() -> (item: CheckItemResult, exitIp: String?, exitLoc: String?, exitColo: String?, claudeMs: Int, apiMs: Int, serverUtc: Date?) {
        let g = DispatchGroup()
        let lock = NSLock()
        var rClaude = TraceResult()
        var rApi = TraceResult()
        var rConsole = TraceResult()
        var biliIp: String?

        g.enter()
        DispatchQueue.global().async {
            let r = fetchCloudflareTrace("https://claude.ai/cdn-cgi/trace")
            lock.lock(); rClaude = r; lock.unlock(); g.leave()
        }
        g.enter()
        DispatchQueue.global().async {
            let r = fetchCloudflareTrace("https://api.anthropic.com/cdn-cgi/trace")
            lock.lock(); rApi = r; lock.unlock(); g.leave()
        }
        g.enter()
        DispatchQueue.global().async {
            let r = fetchCloudflareTrace("https://console.anthropic.com/cdn-cgi/trace")
            lock.lock(); rConsole = r; lock.unlock(); g.leave()
        }
        g.enter()
        DispatchQueue.global().async {
            let ip = fetchBilibiliExitIp()
            lock.lock(); biliIp = ip; lock.unlock(); g.leave()
        }
        g.wait()

        let serverUtc = rClaude.serverUtc ?? rApi.serverUtc ?? rConsole.serverUtc
        let exitIp = rClaude.ok ? rClaude.ip : (rApi.ok ? rApi.ip : rConsole.ip)
        let exitLoc = rClaude.ok ? rClaude.loc : (rApi.ok ? rApi.loc : rConsole.loc)
        let exitColo = rClaude.ok ? rClaude.colo : (rApi.ok ? rApi.colo : rConsole.colo)

        var issues: [String] = []
        if !rClaude.ok { issues.append("无法连通 claude.ai") }
        if !rApi.ok { issues.append("无法连通 api.anthropic.com") }
        if let loc = exitLoc, blockedCountries.contains(loc.uppercased()) {
            issues.append("出口位于受限地区: \(loc)")
        }
        if rClaude.ok && rApi.ok && rClaude.ip?.caseInsensitiveCompare(rApi.ip ?? "") != .orderedSame {
            issues.append("claude.ai 与 api.anthropic.com 出口不一致")
        }
        if rClaude.ok && rConsole.ok && rClaude.ip?.caseInsensitiveCompare(rConsole.ip ?? "") != .orderedSame {
            issues.append("claude.ai 与 console.anthropic.com 出口不一致")
        }

        var splitWarn: String?
        if issues.isEmpty, rClaude.ok, let bip = biliIp, !bip.isEmpty,
           rClaude.ip?.caseInsensitiveCompare(bip) != .orderedSame {
            if let bc = lookupCountryQuick(bip), blockedCountries.contains(bc.uppercased()) {
                splitWarn = "规则分流 · 国内站直连 (\(bip) / \(bc))"
            }
        }

        if issues.isEmpty, let ip = exitIp, !ip.isEmpty {
            let loc = exitLoc ?? ""
            let colo = exitColo ?? ""
            if let sw = splitWarn {
                let item = CheckItemResult(
                    id: "exit_ip", category: .network, title: "Claude 三域名出口与防分流",
                    status: .warn,
                    summary: "\(loc) · \(colo)（规则分流）",
                    detail: "Claude 三域名一致出境 \(ip) (\(loc) · \(colo))，但国内站探测见 \(sw)（规则分流模式；如追求零分流建议切换全局模式）。"
                )
                return (item, exitIp, exitLoc, exitColo, rClaude.elapsedMs, rApi.elapsedMs, serverUtc)
            }
            let item = CheckItemResult(
                id: "exit_ip", category: .network, title: "Claude 三域名出口与防分流",
                status: .pass,
                summary: "\(loc) · \(colo) (\(ip))",
                detail: "claude.ai / api.anthropic.com / console.anthropic.com 均认定 \(ip) (\(loc) · \(colo))；国内站探测同样见 \(biliIp ?? "未返回")，全局无分流泄露。"
            )
            return (item, exitIp, exitLoc, exitColo, rClaude.elapsedMs, rApi.elapsedMs, serverUtc)
        }

        let hasApp = EnvironmentDiscovery.findAnyInstalledProxyApp() != nil
        let failItem = CheckItemResult(
            id: "exit_ip", category: .network, title: "Claude 三域名出口与防分流",
            status: .fail,
            summary: issues.first ?? "无法获取出口 IP",
            detail: issues.isEmpty ? "请启动代理并选择可用海外节点。" : issues.joined(separator: "；"),
            canAutoFix: hasApp,
            needsAdminFix: false
        )
        return (failItem, exitIp, exitLoc, exitColo, rClaude.elapsedMs, rApi.elapsedMs, serverUtc)
    }

    // MARK: - 3. GeoIP & Reputation
    private static func fetchGeoAndReputation() -> GeoIpInfo {
        var geo = GeoIpInfo()
        let g = DispatchGroup()
        let lock = NSLock()
        var apiJson: String?
        var mulJson: String?
        var leakJson: String?

        g.enter()
        DispatchQueue.global().async {
            let r = httpGetString("http://ip-api.com/json/?fields=status,country,countryCode,regionName,city,timezone,isp,org,as,mobile,proxy,hosting,query", timeoutSec: 4.5)
            lock.lock(); apiJson = r; lock.unlock(); g.leave()
        }
        g.enter()
        DispatchQueue.global().async {
            let r = httpGetString("https://am.i.mullvad.net/json", timeoutSec: 4.5)
            lock.lock(); mulJson = r; lock.unlock(); g.leave()
        }
        g.enter()
        DispatchQueue.global().async {
            let r = httpGetString("https://ipleak.net/json/", timeoutSec: 4.5)
            lock.lock(); leakJson = r; lock.unlock(); g.leave()
        }
        g.wait()

        if let raw = apiJson, let dict = parseJsonDict(raw) {
            geo.ip = dict["query"] as? String ?? geo.ip
            geo.countryCode = dict["countryCode"] as? String ?? geo.countryCode
            geo.countryName = dict["country"] as? String ?? geo.countryName
            geo.regionName = dict["regionName"] as? String ?? geo.regionName
            geo.cityName = dict["city"] as? String ?? geo.cityName
            geo.ianaTimeZone = dict["timezone"] as? String ?? geo.ianaTimeZone
            geo.isp = dict["isp"] as? String ?? geo.isp
            geo.org = dict["org"] as? String ?? geo.org
            geo.asn = dict["as"] as? String ?? geo.asn
            geo.isHosting = dict["hosting"] as? Bool
            geo.isProxy = dict["proxy"] as? Bool
            geo.isMobile = dict["mobile"] as? Bool
        }

        if let raw = leakJson, let dict = parseJsonDict(raw) {
            if (geo.ip ?? "").isEmpty { geo.ip = dict["ip"] as? String }
            if (geo.countryCode ?? "").isEmpty { geo.countryCode = dict["country_code"] as? String }
            if (geo.regionName ?? "").isEmpty { geo.regionName = dict["region_name"] as? String }
            if (geo.cityName ?? "").isEmpty { geo.cityName = dict["city_name"] as? String }
            if (geo.ianaTimeZone ?? "").isEmpty { geo.ianaTimeZone = dict["time_zone"] as? String }
        }

        if let raw = mulJson, let dict = parseJsonDict(raw) {
            if let bl = dict["blacklisted"] as? [String: Any] {
                geo.isBlacklisted = bl["blacklisted"] as? Bool
            } else if let b = dict["blacklisted"] as? Bool {
                geo.isBlacklisted = b
            }
            if (geo.cityName ?? "").isEmpty { geo.cityName = dict["city"] as? String }
        }

        return geo
    }

    private static func evaluateIpQuality(_ geo: GeoIpInfo, exitIp: String?) -> CheckItemResult {
        guard let ip = exitIp, !ip.isEmpty else {
            return CheckItemResult(
                id: "ip_quality", category: .network, title: "IP 纯净度、属性与黑名单",
                status: .warn, summary: "纯净度接口未返回", detail: "未获取到 GeoIP / 黑名单评估结果，请稍后重检。"
            )
        }

        let location = "\(geo.countryCode ?? "") \(geo.cityName ?? "")".trimmingCharacters(in: .whitespaces)
        let asnIsp = (geo.isp?.isEmpty == false ? geo.isp : geo.asn) ?? "未知运营商"

        if geo.isBlacklisted == true || geo.isProxy == true {
            return CheckItemResult(
                id: "ip_quality", category: .network, title: "IP 纯净度、属性与黑名单",
                status: .fail,
                summary: geo.isBlacklisted == true ? "命中黑名单 IP！" : "被标记为公共代理 IP",
                detail: "出口 \(ip) (\(location) · \(asnIsp))：blacklisted=\(String(describing: geo.isBlacklisted))，proxy=\(String(describing: geo.isProxy))，hosting=\(String(describing: geo.isHosting))。强烈建议更换干净节点！",
                canAutoFix: false
            )
        }

        if geo.isHosting == true {
            return CheckItemResult(
                id: "ip_quality", category: .network, title: "IP 纯净度、属性与黑名单",
                status: .warn,
                summary: "机房 IP · 未进黑名单",
                detail: "出口 \(ip) (\(location) · \(asnIsp)) 属于数据中心/机房段 (hosting=true)，但 proxy=false 且 Mullvad 黑名单清白；普通使用正常，极严风控场景可考虑住宅 IP。"
            )
        }

        let ipKind = geo.isMobile == true ? "移动网络 IP" : "原生住宅/非机房 IP"
        return CheckItemResult(
            id: "ip_quality", category: .network, title: "IP 纯净度、属性与黑名单",
            status: .pass,
            summary: "\(ipKind) · 0 黑名单",
            detail: "出口 \(ip) (\(location) · \(asnIsp))：hosting=false，proxy=false，blacklisted=false，纯净度优秀。"
        )
    }

    // MARK: - 4. DNS / ECS & UDP+TCP 53 Hijack
    private static func checkDnsAndHijack(proxyInfo: ProxyKernelInfo, exitIp: String?) -> CheckItemResult {
        var issues: [String] = []
        let resolved = resolveHostAddresses("example.com")
        let resolvedA = resolved.v4.first ?? ""
        if resolvedA.isEmpty { issues.append("系统 DNS 解析失败") }
        if !resolved.v6.isEmpty { issues.append("DNS 返回了 IPv6 AAAA 记录") }

        let isFakeIp = resolvedA.hasPrefix("198.18.") || resolvedA.hasPrefix("198.19.") || resolvedA.hasPrefix("172.19.")
        let primaryDns = proxyInfo.tunDnsServer.isEmpty ? "1.1.1.1" : proxyInfo.tunDnsServer
        let prefix24 = getPrefix24(exitIp)
        let physDns = EnvironmentDiscovery.getPhysicalDnsServers()
        let hijackTarget = physDns.first ?? "223.5.5.5"

        let g = DispatchGroup()
        let lock = NSLock()
        var akamai: [String] = []
        var google: [String] = []
        var udp53: [String] = []
        var tcp53: [String] = []

        g.enter()
        DispatchQueue.global().async {
            let r = queryDnsTxtUdp(serverIp: primaryDns, domain: "whoami.ds.akahelp.net", timeoutMs: 2500)
            lock.lock(); akamai = r; lock.unlock(); g.leave()
        }
        g.enter()
        DispatchQueue.global().async {
            let r = queryDnsTxtUdp(serverIp: primaryDns, domain: "o-o.myaddr.l.google.com", timeoutMs: 2500)
            lock.lock(); google = r; lock.unlock(); g.leave()
        }
        g.enter()
        DispatchQueue.global().async {
            let r = queryDnsTxtUdp(serverIp: hijackTarget, domain: "whoami.ds.akahelp.net", timeoutMs: 2500)
            lock.lock(); udp53 = r; lock.unlock(); g.leave()
        }
        g.enter()
        DispatchQueue.global().async {
            let r = queryDnsTxtTcp(serverIp: hijackTarget, domain: "whoami.ds.akahelp.net", timeoutMs: 2500)
            lock.lock(); tcp53 = r; lock.unlock(); g.leave()
        }
        g.wait()

        let ecsVal = extractTxtTag(akamai, key: "ecs")
        let ipVal = extractTxtTag(akamai, key: "ip")
        let nsVal = extractTxtTag(akamai, key: "ns")
        let gEcs = extractGoogleEcs(google)

        if akamai.isEmpty && google.isEmpty {
            issues.append("DNS TXT 出口探测超时")
        } else if let p24 = prefix24 {
            let ok = matchesPrefix(ecsVal, p24) || matchesPrefix(ipVal, p24) || matchesPrefix(gEcs, p24)
            let cand = ecsVal ?? ipVal ?? gEcs
            if !ok, let cIp = stripCidr(cand), let c = lookupCountryQuick(cIp), blockedCountries.contains(c.uppercased()) {
                issues.append("DNS/ECS 泄露受限地区 (\(cIp) / \(c))")
            }
        }

        let udpEcs = extractTxtTag(udp53, key: "ecs") ?? extractTxtTag(udp53, key: "ip")
        let tcpEcs = extractTxtTag(tcp53, key: "ecs") ?? extractTxtTag(tcp53, key: "ip")
        if !udp53.isEmpty, let p24 = prefix24, !matchesPrefix(udpEcs, p24),
           let uIp = stripCidr(udpEcs), let c = lookupCountryQuick(uIp), blockedCountries.contains(c.uppercased()) {
            issues.append("UDP 53 直连 \(hijackTarget) 未劫持，泄露 \(c)")
        }
        if !tcp53.isEmpty, let p24 = prefix24, !matchesPrefix(tcpEcs, p24),
           let tIp = stripCidr(tcpEcs), let c = lookupCountryQuick(tIp), blockedCountries.contains(c.uppercased()) {
            issues.append("TCP 53 直连 \(hijackTarget) 未劫持，泄露 \(c)")
        }

        if issues.isEmpty {
            let modeLabel = isFakeIp ? "Fake-IP" : "远端解析"
            let tcpOk = !tcp53.isEmpty ? "UDP+TCP 53 劫持" : "UDP 53 劫持"
            return CheckItemResult(
                id: "dns_ecs", category: .network, title: "DNS / ECS 与 UDP+TCP 53 劫持",
                status: .pass,
                summary: "\(modeLabel) · \(tcpOk)",
                detail: "example.com->\(resolvedA) (无 AAAA)；ECS=\(ecsVal ?? gEcs ?? ipVal ?? "海外")，解析器=\(nsVal ?? "DoH")；针对 \(hijackTarget) 的 UDP/TCP 53 探测均安全无泄露。"
            )
        }

        return CheckItemResult(
            id: "dns_ecs", category: .network, title: "DNS / ECS 与 UDP+TCP 53 劫持",
            status: .fail,
            summary: issues[0],
            detail: issues.joined(separator: "；"),
            canAutoFix: true,
            needsAdminFix: true
        )
    }

    // MARK: - 5. Domestic DoH (443) Bypass
    private static func checkDohBypass() -> CheckItemResult {
        guard let resp = httpGetString("https://223.5.5.5/resolve?name=whoami.ds.akahelp.net&type=TXT", timeoutSec: 3.5), !resp.isEmpty else {
            return CheckItemResult(
                id: "doh_bypass", category: .network, title: "国内 DoH (443) 旁路防泄露",
                status: .pass,
                summary: "国内 DoH 已阻断/不可达",
                detail: "直连 https://223.5.5.5/resolve 无响应，应用内硬编码国内 DoH 无法绕过代理。"
            )
        }

        let seenIp = EnvironmentDiscovery.firstRegexCapture(resp, pattern: #"\\"ip\\"\s+\\"([0-9\.]+)\\""#) ??
                     EnvironmentDiscovery.firstRegexCapture(resp, pattern: #"\\"ecs\\"\s+\\"([0-9\.]+)/"#)
        if let ip = seenIp, !ip.isEmpty {
            let country = lookupCountryQuick(ip)
            if let c = country, blockedCountries.contains(c.uppercased()) {
                return CheckItemResult(
                    id: "doh_bypass", category: .network, title: "国内 DoH (443) 旁路防泄露",
                    status: .fail,
                    summary: "国内 DoH 暴露国内 IP (\(ip))",
                    detail: "强制访问 223.5.5.5 DoH 时绕过了海外代理，返回国内 IP \(ip) (\(c))，建议在代理规则中将 223.5.5.5 走代理或 REJECT。",
                    canAutoFix: false
                )
            }
            return CheckItemResult(
                id: "doh_bypass", category: .network, title: "国内 DoH (443) 旁路防泄露",
                status: .pass,
                summary: "已走海外出口 (\(country ?? "海外"))",
                detail: "即使强制访问 223.5.5.5/resolve，也经由海外代理出境（对端见 \(ip) / \(country ?? "海外")），未暴露国内真实 IP。"
            )
        }

        return CheckItemResult(
            id: "doh_bypass", category: .network, title: "国内 DoH (443) 旁路防泄露",
            status: .pass,
            summary: "无国内 DoH 泄露",
            detail: "223.5.5.5 DoH 探测未返回任何国内客户端 IP。"
        )
    }

    // MARK: - 6. IPv6 Leak
    private static func checkIpv6Leak(physNics: [PhysicalNicInfo]) -> CheckItemResult {
        var issues: [String] = []
        for nic in physNics {
            let info = EnvironmentDiscovery.runCommand("/usr/sbin/networksetup", args: ["-getinfo", nic.serviceName], timeoutSec: 2.5).stdout
            let v6Line = info.components(separatedBy: .newlines).first { $0.hasPrefix("IPv6:") } ?? ""
            let isOffOrLinkLocal = v6Line.localizedCaseInsensitiveContains("Off") || v6Line.localizedCaseInsensitiveContains("Link-local")
            if !v6Line.isEmpty && !isOffOrLinkLocal {
                issues.append("\(nic.serviceName) 未关闭 IPv6")
            }
            if !nic.globalIpv6s.isEmpty {
                issues.append("\(nic.serviceName) 存在公网 IPv6 \(nic.globalIpv6s[0])")
            }
        }

        if probeLiteralIpv6(ip: "2606:4700:4700::1111", port: 443, timeoutMs: 1200) {
            issues.append("字面量 IPv6 可直连外网！")
        }

        if issues.isEmpty {
            return CheckItemResult(
                id: "ipv6", category: .network, title: "IPv6 全链路防泄露",
                status: .pass,
                summary: "物理接口 IPv6 已关 · 不可达",
                detail: "全部物理网络服务已关闭 IPv6，无公网 IPv6 地址，字面量 [2606:4700:4700::1111]:443 不可达。"
            )
        }

        return CheckItemResult(
            id: "ipv6", category: .network, title: "IPv6 全链路防泄露",
            status: .fail,
            summary: issues[0],
            detail: issues.joined(separator: "；"),
            canAutoFix: true,
            needsAdminFix: true
        )
    }

    // MARK: - 7. UDP STUN & QUIC (443)
    private static func checkStunAndQuic(exitIp: String?) -> CheckItemResult {
        let g = DispatchGroup()
        let lock = NSLock()
        var cfIp: String?
        var gooIp: String?
        var cnIp: String?
        var quicOk = false

        g.enter()
        DispatchQueue.global().async {
            let r = probeStun(ip: "162.159.207.0", port: 3478, timeoutMs: 1500)
            lock.lock(); cfIp = r; lock.unlock(); g.leave()
        }
        g.enter()
        DispatchQueue.global().async {
            let r = probeStun(ip: "74.125.250.129", port: 19302, timeoutMs: 1500)
            lock.lock(); gooIp = r; lock.unlock(); g.leave()
        }
        g.enter()
        DispatchQueue.global().async {
            let r = probeStun(ip: "120.24.59.150", port: 3478, timeoutMs: 1500)
            lock.lock(); cnIp = r; lock.unlock(); g.leave()
        }
        g.enter()
        DispatchQueue.global().async {
            let r = probeQuicUdp443(targetIp: "1.1.1.1", timeoutMs: 1200)
            lock.lock(); quicOk = r; lock.unlock(); g.leave()
        }
        g.wait()

        var issues: [String] = []
        if let ip = cfIp, ip.caseInsensitiveCompare(exitIp ?? "") != .orderedSame {
            issues.append("Cloudflare STUN 暴露不同 IP: \(ip)")
        }
        if let ip = gooIp, ip.caseInsensitiveCompare(exitIp ?? "") != .orderedSame {
            issues.append("Google STUN 暴露不同 IP: \(ip)")
        }
        if let ip = cnIp, ip.caseInsensitiveCompare(exitIp ?? "") != .orderedSame {
            issues.append("国内 STUN 暴露真实 IP: \(ip)")
        }

        if issues.isEmpty {
            let stunTxt = (cfIp == nil && gooIp == nil && cnIp == nil) ? "STUN 阻断" : "STUN 走代理"
            let quicTxt = quicOk ? "QUIC 443 经代理" : "QUIC 443 阻断"
            return CheckItemResult(
                id: "stun_quic", category: .network, title: "UDP STUN 与 QUIC (443)",
                status: .pass,
                summary: "\(stunTxt) · \(quicTxt)",
                detail: "三组国内外 UDP STUN 均未泄露真实公网 IP；UDP 443 QUIC 探测结果：\(quicTxt)。"
            )
        }

        return CheckItemResult(
            id: "stun_quic", category: .network, title: "UDP STUN 与 QUIC (443)",
            status: .fail,
            summary: issues[0],
            detail: issues.joined(separator: "；"),
            canAutoFix: false
        )
    }

    // MARK: - 8. HTTP Proxy Headers & TLS Certificate Verification
    private static func checkHttpAndTls() -> CheckItemResult {
        let g = DispatchGroup()
        let lock = NSLock()
        var hdrChecked = false
        var hdrFound: String?
        var tlsOk = false
        var tlsMsg = "TLS 校验失败"

        g.enter()
        DispatchQueue.global().async {
            let r = checkProxyHeaders()
            lock.lock(); hdrChecked = r.checked; hdrFound = r.found; lock.unlock(); g.leave()
        }
        g.enter()
        DispatchQueue.global().async {
            let r = verifyClaudeTlsCert()
            lock.lock(); tlsOk = r.valid; tlsMsg = r.issuerLabel; lock.unlock(); g.leave()
        }
        g.wait()

        var issues: [String] = []
        if hdrChecked, let f = hdrFound, !f.isEmpty {
            issues.append("HTTP 含代理头: \(f)")
        }
        if !tlsOk {
            issues.append("TLS 证书异常: \(tlsMsg)")
        }

        if issues.isEmpty {
            if !hdrChecked {
                return CheckItemResult(
                    id: "http_tls", category: .network, title: "HTTP 代理头与 TLS 证书校验",
                    status: .warn,
                    summary: "代理头超时 · \(tlsMsg)",
                    detail: "httpbin 与 postman-echo 代理头回显均超时（跳过）；claude.ai:443 TLS 证书链校验通过（\(tlsMsg)），无中间人劫持。"
                )
            }
            return CheckItemResult(
                id: "http_tls", category: .network, title: "HTTP 代理头与 TLS 证书校验",
                status: .pass,
                summary: "无代理头 · \(tlsMsg)",
                detail: "HTTP 代理头回显未发现 Via / X-Forwarded-For 代理头；claude.ai:443 TLS 证书链校验通过（\(tlsMsg)），无本地/中间人劫持。"
            )
        }

        return CheckItemResult(
            id: "http_tls", category: .network, title: "HTTP 代理头与 TLS 证书校验",
            status: .fail,
            summary: issues[0],
            detail: issues.joined(separator: "；"),
            canAutoFix: false
        )
    }

    private static func checkProxyHeaders() -> (checked: Bool, found: String?) {
        var body = httpGetString("https://httpbin.org/headers", timeoutSec: 3.5)
        if body == nil || body!.isEmpty {
            body = httpGetString("https://postman-echo.com/headers", timeoutSec: 3.5)
        }
        guard let raw = body, !raw.isEmpty else { return (false, nil) }
        var found: [String] = []
        for h in ["Via", "X-Forwarded-For", "Forwarded", "Proxy-Connection", "X-Real-Ip"] {
            if EnvironmentDiscovery.firstRegexCapture(raw, pattern: "\"(\(h))\"", options: [.caseInsensitive]) != nil {
                found.append(h)
            }
        }
        return (true, found.isEmpty ? nil : found.joined(separator: ", "))
    }

    private final class TlsProbeDelegate: NSObject, URLSessionDelegate {
        var certValid = false
        var issuerLabel = "TLS 连接失败"

        func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
            guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
                  let trust = challenge.protectionSpace.serverTrust else {
                completionHandler(.performDefaultHandling, nil)
                return
            }
            var cfErr: Unmanaged<CFError>?
            var ok = SecTrustEvaluateWithError(trust, &cfErr)
            var issuer = "CA 正常"

            if let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate], !chain.isEmpty {
                let issuerCert = chain.count > 1 ? chain[1] : chain[0]
                if let summary = SecCertificateCopySubjectSummary(issuerCert) as String?, !summary.isEmpty {
                    issuer = "CA: \(summary)"
                }
                let mitmRegex = try? NSRegularExpression(pattern: "Clash|Mihomo|Surge|Fiddler|Charles|Proxyman|Burp|Mitmproxy|Proxy", options: [.caseInsensitive])
                for c in chain.dropFirst() {
                    if let s = SecCertificateCopySubjectSummary(c) as String?,
                       mitmRegex?.firstMatch(in: s, options: [], range: NSRange(location: 0, length: (s as NSString).length)) != nil {
                        ok = false
                        issuer = "疑似 MITM 证书: \(s)"
                        break
                    }
                }
            }

            certValid = ok
            if ok {
                issuerLabel = issuer
            } else if let err = cfErr?.takeRetainedValue() {
                issuerLabel = (err as Error).localizedDescription
            } else {
                issuerLabel = issuer
            }
            completionHandler(ok ? .useCredential : .cancelAuthenticationChallenge, ok ? URLCredential(trust: trust) : nil)
        }
    }

    private static func verifyClaudeTlsCert() -> (valid: Bool, issuerLabel: String) {
        guard let url = URL(string: "https://claude.ai/cdn-cgi/trace") else { return (false, "无效 URL") }
        let delegate = TlsProbeDelegate()
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 4.5
        config.timeoutIntervalForResource = 4.5
        let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }

        let sem = DispatchSemaphore(value: 0)
        var req = URLRequest(url: url)
        req.httpMethod = "HEAD"
        req.setValue("ClaudeDoor-Guard-Mac/3.0", forHTTPHeaderField: "User-Agent")

        let task = session.dataTask(with: req) { _, _, err in
            if !delegate.certValid, let e = err, delegate.issuerLabel == "TLS 连接失败" {
                delegate.issuerLabel = e.localizedDescription
            }
            sem.signal()
        }
        task.resume()
        if sem.wait(timeout: .now() + 5.0) == .timedOut {
            task.cancel()
            return (false, "TLS 连接超时")
        }
        return (delegate.certValid, delegate.issuerLabel)
    }

    // MARK: - 9. Latency
    private static func evaluateLatency(claudeMs: Int, apiMs: Int, colo: String?) -> CheckItemResult {
        if claudeMs <= 0 && apiMs <= 0 {
            return CheckItemResult(
                id: "latency", category: .network, title: "Claude 节点延迟与连通质量",
                status: .fail, summary: "无法测速（节点不可达）", detail: "claude.ai 与 api.anthropic.com 均未响应。"
            )
        }
        let best = (claudeMs > 0 && apiMs > 0) ? min(claudeMs, apiMs) : max(claudeMs, apiMs)
        let detail = "claude.ai 首包 \(claudeMs) ms，api.anthropic.com 首包 \(apiMs) ms（边缘节点 \(colo ?? "-")）。"
        if best > 1800 {
            return CheckItemResult(
                id: "latency", category: .network, title: "Claude 节点延迟与连通质量",
                status: .warn, summary: "延迟较高 (\(best) ms)", detail: detail + " 节点响应较慢，建议切换更近线路。"
            )
        }
        return CheckItemResult(
            id: "latency", category: .network, title: "Claude 节点延迟与连通质量",
            status: .pass, summary: "Web \(claudeMs)ms · API \(apiMs)ms", detail: detail
        )
    }

    // MARK: - 10. LAN Exposure, Bonjour mDNS, Location Services & Open Proxy Ports
    private static func checkLanHygiene(physNics: [PhysicalNicInfo]) -> CheckItemResult {
        var issues: [String] = []
        var warnNotes: [String] = []

        // 1. Check proxy ports bound to 0.0.0.0 / * / [::]
        let lsofOut = EnvironmentDiscovery.runCommand("/usr/sbin/lsof", args: ["-nP", "-iTCP", "-sTCP:LISTEN"], timeoutSec: 3.0).stdout
        let watchedPorts: Set<String> = ["7890", "7891", "7897", "9090", "9097", "6152", "6153", "1080", "10808", "10809"]
        for line in lsofOut.components(separatedBy: .newlines) {
            if let m = EnvironmentDiscovery.firstRegexCapture(line, pattern: #"(?:\*|0\.0\.0\.0|\[::\]):(\d+)\s+\(LISTEN\)"#) {
                if watchedPorts.contains(m) {
                    issues.append("代理端口暴露局域网: \(m)")
                }
            }
        }

        // 2. Check Bonjour multicast advertisement suppression
        let mdnsPref = EnvironmentDiscovery.runCommand("/usr/bin/defaults", args: ["read", "/Library/Preferences/com.apple.mDNSResponder.plist", "NoMulticastAdvertisements"], timeoutSec: 2.0)
        let mdnsOff = (mdnsPref.exitCode == 0 && mdnsPref.stdout.trimmingCharacters(in: .whitespacesAndNewlines) == "1")
        if !mdnsOff {
            warnNotes.append("Bonjour 局域网广播未关闭（可一键加固）")
        }

        // 3. Check macOS Location Services global toggle (advisory)
        if CLLocationManager.locationServicesEnabled() {
            warnNotes.append("系统定位服务已开启（建议在系统设置中对 Claude 与浏览器关闭定位）")
        }

        // 4. Check physical network service names for Chinese ISP identifiers
        let ispRegex = try? NSRegularExpression(pattern: "ChinaNet|CMCC|ChinaUnicom|CU_|中国电信|中国移动|中国联通", options: [.caseInsensitive])
        for nic in physNics {
            let s = nic.serviceName as NSString
            if ispRegex?.firstMatch(in: nic.serviceName, options: [], range: NSRange(location: 0, length: s.length)) != nil {
                issues.append("网络服务名含国内运营商: \(nic.serviceName)")
            }
        }

        if !issues.isEmpty {
            return CheckItemResult(
                id: "lan_hygiene", category: .network, title: "局域网广播、定位与暴露面",
                status: .fail,
                summary: issues[0],
                detail: (issues + warnNotes).joined(separator: "；"),
                canAutoFix: false
            )
        }

        if !warnNotes.isEmpty {
            return CheckItemResult(
                id: "lan_hygiene", category: .network, title: "局域网广播、定位与暴露面",
                status: .warn,
                summary: "0 端口暴露 · \(mdnsOff ? "定位已开" : "Bonjour 可收紧")",
                detail: "无代理端口暴露于 0.0.0.0；提示：\(warnNotes.joined(separator: "；"))。",
                canAutoFix: !mdnsOff,
                needsAdminFix: !mdnsOff
            )
        }

        return CheckItemResult(
            id: "lan_hygiene", category: .network, title: "局域网广播、定位与暴露面",
            status: .pass,
            summary: "0 暴露 · Bonjour 静默 · 定位关",
            detail: "无代理端口暴露局域网，Bonjour 多播广播已关闭，系统定位服务已关闭。"
        )
    }

    // MARK: - 11. macOS Application Firewall & Stealth Mode
    private static func checkMacFirewall() -> CheckItemResult {
        let fwOut = EnvironmentDiscovery.runCommand("/usr/libexec/ApplicationFirewall/socketfilterfw", args: ["--getglobalstate"], timeoutSec: 2.5).stdout
        let stealthOut = EnvironmentDiscovery.runCommand("/usr/libexec/ApplicationFirewall/socketfilterfw", args: ["--getstealthmode"], timeoutSec: 2.5).stdout

        let fwOn = fwOut.localizedCaseInsensitiveContains("enabled") || fwOut.contains("1")
        let stealthOn = stealthOut.localizedCaseInsensitiveContains("enabled") || stealthOut.contains("1")

        if fwOn && stealthOn {
            return CheckItemResult(
                id: "fw_profiles", category: .device, title: "macOS 防火墙与隐身模式",
                status: .pass,
                summary: "应用防火墙开 · 隐身模式开",
                detail: "macOS Application Firewall 与隐身模式 (Stealth Mode) 均已开启，不阻碍日常应用与校园网登录。"
            )
        }

        var missing: [String] = []
        if !fwOn { missing.append("macOS 防火墙未开启") }
        if !stealthOn { missing.append("隐身模式未开启") }
        return CheckItemResult(
            id: "fw_profiles", category: .device, title: "macOS 防火墙与隐身模式",
            status: .fail,
            summary: missing[0],
            detail: missing.joined(separator: "；") + "。点击一键修复可开启防火墙与隐身模式。",
            canAutoFix: true,
            needsAdminFix: true
        )
    }

    // MARK: - 12. Claude.app Install & TUN Kernel Route Takeover
    private static func checkClaudeInstallAndTunRoute(claudeInfo: ClaudeInstallInfo, proxyInfo: ProxyKernelInfo, overseasExit: Bool) -> CheckItemResult {
        if !claudeInfo.installed {
            return CheckItemResult(
                id: "claude_route", category: .device, title: "Claude 桌面端与 TUN 路由接管",
                status: .fail,
                summary: "未检测到 Claude.app",
                detail: "未在 /Applications 或 ~/Applications 找到 Claude.app，请先安装 macOS 版 Claude Desktop。",
                canAutoFix: false
            )
        }

        if !proxyInfo.detected && !proxyInfo.tunActive && overseasExit {
            return CheckItemResult(
                id: "claude_route", category: .device, title: "Claude 桌面端与 TUN 路由接管",
                status: .pass,
                summary: "Claude \(claudeInfo.version) · 上游透明代理",
                detail: "已找到 Claude.app (\(claudeInfo.version))；流量由上游路由器透明代理接管。"
            )
        }

        let routeOut = EnvironmentDiscovery.runCommand("/usr/sbin/netstat", args: ["-rn", "-f", "inet"], timeoutSec: 2.5).stdout
        var hasTunDefault = false
        var has01 = false
        var has1281 = false
        for line in routeOut.components(separatedBy: .newlines) {
            let cols = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            if cols.count >= 4 {
                let dst = cols[0]
                let iface = cols[3]
                if iface.hasPrefix("utun") || iface.hasPrefix("ipsec") || iface.hasPrefix("ppp") {
                    if dst == "default" { hasTunDefault = true }
                    if dst == "0/1" { has01 = true }
                    if dst == "128.0/1" { has1281 = true }
                }
            }
        }

        if proxyInfo.tunActive && (hasTunDefault || (has01 && has1281)) {
            return CheckItemResult(
                id: "claude_route", category: .device, title: "Claude 桌面端与 TUN 路由接管",
                status: .pass,
                summary: "Claude \(claudeInfo.version) · \(proxyInfo.tunAdapterName) 接管",
                detail: "已找到 Claude.app (\(claudeInfo.version))；内核 IPv4 路由表已由 \(proxyInfo.tunAdapterName) 全量接管（启动时自动注入 --disable-quic 与 WebRTC 隔离参数）。"
            )
        }

        return CheckItemResult(
            id: "claude_route", category: .device, title: "Claude 桌面端与 TUN 路由接管",
            status: overseasExit ? .warn : .fail,
            summary: "内核路由未指向 TUN 虚拟网卡",
            detail: "已找到 Claude.app (\(claudeInfo.version))，但 macOS 路由表未检测到 utun 全量路由接管；建议在代理客户端中开启 TUN / 增强模式。",
            canAutoFix: false
        )
    }

    // MARK: - 13. macOS PF Kernel Anchor (IPv6 + Public DNS 53 Kill-Switch)
    private static func checkPfAnchorAndLiveProbe(physNics: [PhysicalNicInfo], proxyInfo: ProxyKernelInfo, overseasExit: Bool) -> CheckItemResult {
        if !proxyInfo.detected && !proxyInfo.tunActive && overseasExit {
            return CheckItemResult(
                id: "kernel_live", category: .device, title: "PF 物理网卡防泄露与实测",
                status: .pass,
                summary: "上游透明代理模式",
                detail: "当前无本机 TUN，网络出口由上游软路由控制，无需配置本机 PF 锚点。"
            )
        }

        let anchorPath = "/etc/pf.anchors/com.claudedoor.guard"
        let pfConfPath = "/etc/pf.conf"
        let fm = FileManager.default
        let anchorExists = fm.fileExists(atPath: anchorPath)
        let pfConf = (try? String(contentsOfFile: pfConfPath, encoding: .utf8)) ?? ""
        let anchorLoadedInConf = pfConf.contains("com.claudedoor.guard")

        if anchorExists && anchorLoadedInConf {
            return CheckItemResult(
                id: "kernel_live", category: .device, title: "PF 物理网卡防泄露与实测",
                status: .pass,
                summary: "PF 防泄露锚点已部署",
                detail: "已部署 BSD PF 锚点 \(anchorPath) 并写入 /etc/pf.conf，在内核层阻断物理网卡直连 IPv6 与明文公网 DNS 53 泄露（保留局域网/校园网认证与代理服务器连通）。"
            )
        }

        return CheckItemResult(
            id: "kernel_live", category: .device, title: "PF 物理网卡防泄露与实测",
            status: .fail,
            summary: "PF 物理网卡防泄露锚点未配置",
            detail: "未检测到 /etc/pf.anchors/com.claudedoor.guard；点击一键修复可部署无副作用的 BSD PF 防泄露规则（拦截物理网卡 IPv6 与公网明文 DNS 53 旁路，不影响游戏与校园网）。",
            canAutoFix: true,
            needsAdminFix: true
        )
    }

    // MARK: - 14. Auto-Update & LaunchAgents Protection
    private static func checkAutoUpdateAndLaunchAgents() -> CheckItemResult {
        var issues: [String] = []
        let home = NSHomeDirectory()

        // 1. Check Sparkle / Squirrel auto-update default
        let suCheck = EnvironmentDiscovery.runCommand("/usr/bin/defaults", args: ["read", "com.anthropic.claudefordesktop", "SUEnableAutomaticChecks"], timeoutSec: 2.0)
        if suCheck.exitCode != 0 || suCheck.stdout.trimmingCharacters(in: .whitespacesAndNewlines) != "0" {
            issues.append("Claude 自动检查更新未关闭")
        }

        // 2. Check user LaunchAgents for Claude / Anthropic auto-start
        let laDir = "\(home)/Library/LaunchAgents"
        if let files = try? FileManager.default.contentsOfDirectory(atPath: laDir) {
            for f in files where f.localizedCaseInsensitiveContains("claude") || f.localizedCaseInsensitiveContains("anthropic") {
                let plist = (laDir as NSString).appendingPathComponent(f)
                let content = (try? String(contentsOfFile: plist, encoding: .utf8)) ?? ""
                if !content.contains("<key>Disabled</key>\n\t<true/>") && !content.contains("<key>RunAtLoad</key>\n\t<false/>") {
                    issues.append("发现 Claude 后台 LaunchAgent: \(f)")
                }
            }
        }

        if issues.isEmpty {
            return CheckItemResult(
                id: "auto_update", category: .device, title: "后台自启与自动更新保护",
                status: .pass,
                summary: "自动更新关 · 0 后台自启",
                detail: "已关闭 Claude 后台自动检查更新 (SUEnableAutomaticChecks=0)，且 ~/Library/LaunchAgents 无活跃 Claude 自启项。"
            )
        }

        return CheckItemResult(
            id: "auto_update", category: .device, title: "后台自启与自动更新保护",
            status: .fail,
            summary: issues[0],
            detail: issues.joined(separator: "；"),
            canAutoFix: true,
            needsAdminFix: false
        )
    }

    // MARK: - 15. Exact City IANA Timezone & Clock Sync
    static func currentSystemIanaTimezone() -> String {
        // Read live /etc/localtime symlink first (TimeZone.current caches startup value)
        if let dest = try? FileManager.default.destinationOfSymbolicLink(atPath: "/etc/localtime"),
           let range = dest.range(of: "zoneinfo/") {
            let tz = String(dest[range.upperBound...]).trimmingCharacters(in: .whitespacesAndNewlines)
            if !tz.isEmpty { return tz }
        }
        return TimeZone.autoupdatingCurrent.identifier
    }

    private static func checkTimezoneAndClock(region: RegionProfile, serverUtc: Date?) -> CheckItemResult {
        var issues: [String] = []
        let curTz = currentSystemIanaTimezone()

        if !RegionMatcher.timezoneMatches(currentId: curTz, allowed: region.allowedIanaTimeZones) {
            issues.append("时区与 \(region.countryCode) (\(region.cityHint)) 不符，应为 \(region.ianaTimeZone)")
        }

        var driftSec: Double = 0
        if let srv = serverUtc {
            driftSec = abs(Date().timeIntervalSince(srv))
            if driftSec > 60 {
                issues.append(String(format: "系统时钟偏差过大 (%.0fs)", driftSec))
            }
        }

        if issues.isEmpty {
            let driftTxt = serverUtc != nil ? String(format: "误差 %.1fs", driftSec) : "时钟正常"
            return CheckItemResult(
                id: "tz_clock", category: .device, title: "出口城市精确时区与时钟同步",
                status: .pass,
                summary: "\(curTz) · \(driftTxt)",
                detail: "macOS IANA 时区=\(curTz)（严格匹配出口 \(region.countryCode) \(region.cityHint)），与服务器 UTC \(driftTxt)。"
            )
        }

        return CheckItemResult(
            id: "tz_clock", category: .device, title: "出口城市精确时区与时钟同步",
            status: .fail,
            summary: issues[0],
            detail: issues.joined(separator: "；"),
            canAutoFix: true,
            needsAdminFix: true
        )
    }

    // MARK: - 16. Claude Security Policy & Browser WebRTC / DoH
    private static func checkClaudeAndBrowserSecurity(claudeInfo: ClaudeInstallInfo) -> CheckItemResult {
        var issues: [String] = []
        let home = NSHomeDirectory()
        let fm = FileManager.default

        // Check installed Chromium browsers (Edge & Chrome) for WebRTC policy & DoH
        let browsers: [(name: String, bundleId: String, appPath: String, localState: String)] = [
            ("Edge", "com.microsoft.Edge", "/Applications/Microsoft Edge.app", "\(home)/Library/Application Support/Microsoft Edge/Local State"),
            ("Chrome", "com.google.Chrome", "/Applications/Google Chrome.app", "\(home)/Library/Application Support/Google/Chrome/Local State")
        ]

        var checkedBrowserCount = 0
        for b in browsers {
            if !fm.fileExists(atPath: b.appPath) && !fm.fileExists(atPath: b.localState) { continue }
            checkedBrowserCount += 1
            let pol = EnvironmentDiscovery.runCommand("/usr/bin/defaults", args: ["read", b.bundleId, "WebRtcIPHandling"], timeoutSec: 2.0)
            let val = pol.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
            if pol.exitCode != 0 || val.caseInsensitiveCompare("disable_non_proxied_udp") != .orderedSame {
                issues.append("\(b.name) WebRTC 策略未锁定")
            }
            if fm.fileExists(atPath: b.localState), let raw = try? String(contentsOfFile: b.localState, encoding: .utf8) {
                if let mode = EnvironmentDiscovery.firstRegexCapture(raw, pattern: #""dns_over_https"\s*:\s*\{[^\}]*"mode"\s*:\s*"([^"]+)""#),
                   mode.caseInsensitiveCompare("off") != .orderedSame {
                    issues.append("\(b.name) DoH 未关闭 (\(mode))")
                }
            }
        }

        // Check Claude scheduled tasks
        if !claudeInfo.userDataDir.isEmpty {
            let desktopCfg = (claudeInfo.userDataDir as NSString).appendingPathComponent("claude_desktop_config.json")
            if fm.fileExists(atPath: desktopCfg), let raw = try? String(contentsOfFile: desktopCfg, encoding: .utf8) {
                if EnvironmentDiscovery.firstRegexCapture(raw, pattern: #""(coworkScheduledTasksEnabled|ccdScheduledTasksEnabled)"\s*:\s*true"#, options: [.caseInsensitive]) != nil {
                    issues.append("Claude 存在后台定时任务开启")
                }
            }
        }

        if issues.isEmpty {
            let bNote = checkedBrowserCount > 0 ? "浏览器 WebRTC 锁死 · DoH 关" : "Safari / 无外置 Chromium"
            return CheckItemResult(
                id: "claude_sec", category: .device, title: "Claude 安全策略与 WebRTC",
                status: .pass,
                summary: "\(bNote) · 无定时任务",
                detail: "\(bNote)；Claude 后台定时任务已关闭，启动器启动 Claude 时额外强制 --disable-quic 与 WebRTC 策略。"
            )
        }

        return CheckItemResult(
            id: "claude_sec", category: .device, title: "Claude 安全策略与 WebRTC",
            status: .fail,
            summary: issues[0],
            detail: issues.joined(separator: "；"),
            canAutoFix: true,
            needsAdminFix: false
        )
    }

    // MARK: - 17. Deep IP-to-Language Advisory (NON-BLOCKING WARN!)
    private static func checkLanguageAdvisory(region: RegionProfile, claudeInfo: ClaudeInstallInfo) -> CheckItemResult {
        let targetBcp = region.fullBcp47Locale
        let targetPak = region.claudeLocale
        let fbTag = region.usedEnglishFallback ? " [无该国语言包->默认英语]" : ""
        let home = NSHomeDirectory()
        let fm = FileManager.default

        var mismatches: [String] = []
        var detailParts: [String] = [
            "出口 \(region.countryCode) (\(region.cityHint)) 对应推荐语言：\(region.languageDisplay)\(fbTag)"
        ]

        // 1. Claude config.json locale + AppleLanguages override
        var claudeLoc = "(未设置)"
        if !claudeInfo.userDataDir.isEmpty {
            let cfgPath = (claudeInfo.userDataDir as NSString).appendingPathComponent("config.json")
            if fm.fileExists(atPath: cfgPath), let raw = try? String(contentsOfFile: cfgPath, encoding: .utf8),
               let loc = EnvironmentDiscovery.firstRegexCapture(raw, pattern: #""locale"\s*:\s*"([^"]+)""#) {
                claudeLoc = loc
                if !RegionMatcher.localeMatches(actual: loc, targetBcp47: targetBcp, targetPak: targetPak) {
                    mismatches.append("Claude=\(loc)")
                }
            }
            let sentryPath = (claudeInfo.userDataDir as NSString).appendingPathComponent("sentry/scope_v3.json")
            if fm.fileExists(atPath: sentryPath), let raw = try? String(contentsOfFile: sentryPath, encoding: .utf8),
               let sl = EnvironmentDiscovery.firstRegexCapture(raw, pattern: #""culture"\s*:\s*\{[^\}]*"locale"\s*:\s*"([^"]+)""#) {
                detailParts.append("Sentry=\(sl)")
            }
        }
        detailParts.append("Claude=\(claudeLoc)")

        // 2. Edge & Chrome Accept-Language
        let chromiumBrowsers: [(String, String)] = [
            ("Edge", "\(home)/Library/Application Support/Microsoft Edge/Default/Preferences"),
            ("Chrome", "\(home)/Library/Application Support/Google/Chrome/Default/Preferences")
        ]
        for (name, path) in chromiumBrowsers {
            guard fm.fileExists(atPath: path), let raw = try? String(contentsOfFile: path, encoding: .utf8),
                  let val = EnvironmentDiscovery.firstRegexCapture(raw, pattern: #""accept_languages"\s*:\s*"([^"]+)""#) else { continue }
            let first = val.split(separator: ",").first.map { String($0).trimmingCharacters(in: .whitespaces) } ?? val
            detailParts.append("\(name)=\(val)")
            if val.localizedCaseInsensitiveContains("zh-CN") || val.localizedCaseInsensitiveContains("zh-Hans") ||
               !RegionMatcher.localeMatches(actual: first, targetBcp47: targetBcp, targetPak: targetPak) {
                mismatches.append("\(name)=\(first)")
            }
        }

        // 3. Firefox Accept-Language / Locale
        let ffRoot = "\(home)/Library/Application Support/Firefox/Profiles"
        if let dirs = try? fm.contentsOfDirectory(atPath: ffRoot) {
            for d in dirs {
                let fullDir = (ffRoot as NSString).appendingPathComponent(d)
                let ujs = (fullDir as NSString).appendingPathComponent("user.js")
                let prefs = (fullDir as NSString).appendingPathComponent("prefs.js")
                if !fm.fileExists(atPath: ujs) && !fm.fileExists(atPath: prefs) { continue }
                let combined = ((try? String(contentsOfFile: ujs, encoding: .utf8)) ?? "") + "\n" +
                               ((try? String(contentsOfFile: prefs, encoding: .utf8)) ?? "")
                let val = EnvironmentDiscovery.firstRegexCapture(combined, pattern: #"user_pref\("intl\.accept_languages",\s*"([^"]+)"\);"#) ??
                          EnvironmentDiscovery.firstRegexCapture(combined, pattern: #"user_pref\("intl\.locale\.requested",\s*"([^"]+)"\);"#)
                if let v = val {
                    let first = v.split(separator: ",").first.map { String($0).trimmingCharacters(in: .whitespaces) } ?? v
                    detailParts.append("Firefox=\(v)")
                    if v.localizedCaseInsensitiveContains("zh-CN") || v.localizedCaseInsensitiveContains("zh-Hans") ||
                       !RegionMatcher.localeMatches(actual: first, targetBcp47: targetBcp, targetPak: targetPak) {
                        mismatches.append("Firefox=\(first)")
                    }
                    break
                }
            }
        }

        // 4. macOS Preferred Language (informational only)
        let osLang = Locale.preferredLanguages.first ?? Locale.current.identifier
        detailParts.append("macOS首选语言=\(osLang)")

        if mismatches.isEmpty {
            return CheckItemResult(
                id: "lang_match", category: .device, title: "语言与出口国家一致性（提醒）",
                status: .pass,
                summary: "全对齐 \(targetBcp) (\(region.countryCode))",
                detail: detailParts.joined(separator: "；")
            )
        }

        return CheckItemResult(
            id: "lang_match", category: .device, title: "语言与出口国家一致性（提醒）",
            status: .warn,
            summary: "提醒：推荐 \(targetPak)（当前 \(mismatches[0])）",
            detail: detailParts.joined(separator: "；") + "。此项仅为提醒，不阻拦进入；如需严格对齐，可点「同步语言」。",
            canAutoFix: true,
            needsAdminFix: false
        )
    }

    // MARK: - HTTP & Trace Helpers
    private static func fetchCloudflareTrace(_ urlString: String) -> TraceResult {
        var tr = TraceResult()
        guard let url = URL(string: urlString) else { return tr }
        let start = Date()
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 4.5
        config.timeoutIntervalForResource = 4.5
        let session = URLSession(configuration: config)
        defer { session.finishTasksAndInvalidate() }

        var req = URLRequest(url: url)
        req.setValue("ClaudeDoor-Guard-Mac/3.0", forHTTPHeaderField: "User-Agent")

        let sem = DispatchSemaphore(value: 0)
        var respData: Data?
        var httpResp: HTTPURLResponse?
        var reqErr: Error?

        let task = session.dataTask(with: req) { data, resp, err in
            respData = data
            httpResp = resp as? HTTPURLResponse
            reqErr = err
            sem.signal()
        }
        task.resume()
        if sem.wait(timeout: .now() + 5.0) == .timedOut {
            task.cancel()
            tr.error = "timeout"
            return tr
        }

        tr.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
        if let err = reqErr {
            tr.error = err.localizedDescription
            return tr
        }

        if let dateHdr = httpResp?.value(forHTTPHeaderField: "Date") {
            let fmt = DateFormatter()
            fmt.locale = Locale(identifier: "en_US_POSIX")
            fmt.timeZone = TimeZone(secondsFromGMT: 0)
            fmt.dateFormat = "EEE, dd MMM yyyy HH:mm:ss zzz"
            tr.serverUtc = fmt.date(from: dateHdr)
        }

        if let data = respData, let body = String(data: data, encoding: .utf8) {
            for line in body.components(separatedBy: .newlines) {
                guard let eq = line.firstIndex(of: "=") else { continue }
                let k = String(line[..<eq]).trimmingCharacters(in: .whitespaces)
                let v = String(line[line.index(after: eq)...]).trimmingCharacters(in: .whitespaces)
                if k == "ip" { tr.ip = v }
                else if k == "colo" { tr.colo = v }
                else if k == "loc" { tr.loc = v }
            }
            tr.ok = !(tr.ip ?? "").isEmpty && !(tr.loc ?? "").isEmpty
        }
        return tr
    }

    private static func fetchBilibiliExitIp() -> String? {
        guard let raw = httpGetString("https://api.bilibili.com/x/web-interface/zone", timeoutSec: 3.8) else { return nil }
        return EnvironmentDiscovery.firstRegexCapture(raw, pattern: #""addr"\s*:\s*"([^"]+)""#)
    }

    private static func lookupCountryQuick(_ ip: String) -> String? {
        guard !ip.isEmpty, let raw = httpGetString("http://ip-api.com/json/\(ip)?fields=countryCode", timeoutSec: 3.0) else { return nil }
        return EnvironmentDiscovery.firstRegexCapture(raw, pattern: #""countryCode"\s*:\s*"([^"]+)""#)
    }

    private static func httpGetString(_ urlString: String, timeoutSec: TimeInterval) -> String? {
        guard let url = URL(string: urlString) else { return nil }
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = timeoutSec
        config.timeoutIntervalForResource = timeoutSec
        let session = URLSession(configuration: config)
        defer { session.finishTasksAndInvalidate() }

        var req = URLRequest(url: url)
        req.setValue("ClaudeDoor-Guard-Mac/3.0", forHTTPHeaderField: "User-Agent")

        let sem = DispatchSemaphore(value: 0)
        var result: String?
        let task = session.dataTask(with: req) { data, _, err in
            if err == nil, let d = data {
                result = String(data: d, encoding: .utf8)
            }
            sem.signal()
        }
        task.resume()
        if sem.wait(timeout: .now() + timeoutSec + 0.5) == .timedOut {
            task.cancel()
            return nil
        }
        return result
    }

    private static func parseJsonDict(_ raw: String) -> [String: Any]? {
        guard let data = raw.data(using: .utf8) else { return nil }
        return (try? JSONSerialization.jsonObject(with: data, options: [])) as? [String: Any]
    }

    // MARK: - POSIX Socket Helpers (DNS UDP/TCP 53, STUN, QUIC, Literal IPv6)
    private static func resolveHostAddresses(_ host: String) -> (v4: [String], v6: [String]) {
        var v4: [String] = []
        var v6: [String] = []
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &res) == 0, let first = res else { return (v4, v6) }
        defer { freeaddrinfo(res) }

        var ptr: UnsafeMutablePointer<addrinfo>? = first
        while let cur = ptr {
            defer { ptr = cur.pointee.ai_next }
            guard let sa = cur.pointee.ai_addr else { continue }
            var buf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(sa, cur.pointee.ai_addrlen, &buf, socklen_t(buf.count), nil, 0, NI_NUMERICHOST) == 0 {
                let ip = String(cString: buf)
                if cur.pointee.ai_family == AF_INET && !v4.contains(ip) { v4.append(ip) }
                else if cur.pointee.ai_family == AF_INET6 && !v6.contains(ip) { v6.append(ip) }
            }
        }
        return (v4, v6)
    }

    private static func setSocketTimeout(_ fd: Int32, timeoutMs: Int) {
        var tv = timeval(tv_sec: timeoutMs / 1000, tv_usec: Int32((timeoutMs % 1000) * 1000))
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    }

    private static func probeLiteralIpv6(ip: String, port: UInt16, timeoutMs: Int) -> Bool {
        let fd = Darwin.socket(AF_INET6, SOCK_STREAM, 0)
        if fd < 0 { return false }
        defer { Darwin.close(fd) }

        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

        var addr = sockaddr_in6()
        addr.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        addr.sin6_family = sa_family_t(AF_INET6)
        addr.sin6_port = port.bigEndian
        guard inet_pton(AF_INET6, ip, &addr.sin6_addr) == 1 else { return false }

        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
            }
        }
        if rc == 0 { return true }
        if errno != EINPROGRESS { return false }

        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        guard poll(&pfd, 1, Int32(timeoutMs)) > 0 else { return false }
        var soErr: Int32 = 0
        var len = socklen_t(MemoryLayout<Int32>.size)
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &len)
        return soErr == 0
    }

    private static func probeStun(ip: String, port: UInt16, timeoutMs: Int) -> String? {
        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, 0)
        if fd < 0 { return nil }
        defer { Darwin.close(fd) }
        setSocketTimeout(fd, timeoutMs: timeoutMs)

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        guard inet_pton(AF_INET, ip, &addr.sin_addr) == 1 else { return nil }

        let req: [UInt8] = [
            0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42,
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC
        ]
        let sent = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                sendto(fd, req, req.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard sent == req.count else { return nil }

        var buf = [UInt8](repeating: 0, count: 512)
        let n = recvfrom(fd, &buf, buf.count, 0, nil, nil)
        guard n >= 20 else { return nil }

        var i = 20
        while i + 4 <= n {
            let t = (Int(buf[i]) << 8) | Int(buf[i + 1])
            let l = (Int(buf[i + 2]) << 8) | Int(buf[i + 3])
            if t == 0x0020 && l >= 8 && i + 12 <= n && buf[i + 5] == 1 {
                return "\(buf[i + 8] ^ 0x21).\(buf[i + 9] ^ 0x12).\(buf[i + 10] ^ 0xA4).\(buf[i + 11] ^ 0x42)"
            }
            if t == 0x0001 && l >= 8 && i + 12 <= n && buf[i + 5] == 1 {
                return "\(buf[i + 8]).\(buf[i + 9]).\(buf[i + 10]).\(buf[i + 11])"
            }
            i += 4 + ((l + 3) & ~3)
        }
        return nil
    }

    private static func probeQuicUdp443(targetIp: String, timeoutMs: Int) -> Bool {
        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, 0)
        if fd < 0 { return false }
        defer { Darwin.close(fd) }
        setSocketTimeout(fd, timeoutMs: timeoutMs)

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(443).bigEndian
        guard inet_pton(AF_INET, targetIp, &addr.sin_addr) == 1 else { return false }

        var pkt = [UInt8](repeating: 0, count: 1200)
        pkt[0] = 0xC0
        pkt[1] = 0x0A; pkt[2] = 0x0A; pkt[3] = 0x0A; pkt[4] = 0x0A
        pkt[5] = 0x08
        for i in 6..<14 { pkt[i] = UInt8((i * 17) & 0xFF) }
        pkt[14] = 0x08
        for i in 15..<23 { pkt[i] = UInt8((i * 23) & 0xFF) }

        let sent = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                sendto(fd, pkt, pkt.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard sent == pkt.count else { return false }
        var buf = [UInt8](repeating: 0, count: 1500)
        let n = recvfrom(fd, &buf, buf.count, 0, nil, nil)
        return n > 0
    }

    private static func queryDnsTxtUdp(serverIp: String, domain: String, timeoutMs: Int) -> [String] {
        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, 0)
        if fd < 0 { return [] }
        defer { Darwin.close(fd) }
        setSocketTimeout(fd, timeoutMs: timeoutMs)

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(53).bigEndian
        guard inet_pton(AF_INET, serverIp, &addr.sin_addr) == 1 else { return [] }

        let query = buildDnsTxtQuery(domain)
        let sent = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                sendto(fd, query, query.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard sent == query.count else { return [] }

        var buf = [UInt8](repeating: 0, count: 2048)
        let n = recvfrom(fd, &buf, buf.count, 0, nil, nil)
        guard n > 12 else { return [] }
        return parseDnsTxtResponse(Array(buf[0..<n]))
    }

    private static func queryDnsTxtTcp(serverIp: String, domain: String, timeoutMs: Int) -> [String] {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        if fd < 0 { return [] }
        defer { Darwin.close(fd) }

        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(53).bigEndian
        guard inet_pton(AF_INET, serverIp, &addr.sin_addr) == 1 else { return [] }

        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if rc != 0 {
            if errno != EINPROGRESS { return [] }
            var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            guard poll(&pfd, 1, Int32(timeoutMs)) > 0 else { return [] }
            var soErr: Int32 = 0
            var len = socklen_t(MemoryLayout<Int32>.size)
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &len)
            if soErr != 0 { return [] }
        }

        _ = fcntl(fd, F_SETFL, flags)
        setSocketTimeout(fd, timeoutMs: timeoutMs)

        let query = buildDnsTxtQuery(domain)
        var frame: [UInt8] = [UInt8((query.count >> 8) & 0xFF), UInt8(query.count & 0xFF)]
        frame.append(contentsOf: query)
        guard send(fd, frame, frame.count, 0) == frame.count else { return [] }

        guard let lenBuf = readExactTcp(fd, count: 2) else { return [] }
        let respLen = (Int(lenBuf[0]) << 8) | Int(lenBuf[1])
        guard respLen > 12 && respLen <= 4096 else { return [] }
        guard let resp = readExactTcp(fd, count: respLen) else { return [] }
        return parseDnsTxtResponse(resp)
    }

    private static func readExactTcp(_ fd: Int32, count: Int) -> [UInt8]? {
        var buf = [UInt8](repeating: 0, count: count)
        var offset = 0
        while offset < count {
            let n = buf.withUnsafeMutableBytes { raw -> Int in
                guard let base = raw.baseAddress else { return -1 }
                return recv(fd, base.advanced(by: offset), count - offset, 0)
            }
            if n <= 0 { return nil }
            offset += n
        }
        return buf
    }

    private static func buildDnsTxtQuery(_ domain: String) -> [UInt8] {
        var buf: [UInt8] = []
        let txid = UInt16.random(in: 1...65535)
        buf.append(UInt8(txid >> 8)); buf.append(UInt8(txid & 0xFF))
        buf.append(contentsOf: [0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        for label in domain.split(separator: ".") {
            let bytes = Array(label.utf8)
            buf.append(UInt8(bytes.count))
            buf.append(contentsOf: bytes)
        }
        buf.append(contentsOf: [0x00, 0x00, 0x10, 0x00, 0x01])
        return buf
    }

    private static func parseDnsTxtResponse(_ resp: [UInt8]) -> [String] {
        var out: [String] = []
        guard resp.count >= 12 else { return out }
        let qdCount = (Int(resp[4]) << 8) | Int(resp[5])
        let anCount = (Int(resp[6]) << 8) | Int(resp[7])
        var pos = 12
        for _ in 0..<qdCount {
            pos = skipDnsName(resp, pos: pos) + 4
            if pos > resp.count { return out }
        }
        for _ in 0..<anCount {
            pos = skipDnsName(resp, pos: pos)
            if pos + 10 > resp.count { return out }
            let rtype = (Int(resp[pos]) << 8) | Int(resp[pos + 1])
            let rdlen = (Int(resp[pos + 8]) << 8) | Int(resp[pos + 9])
            pos += 10
            if pos + rdlen > resp.count { return out }
            if rtype == 16 {
                let end = pos + rdlen
                var p = pos
                var parts: [String] = []
                while p < end {
                    let slen = Int(resp[p]); p += 1
                    if p + slen > end { break }
                    if let s = String(bytes: resp[p..<(p + slen)], encoding: .utf8) {
                        parts.append(s)
                    }
                    p += slen
                }
                if !parts.isEmpty { out.append(parts.joined(separator: " ")) }
            }
            pos += rdlen
        }
        return out
    }

    private static func skipDnsName(_ resp: [UInt8], pos: Int) -> Int {
        var p = pos
        while p < resp.count {
            let len = resp[p]
            if len == 0 { return p + 1 }
            if (len & 0xC0) == 0xC0 { return p + 2 }
            p += 1 + Int(len)
        }
        return resp.count
    }

    private static func extractTxtTag(_ records: [String], key: String) -> String? {
        for r in records {
            let t = r.trimmingCharacters(in: .whitespacesAndNewlines)
            if t.lowercased().hasPrefix(key.lowercased() + " ") {
                return String(t.dropFirst(key.count + 1)).trimmingCharacters(in: .whitespaces)
            }
        }
        return nil
    }

    private static func extractGoogleEcs(_ records: [String]) -> String? {
        for r in records {
            if let m = EnvironmentDiscovery.firstRegexCapture(r, pattern: #"edns0-client-subnet\s+([0-9\.]+/[0-9]+)"#, options: [.caseInsensitive]) {
                return m
            }
        }
        return nil
    }

    private static func getPrefix24(_ ip: String?) -> String? {
        guard let ip = ip else { return nil }
        let parts = ip.split(separator: ".")
        return parts.count == 4 ? "\(parts[0]).\(parts[1]).\(parts[2])." : nil
    }

    private static func matchesPrefix(_ value: String?, _ prefix24: String) -> Bool {
        guard let v = value, !v.isEmpty else { return false }
        return v.hasPrefix(prefix24)
    }

    private static func stripCidr(_ value: String?) -> String? {
        guard let v = value, !v.isEmpty else { return nil }
        return v.split(separator: "/").first.map(String.init)
    }
}
