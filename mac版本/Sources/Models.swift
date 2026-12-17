import Foundation

enum CheckStatus: String {
    case pending
    case running
    case pass
    case warn
    case fail
}

enum CheckCategory {
    case network
    case device
}

struct CheckItemResult {
    let id: String
    let category: CheckCategory
    let title: String
    var status: CheckStatus
    var summary: String
    var detail: String
    var canAutoFix: Bool = false
    var needsAdminFix: Bool = false
}

struct PhysicalNicInfo {
    let serviceName: String   // e.g. "Wi-Fi", "USB 10/100/1000 LAN"
    let bsdName: String       // e.g. "en0", "en5"
    let ipv4: String?
    let globalIpv6s: [String]
    let isUp: Bool
}

struct ProxyKernelInfo {
    var detected: Bool = false
    var kernelName: String = ""
    var clientName: String = ""
    var processName: String = ""
    var tunActive: Bool = false
    var tunAdapterName: String = ""
    var tunAdapterIp: String = ""
    var tunDnsServer: String = ""
    var systemProxyEnabled: Bool = false
    var systemProxyServer: String = ""
    var configPath: String = ""
    var configIssues: [String] = []
}

struct ClaudeInstallInfo {
    var installed: Bool = false
    var version: String = ""
    var appBundlePath: String = ""
    var executablePath: String = ""
    var userDataDir: String = ""
}

struct GeoIpInfo {
    var ip: String?
    var countryCode: String?
    var countryName: String?
    var regionName: String?
    var cityName: String?
    var ianaTimeZone: String?
    var isp: String?
    var org: String?
    var asn: String?
    var isHosting: Bool?
    var isProxy: Bool?
    var isMobile: Bool?
    var isBlacklisted: Bool?
}

struct RegionProfile {
    let countryCode: String
    let cityHint: String
    let ianaTimeZone: String
    let allowedIanaTimeZones: [String]
    let claudeLocale: String
    let fullBcp47Locale: String
    let acceptLanguages: String
    let languageDisplay: String
    let usedEnglishFallback: Bool
}

struct ScanReport {
    var items: [CheckItemResult] = []
    var proxyInfo: ProxyKernelInfo = ProxyKernelInfo()
    var claudeInfo: ClaudeInstallInfo = ClaudeInstallInfo()
    var physicalNics: [PhysicalNicInfo] = []
    var geoInfo: GeoIpInfo = GeoIpInfo()
    var targetRegion: RegionProfile?
    var exitIp: String?
    var exitCountry: String?
    var exitColo: String?
    var claudeLatencyMs: Int = 0
    var apiLatencyMs: Int = 0
    var serverUtc: Date?
    var checkedAt: Date = Date()

    var passCount: Int { items.filter { $0.status == .pass }.count }
    var warnCount: Int { items.filter { $0.status == .warn }.count }
    var failCount: Int { items.filter { $0.status == .fail }.count }
    var canEnter: Bool { !items.isEmpty && failCount == 0 }

    var hasLanguageWarn: Bool {
        items.contains { $0.id == "lang_match" && $0.status == .warn && $0.canAutoFix }
    }

    var autoFixableFailCount: Int {
        items.filter { $0.status == .fail && $0.canAutoFix }.count
    }

    var anyFailNeedsAdmin: Bool {
        items.contains { $0.status == .fail && $0.canAutoFix && $0.needsAdminFix }
    }
}

struct FixOutcome {
    var executed: Bool = false
    var userCancelledAuth: Bool = false
    var message: String = ""
}
