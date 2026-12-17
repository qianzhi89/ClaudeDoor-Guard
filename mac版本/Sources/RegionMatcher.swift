import Foundation

enum RegionMatcher {
    private static let tzAliasCanonical: [String: String] = [
        "Asia/Calcutta": "Asia/Kolkata",
        "Asia/Saigon": "Asia/Ho_Chi_Minh",
        "Asia/Osaka": "Asia/Tokyo",
        "Asia/Tel_Aviv": "Asia/Jerusalem",
        "Europe/Kiev": "Europe/Kyiv",
        "America/Montreal": "America/Toronto",
        "America/Buenos_Aires": "America/Argentina/Buenos_Aires",
        "US/Pacific": "America/Los_Angeles",
        "US/Mountain": "America/Denver",
        "US/Central": "America/Chicago",
        "US/Eastern": "America/New_York",
        "US/Arizona": "America/Phoenix",
        "US/Alaska": "America/Anchorage",
        "US/Hawaii": "Pacific/Honolulu",
        "Etc/UTC": "UTC",
        "GMT": "UTC"
    ]

    static func canonicalTz(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return tzAliasCanonical[trimmed] ?? trimmed
    }

    static func resolve(geo: GeoIpInfo?, fallbackCountry: String?, fallbackColo: String?, claudeBundlePath: String?) -> RegionProfile {
        let ccRaw = (geo?.countryCode?.isEmpty == false ? geo?.countryCode : fallbackCountry) ?? "US"
        let cc = ccRaw.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        let region = (geo?.regionName ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let city = (geo?.cityName ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let ianaRaw = (geo?.ianaTimeZone ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let iana = ianaRaw.isEmpty ? "" : canonicalTz(ianaRaw)
        let colo = (fallbackColo ?? "").trimmingCharacters(in: .whitespacesAndNewlines).uppercased()

        var pak: String?
        var bcp47 = "en-US"
        var accept = "en-US,en"
        var langDisp = "English (en-US)"
        var defaultTz = "UTC"
        var countryAllowedTz: [String] = []

        switch cc {
        case "JP":
            pak = "ja"; bcp47 = "ja-JP"; accept = "ja-JP,ja,en-US,en"; langDisp = "日本語 (ja-JP)"
            defaultTz = "Asia/Tokyo"
        case "US":
            pak = "en-US"; bcp47 = "en-US"; accept = "en-US,en"; langDisp = "English (en-US)"
            defaultTz = resolveUsTimezoneFromColo(colo)
            countryAllowedTz = [
                "America/Los_Angeles", "America/Denver", "America/Phoenix",
                "America/Chicago", "America/New_York", "America/Detroit",
                "America/Indiana/Indianapolis", "America/Anchorage", "Pacific/Honolulu"
            ]
        case "GB", "UK":
            pak = "en-GB"; bcp47 = "en-GB"; accept = "en-GB,en"; langDisp = "English (en-GB)"
            defaultTz = "Europe/London"
        case "KR":
            pak = "ko"; bcp47 = "ko-KR"; accept = "ko-KR,ko,en-US,en"; langDisp = "한국어 (ko-KR)"
            defaultTz = "Asia/Seoul"
        case "SG":
            pak = "en-US"; bcp47 = "en-SG"; accept = "en-SG,en-US,en"; langDisp = "English (en-SG)"
            defaultTz = "Asia/Singapore"
        case "CA":
            if isQuebec(region: region, city: city, colo: colo) {
                pak = "fr"; bcp47 = "fr-CA"; accept = "fr-CA,fr,en-CA,en"; langDisp = "Français (fr-CA)"
            } else {
                pak = "en-US"; bcp47 = "en-CA"; accept = "en-CA,en-US,en"; langDisp = "English (en-CA)"
            }
            defaultTz = (colo == "YVR" || colo == "YYC") ? "America/Vancouver" : "America/Toronto"
            countryAllowedTz = [
                "America/Vancouver", "America/Edmonton", "America/Winnipeg",
                "America/Toronto", "America/Halifax", "America/St_Johns"
            ]
        case "AU":
            pak = "en-GB"; bcp47 = "en-AU"; accept = "en-AU,en-GB,en"; langDisp = "English (en-AU)"
            defaultTz = "Australia/Sydney"
            countryAllowedTz = [
                "Australia/Sydney", "Australia/Melbourne", "Australia/Brisbane",
                "Australia/Adelaide", "Australia/Darwin", "Australia/Perth", "Australia/Hobart"
            ]
        case "NZ":
            pak = "en-GB"; bcp47 = "en-NZ"; accept = "en-NZ,en-GB,en"; langDisp = "English (en-NZ)"
            defaultTz = "Pacific/Auckland"
        case "IE":
            pak = "en-GB"; bcp47 = "en-IE"; accept = "en-IE,en-GB,en"; langDisp = "English (en-IE)"
            defaultTz = "Europe/Dublin"
        case "DE":
            pak = "de"; bcp47 = "de-DE"; accept = "de-DE,de,en-US,en"; langDisp = "Deutsch (de-DE)"
            defaultTz = "Europe/Berlin"
        case "AT":
            pak = "de"; bcp47 = "de-AT"; accept = "de-AT,de,en-US,en"; langDisp = "Deutsch (de-AT)"
            defaultTz = "Europe/Vienna"
        case "CH":
            if isSwissFrench(region: region, city: city, colo: colo) {
                pak = "fr"; bcp47 = "fr-CH"; accept = "fr-CH,fr,de-CH,en"; langDisp = "Français (fr-CH)"
            } else if isSwissItalian(region: region, city: city) {
                pak = "it"; bcp47 = "it-CH"; accept = "it-CH,it,de-CH,en"; langDisp = "Italiano (it-CH)"
            } else {
                pak = "de"; bcp47 = "de-CH"; accept = "de-CH,de,en-US,en"; langDisp = "Deutsch (de-CH)"
            }
            defaultTz = "Europe/Zurich"
        case "FR":
            pak = "fr"; bcp47 = "fr-FR"; accept = "fr-FR,fr,en-US,en"; langDisp = "Français (fr-FR)"
            defaultTz = "Europe/Paris"
        case "NL":
            pak = "nl"; bcp47 = "nl-NL"; accept = "nl-NL,nl,en-US,en"; langDisp = "Nederlands (nl-NL)"
            defaultTz = "Europe/Amsterdam"
        case "BE":
            if isBelgianFrench(region: region, city: city) {
                pak = "fr"; bcp47 = "fr-BE"; accept = "fr-BE,fr,nl-BE,en"; langDisp = "Français (fr-BE)"
            } else {
                pak = "nl"; bcp47 = "nl-BE"; accept = "nl-BE,nl,fr-BE,en"; langDisp = "Nederlands (nl-BE)"
            }
            defaultTz = "Europe/Brussels"
        case "IT":
            pak = "it"; bcp47 = "it-IT"; accept = "it-IT,it,en-US,en"; langDisp = "Italiano (it-IT)"
            defaultTz = "Europe/Rome"
        case "ES":
            pak = "es"; bcp47 = "es-ES"; accept = "es-ES,es,en-US,en"; langDisp = "Español (es-ES)"
            defaultTz = "Europe/Madrid"
        case "PT":
            pak = "pt-PT"; bcp47 = "pt-PT"; accept = "pt-PT,pt,en-US,en"; langDisp = "Português (pt-PT)"
            defaultTz = "Europe/Lisbon"
        case "BR":
            pak = "pt-BR"; bcp47 = "pt-BR"; accept = "pt-BR,pt,en-US,en"; langDisp = "Português (pt-BR)"
            defaultTz = "America/Sao_Paulo"
        case "MX":
            pak = "es-419"; bcp47 = "es-MX"; accept = "es-MX,es,en-US,en"; langDisp = "Español (es-MX)"
            defaultTz = "America/Mexico_City"
        case "AR":
            pak = "es-419"; bcp47 = "es-AR"; accept = "es-AR,es,en-US,en"; langDisp = "Español (es-AR)"
            defaultTz = "America/Argentina/Buenos_Aires"
        case "CL":
            pak = "es-419"; bcp47 = "es-CL"; accept = "es-CL,es,en-US,en"; langDisp = "Español (es-CL)"
            defaultTz = "America/Santiago"
        case "CO":
            pak = "es-419"; bcp47 = "es-CO"; accept = "es-CO,es,en-US,en"; langDisp = "Español (es-CO)"
            defaultTz = "America/Bogota"
        case "SE":
            pak = "sv"; bcp47 = "sv-SE"; accept = "sv-SE,sv,en-US,en"; langDisp = "Svenska (sv-SE)"
            defaultTz = "Europe/Stockholm"
        case "NO":
            pak = "nb"; bcp47 = "nb-NO"; accept = "nb-NO,nb,en-US,en"; langDisp = "Norsk (nb-NO)"
            defaultTz = "Europe/Oslo"
        case "DK":
            pak = "da"; bcp47 = "da-DK"; accept = "da-DK,da,en-US,en"; langDisp = "Dansk (da-DK)"
            defaultTz = "Europe/Copenhagen"
        case "FI":
            pak = "fi"; bcp47 = "fi-FI"; accept = "fi-FI,fi,en-US,en"; langDisp = "Suomi (fi-FI)"
            defaultTz = "Europe/Helsinki"
        case "PL":
            pak = "pl"; bcp47 = "pl-PL"; accept = "pl-PL,pl,en-US,en"; langDisp = "Polski (pl-PL)"
            defaultTz = "Europe/Warsaw"
        case "CZ":
            pak = "cs"; bcp47 = "cs-CZ"; accept = "cs-CZ,cs,en-US,en"; langDisp = "Čeština (cs-CZ)"
            defaultTz = "Europe/Prague"
        case "SK":
            pak = "sk"; bcp47 = "sk-SK"; accept = "sk-SK,sk,en-US,en"; langDisp = "Slovenčina (sk-SK)"
            defaultTz = "Europe/Bratislava"
        case "HU":
            pak = "hu"; bcp47 = "hu-HU"; accept = "hu-HU,hu,en-US,en"; langDisp = "Magyar (hu-HU)"
            defaultTz = "Europe/Budapest"
        case "RO":
            pak = "ro"; bcp47 = "ro-RO"; accept = "ro-RO,ro,en-US,en"; langDisp = "Română (ro-RO)"
            defaultTz = "Europe/Bucharest"
        case "BG":
            pak = "bg"; bcp47 = "bg-BG"; accept = "bg-BG,bg,en-US,en"; langDisp = "Български (bg-BG)"
            defaultTz = "Europe/Sofia"
        case "GR":
            pak = "el"; bcp47 = "el-GR"; accept = "el-GR,el,en-US,en"; langDisp = "Ελληνικά (el-GR)"
            defaultTz = "Europe/Athens"
        case "HR":
            pak = "hr"; bcp47 = "hr-HR"; accept = "hr-HR,hr,en-US,en"; langDisp = "Hrvatski (hr-HR)"
            defaultTz = "Europe/Zagreb"
        case "SI":
            pak = "sl"; bcp47 = "sl-SI"; accept = "sl-SI,sl,en-US,en"; langDisp = "Slovenščina (sl-SI)"
            defaultTz = "Europe/Ljubljana"
        case "RS":
            pak = "sr"; bcp47 = "sr-RS"; accept = "sr-RS,sr,en-US,en"; langDisp = "Српски (sr-RS)"
            defaultTz = "Europe/Belgrade"
        case "UA":
            pak = "uk"; bcp47 = "uk-UA"; accept = "uk-UA,uk,en-US,en"; langDisp = "Українська (uk-UA)"
            defaultTz = "Europe/Kyiv"
        case "EE":
            pak = "et"; bcp47 = "et-EE"; accept = "et-EE,et,en-US,en"; langDisp = "Eesti (et-EE)"
            defaultTz = "Europe/Tallinn"
        case "LV":
            pak = "lv"; bcp47 = "lv-LV"; accept = "lv-LV,lv,en-US,en"; langDisp = "Latviešu (lv-LV)"
            defaultTz = "Europe/Riga"
        case "LT":
            pak = "lt"; bcp47 = "lt-LT"; accept = "lt-LT,lt,en-US,en"; langDisp = "Lietuvių (lt-LT)"
            defaultTz = "Europe/Vilnius"
        case "TR":
            pak = "tr"; bcp47 = "tr-TR"; accept = "tr-TR,tr,en-US,en"; langDisp = "Türkçe (tr-TR)"
            defaultTz = "Europe/Istanbul"
        case "TH":
            pak = "th"; bcp47 = "th-TH"; accept = "th-TH,th,en-US,en"; langDisp = "ไทย (th-TH)"
            defaultTz = "Asia/Bangkok"
        case "VN":
            pak = "vi"; bcp47 = "vi-VN"; accept = "vi-VN,vi,en-US,en"; langDisp = "Tiếng Việt (vi-VN)"
            defaultTz = "Asia/Ho_Chi_Minh"
        case "ID":
            pak = "id"; bcp47 = "id-ID"; accept = "id-ID,id,en-US,en"; langDisp = "Bahasa Indonesia (id-ID)"
            defaultTz = "Asia/Jakarta"
        case "MY":
            pak = "ms"; bcp47 = "ms-MY"; accept = "ms-MY,ms,en-US,en"; langDisp = "Bahasa Melayu (ms-MY)"
            defaultTz = "Asia/Kuala_Lumpur"
        case "PH":
            pak = "fil"; bcp47 = "en-PH"; accept = "en-PH,fil-PH,en-US,en"; langDisp = "English / Filipino (en-PH)"
            defaultTz = "Asia/Manila"
        case "IN":
            pak = "en-US"; bcp47 = "en-IN"; accept = "en-IN,en-US,en"; langDisp = "English (en-IN)"
            defaultTz = "Asia/Kolkata"
        case "IL":
            pak = "he"; bcp47 = "he-IL"; accept = "he-IL,he,en-US,en"; langDisp = "עברית (he-IL)"
            defaultTz = "Asia/Jerusalem"
        case "AE":
            pak = "ar"; bcp47 = "ar-AE"; accept = "en-US,en,ar-AE,ar"; langDisp = "العربية / English (ar-AE)"
            defaultTz = "Asia/Dubai"
        case "SA":
            pak = "ar"; bcp47 = "ar-SA"; accept = "ar-SA,ar,en-US,en"; langDisp = "العربية (ar-SA)"
            defaultTz = "Asia/Riyadh"
        case "ZA":
            pak = "en-GB"; bcp47 = "en-ZA"; accept = "en-ZA,en-GB,en"; langDisp = "English (en-ZA)"
            defaultTz = "Africa/Johannesburg"
        case "TW":
            pak = nil
            defaultTz = "Asia/Taipei"
        default:
            pak = nil
        }

        // Verify actual Claude.app locale pack on disk; fallback to en-US if unsupported
        var usedFallback = false
        let finalPak: String
        if let p = pak, hasClaudeLocalePack(bundlePath: claudeBundlePath, locale: p) {
            finalPak = p
        } else {
            finalPak = "en-US"
            bcp47 = "en-US"
            accept = "en-US,en"
            langDisp = "English (en-US · 默认回退)"
            usedFallback = true
        }

        // macOS natively supports IANA timezones! Prefer exact GeoIP IANA timezone if valid on macOS.
        let validGeoTz: String? = (!iana.isEmpty && TimeZone(identifier: iana) != nil) ? iana : nil
        let targetTz = validGeoTz ?? defaultTz

        var allowed: [String] = []
        if let exact = validGeoTz {
            allowed = [exact]
        } else if !countryAllowedTz.isEmpty {
            allowed = countryAllowedTz
        } else {
            allowed = [targetTz]
        }

        return RegionProfile(
            countryCode: cc,
            cityHint: city.isEmpty ? colo : city,
            ianaTimeZone: targetTz,
            allowedIanaTimeZones: allowed,
            claudeLocale: finalPak,
            fullBcp47Locale: bcp47,
            acceptLanguages: accept,
            languageDisplay: langDisp,
            usedEnglishFallback: usedFallback
        )
    }

    static func localeMatches(actual: String, targetBcp47: String, targetPak: String) -> Bool {
        let trimmed = actual.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { return false }
        if trimmed.lowercased().hasPrefix("zh") { return false }
        if trimmed.caseInsensitiveCompare(targetBcp47) == .orderedSame { return true }
        if trimmed.caseInsensitiveCompare(targetPak) == .orderedSame { return true }
        let aBase = trimmed.replacingOccurrences(of: "_", with: "-").split(separator: "-").first.map(String.init) ?? ""
        let tBase = targetBcp47.replacingOccurrences(of: "_", with: "-").split(separator: "-").first.map(String.init) ?? "en"
        return !aBase.isEmpty && aBase.caseInsensitiveCompare(tBase) == .orderedSame
    }

    static func timezoneMatches(currentId: String, allowed: [String]) -> Bool {
        let curCanon = canonicalTz(currentId)
        for item in allowed {
            let itemCanon = canonicalTz(item)
            if curCanon.caseInsensitiveCompare(itemCanon) == .orderedSame {
                return true
            }
            // Also accept exact same UTC offset + DST rule in same region (e.g. America/Detroit vs America/New_York)
            if let t1 = TimeZone(identifier: curCanon), let t2 = TimeZone(identifier: itemCanon) {
                let prefix1 = curCanon.split(separator: "/").first ?? ""
                let prefix2 = itemCanon.split(separator: "/").first ?? ""
                if prefix1 == prefix2 &&
                    t1.secondsFromGMT() == t2.secondsFromGMT() &&
                    t1.isDaylightSavingTime() == t2.isDaylightSavingTime() &&
                    t1.nextDaylightSavingTimeTransition == t2.nextDaylightSavingTimeTransition {
                    return true
                }
            }
        }
        return false
    }

    private static func hasClaudeLocalePack(bundlePath: String?, locale: String) -> Bool {
        guard let root = bundlePath, !root.isEmpty else { return true }
        let fm = FileManager.default
        if !fm.fileExists(atPath: root) { return true }

        let electronRes = (root as NSString).appendingPathComponent("Contents/Frameworks/Electron Framework.framework/Versions/A/Resources")
        let appRes = (root as NSString).appendingPathComponent("Contents/Resources")
        let candidateDirs = [electronRes, appRes]

        let variants = [
            locale,
            locale.replacingOccurrences(of: "-", with: "_"),
            locale.split(separator: "-").first.map(String.init) ?? locale
        ]

        var foundAnyLocaleDir = false
        for dir in candidateDirs {
            guard let items = try? fm.contentsOfDirectory(atPath: dir) else { continue }
            let lprojs = items.filter { $0.hasSuffix(".lproj") }
            if !lprojs.isEmpty {
                foundAnyLocaleDir = true
                for v in variants {
                    if lprojs.contains(where: { $0.caseInsensitiveCompare(v + ".lproj") == .orderedSame }) {
                        return true
                    }
                }
            }
            let pakDir = (dir as NSString).appendingPathComponent("locales")
            if let paks = try? fm.contentsOfDirectory(atPath: pakDir), !paks.isEmpty {
                foundAnyLocaleDir = true
                for v in variants {
                    if paks.contains(where: { $0.caseInsensitiveCompare(v + ".pak") == .orderedSame }) {
                        return true
                    }
                }
            }
        }
        return !foundAnyLocaleDir
    }

    private static func isQuebec(region: String, city: String, colo: String) -> Bool {
        colo == "YUL" ||
        region.localizedCaseInsensitiveContains("Quebec") ||
        city.localizedCaseInsensitiveContains("Montreal") ||
        city.localizedCaseInsensitiveContains("Quebec")
    }

    private static func isSwissFrench(region: String, city: String, colo: String) -> Bool {
        colo == "GVA" ||
        region.localizedCaseInsensitiveContains("Geneva") ||
        region.localizedCaseInsensitiveContains("Vaud") ||
        city.localizedCaseInsensitiveContains("Geneva") ||
        city.localizedCaseInsensitiveContains("Lausanne")
    }

    private static func isSwissItalian(region: String, city: String) -> Bool {
        region.localizedCaseInsensitiveContains("Ticino") ||
        city.localizedCaseInsensitiveContains("Lugano")
    }

    private static func isBelgianFrench(region: String, city: String) -> Bool {
        region.localizedCaseInsensitiveContains("Wallonia") ||
        city.localizedCaseInsensitiveContains("Liege") ||
        city.localizedCaseInsensitiveContains("Charleroi")
    }

    private static func resolveUsTimezoneFromColo(_ colo: String) -> String {
        switch colo {
        case "LAX", "SJC", "SEA", "PDX", "SMF", "SAN", "LAS": return "America/Los_Angeles"
        case "PHX": return "America/Phoenix"
        case "DEN", "SLC", "ABQ": return "America/Denver"
        case "ORD", "DFW", "IAH", "MSP", "MCI", "STL", "AUS": return "America/Chicago"
        case "HNL": return "Pacific/Honolulu"
        case "ANC": return "America/Anchorage"
        default: return "America/New_York"
        }
    }
}
