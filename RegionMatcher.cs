using System;
using System.Collections.Generic;
using System.IO;

namespace ClaudeDoor
{
    public sealed class GeoIpInfo
    {
        public string Ip { get; set; }
        public string CountryCode { get; set; }
        public string CountryName { get; set; }
        public string RegionName { get; set; }
        public string CityName { get; set; }
        public string IanaTimeZone { get; set; }
        public string Isp { get; set; }
        public string Org { get; set; }
        public string Asn { get; set; }
        public bool? IsHosting { get; set; }
        public bool? IsProxy { get; set; }
        public bool? IsMobile { get; set; }
        public bool? IsBlacklisted { get; set; }
        public string BlacklistSummary { get; set; }
    }

    public sealed class RegionProfile
    {
        public string CountryCode { get; set; }
        public string CityHint { get; set; }
        public string IanaTimeZone { get; set; }
        public string WindowsTimeZoneId { get; set; }
        public string[] AllowedWindowsTimeZones { get; set; }
        public string ClaudePakLocale { get; set; }
        public string FullBcp47Locale { get; set; }
        public string AcceptLanguages { get; set; }
        public string LanguageDisplay { get; set; }
        public bool UsedEnglishFallback { get; set; }
    }

    public static class RegionMatcher
    {
        private static readonly Dictionary<string, string> IanaToWindowsTz = BuildIanaMap();

        public static RegionProfile Resolve(GeoIpInfo geo, string fallbackCountry, string fallbackColo, string claudeInstallRoot)
        {
            string cc = (geo != null && !string.IsNullOrEmpty(geo.CountryCode))
                ? geo.CountryCode.Trim().ToUpperInvariant()
                : (string.IsNullOrEmpty(fallbackCountry) ? "US" : fallbackCountry.Trim().ToUpperInvariant());
            string region = (geo != null && !string.IsNullOrEmpty(geo.RegionName)) ? geo.RegionName.Trim() : "";
            string city = (geo != null && !string.IsNullOrEmpty(geo.CityName)) ? geo.CityName.Trim() : "";
            string iana = (geo != null && !string.IsNullOrEmpty(geo.IanaTimeZone)) ? geo.IanaTimeZone.Trim() : "";
            string colo = string.IsNullOrEmpty(fallbackColo) ? "" : fallbackColo.Trim().ToUpperInvariant();

            string pak = null;
            string bcp47 = null;
            string accept = null;
            string langDisp = null;
            string defaultTz = null;
            string[] countryAllowedTz = null;

            switch (cc)
            {
                case "JP":
                    pak = "ja"; bcp47 = "ja-JP"; accept = "ja-JP,ja,en-US,en"; langDisp = "日本語 (ja-JP)";
                    defaultTz = "Tokyo Standard Time";
                    break;
                case "US":
                    pak = "en-US"; bcp47 = "en-US"; accept = "en-US,en"; langDisp = "English (en-US)";
                    defaultTz = ResolveUsTimezoneFromColo(colo);
                    countryAllowedTz = new string[] {
                        "Pacific Standard Time", "Mountain Standard Time", "US Mountain Standard Time",
                        "Central Standard Time", "Eastern Standard Time", "Alaskan Standard Time", "Hawaiian Standard Time"
                    };
                    break;
                case "GB":
                case "UK":
                    pak = "en-GB"; bcp47 = "en-GB"; accept = "en-GB,en"; langDisp = "English (en-GB)";
                    defaultTz = "GMT Standard Time";
                    break;
                case "KR":
                    pak = "ko"; bcp47 = "ko-KR"; accept = "ko-KR,ko,en-US,en"; langDisp = "한국어 (ko-KR)";
                    defaultTz = "Korea Standard Time";
                    break;
                case "SG":
                    pak = "en-US"; bcp47 = "en-SG"; accept = "en-SG,en-US,en"; langDisp = "English (en-SG)";
                    defaultTz = "Singapore Standard Time";
                    break;
                case "CA":
                    if (IsQuebec(region, city, colo))
                    {
                        pak = "fr"; bcp47 = "fr-CA"; accept = "fr-CA,fr,en-CA,en"; langDisp = "Français (fr-CA)";
                    }
                    else
                    {
                        pak = "en-US"; bcp47 = "en-CA"; accept = "en-CA,en-US,en"; langDisp = "English (en-CA)";
                    }
                    defaultTz = (colo == "YVR" || colo == "YYC") ? "Pacific Standard Time" : "Eastern Standard Time";
                    countryAllowedTz = new string[] {
                        "Pacific Standard Time", "Mountain Standard Time", "Central Standard Time",
                        "Eastern Standard Time", "Atlantic Standard Time", "Newfoundland Standard Time"
                    };
                    break;
                case "AU":
                    pak = "en-GB"; bcp47 = "en-AU"; accept = "en-AU,en-GB,en"; langDisp = "English (en-AU)";
                    defaultTz = "AUS Eastern Standard Time";
                    countryAllowedTz = new string[] {
                        "AUS Eastern Standard Time", "E. Australia Standard Time", "Cen. Australia Standard Time",
                        "AUS Central Standard Time", "W. Australia Standard Time", "Tasmania Standard Time"
                    };
                    break;
                case "NZ":
                    pak = "en-GB"; bcp47 = "en-NZ"; accept = "en-NZ,en-GB,en"; langDisp = "English (en-NZ)";
                    defaultTz = "New Zealand Standard Time";
                    break;
                case "IE":
                    pak = "en-GB"; bcp47 = "en-IE"; accept = "en-IE,en-GB,en"; langDisp = "English (en-IE)";
                    defaultTz = "GMT Standard Time";
                    break;
                case "DE":
                    pak = "de"; bcp47 = "de-DE"; accept = "de-DE,de,en-US,en"; langDisp = "Deutsch (de-DE)";
                    defaultTz = "W. Europe Standard Time";
                    break;
                case "AT":
                    pak = "de"; bcp47 = "de-AT"; accept = "de-AT,de,en-US,en"; langDisp = "Deutsch (de-AT)";
                    defaultTz = "W. Europe Standard Time";
                    break;
                case "CH":
                    if (IsSwissFrench(region, city, colo))
                    {
                        pak = "fr"; bcp47 = "fr-CH"; accept = "fr-CH,fr,de-CH,en"; langDisp = "Français (fr-CH)";
                    }
                    else if (IsSwissItalian(region, city))
                    {
                        pak = "it"; bcp47 = "it-CH"; accept = "it-CH,it,de-CH,en"; langDisp = "Italiano (it-CH)";
                    }
                    else
                    {
                        pak = "de"; bcp47 = "de-CH"; accept = "de-CH,de,en-US,en"; langDisp = "Deutsch (de-CH)";
                    }
                    defaultTz = "W. Europe Standard Time";
                    break;
                case "FR":
                    pak = "fr"; bcp47 = "fr-FR"; accept = "fr-FR,fr,en-US,en"; langDisp = "Français (fr-FR)";
                    defaultTz = "Romance Standard Time";
                    break;
                case "NL":
                    pak = "nl"; bcp47 = "nl-NL"; accept = "nl-NL,nl,en-US,en"; langDisp = "Nederlands (nl-NL)";
                    defaultTz = "W. Europe Standard Time";
                    break;
                case "BE":
                    if (IsBelgianFrench(region, city))
                    {
                        pak = "fr"; bcp47 = "fr-BE"; accept = "fr-BE,fr,nl-BE,en"; langDisp = "Français (fr-BE)";
                    }
                    else
                    {
                        pak = "nl"; bcp47 = "nl-BE"; accept = "nl-BE,nl,fr-BE,en"; langDisp = "Nederlands (nl-BE)";
                    }
                    defaultTz = "Romance Standard Time";
                    break;
                case "IT":
                    pak = "it"; bcp47 = "it-IT"; accept = "it-IT,it,en-US,en"; langDisp = "Italiano (it-IT)";
                    defaultTz = "W. Europe Standard Time";
                    break;
                case "ES":
                    pak = "es"; bcp47 = "es-ES"; accept = "es-ES,es,en-US,en"; langDisp = "Español (es-ES)";
                    defaultTz = "Romance Standard Time";
                    break;
                case "PT":
                    pak = "pt-PT"; bcp47 = "pt-PT"; accept = "pt-PT,pt,en-US,en"; langDisp = "Português (pt-PT)";
                    defaultTz = "GMT Standard Time";
                    break;
                case "BR":
                    pak = "pt-BR"; bcp47 = "pt-BR"; accept = "pt-BR,pt,en-US,en"; langDisp = "Português (pt-BR)";
                    defaultTz = "E. South America Standard Time";
                    break;
                case "MX":
                    pak = "es-419"; bcp47 = "es-MX"; accept = "es-MX,es,en-US,en"; langDisp = "Español (es-MX)";
                    defaultTz = "Central Standard Time (Mexico)";
                    break;
                case "AR":
                    pak = "es-419"; bcp47 = "es-AR"; accept = "es-AR,es,en-US,en"; langDisp = "Español (es-AR)";
                    defaultTz = "Argentina Standard Time";
                    break;
                case "CL":
                    pak = "es-419"; bcp47 = "es-CL"; accept = "es-CL,es,en-US,en"; langDisp = "Español (es-CL)";
                    defaultTz = "Pacific SA Standard Time";
                    break;
                case "CO":
                    pak = "es-419"; bcp47 = "es-CO"; accept = "es-CO,es,en-US,en"; langDisp = "Español (es-CO)";
                    defaultTz = "SA Pacific Standard Time";
                    break;
                case "SE":
                    pak = "sv"; bcp47 = "sv-SE"; accept = "sv-SE,sv,en-US,en"; langDisp = "Svenska (sv-SE)";
                    defaultTz = "W. Europe Standard Time";
                    break;
                case "NO":
                    pak = "nb"; bcp47 = "nb-NO"; accept = "nb-NO,nb,en-US,en"; langDisp = "Norsk (nb-NO)";
                    defaultTz = "W. Europe Standard Time";
                    break;
                case "DK":
                    pak = "da"; bcp47 = "da-DK"; accept = "da-DK,da,en-US,en"; langDisp = "Dansk (da-DK)";
                    defaultTz = "Romance Standard Time";
                    break;
                case "FI":
                    pak = "fi"; bcp47 = "fi-FI"; accept = "fi-FI,fi,en-US,en"; langDisp = "Suomi (fi-FI)";
                    defaultTz = "FLE Standard Time";
                    break;
                case "PL":
                    pak = "pl"; bcp47 = "pl-PL"; accept = "pl-PL,pl,en-US,en"; langDisp = "Polski (pl-PL)";
                    defaultTz = "Central European Standard Time";
                    break;
                case "CZ":
                    pak = "cs"; bcp47 = "cs-CZ"; accept = "cs-CZ,cs,en-US,en"; langDisp = "Čeština (cs-CZ)";
                    defaultTz = "Central Europe Standard Time";
                    break;
                case "SK":
                    pak = "sk"; bcp47 = "sk-SK"; accept = "sk-SK,sk,en-US,en"; langDisp = "Slovenčina (sk-SK)";
                    defaultTz = "Central Europe Standard Time";
                    break;
                case "HU":
                    pak = "hu"; bcp47 = "hu-HU"; accept = "hu-HU,hu,en-US,en"; langDisp = "Magyar (hu-HU)";
                    defaultTz = "Central Europe Standard Time";
                    break;
                case "RO":
                    pak = "ro"; bcp47 = "ro-RO"; accept = "ro-RO,ro,en-US,en"; langDisp = "Română (ro-RO)";
                    defaultTz = "GTB Standard Time";
                    break;
                case "BG":
                    pak = "bg"; bcp47 = "bg-BG"; accept = "bg-BG,bg,en-US,en"; langDisp = "Български (bg-BG)";
                    defaultTz = "FLE Standard Time";
                    break;
                case "GR":
                    pak = "el"; bcp47 = "el-GR"; accept = "el-GR,el,en-US,en"; langDisp = "Ελληνικά (el-GR)";
                    defaultTz = "GTB Standard Time";
                    break;
                case "HR":
                    pak = "hr"; bcp47 = "hr-HR"; accept = "hr-HR,hr,en-US,en"; langDisp = "Hrvatski (hr-HR)";
                    defaultTz = "Central European Standard Time";
                    break;
                case "SI":
                    pak = "sl"; bcp47 = "sl-SI"; accept = "sl-SI,sl,en-US,en"; langDisp = "Slovenščina (sl-SI)";
                    defaultTz = "Central Europe Standard Time";
                    break;
                case "RS":
                    pak = "sr"; bcp47 = "sr-RS"; accept = "sr-RS,sr,en-US,en"; langDisp = "Српски (sr-RS)";
                    defaultTz = "Central Europe Standard Time";
                    break;
                case "UA":
                    pak = "uk"; bcp47 = "uk-UA"; accept = "uk-UA,uk,en-US,en"; langDisp = "Українська (uk-UA)";
                    defaultTz = "FLE Standard Time";
                    break;
                case "EE":
                    pak = "et"; bcp47 = "et-EE"; accept = "et-EE,et,en-US,en"; langDisp = "Eesti (et-EE)";
                    defaultTz = "FLE Standard Time";
                    break;
                case "LV":
                    pak = "lv"; bcp47 = "lv-LV"; accept = "lv-LV,lv,en-US,en"; langDisp = "Latviešu (lv-LV)";
                    defaultTz = "FLE Standard Time";
                    break;
                case "LT":
                    pak = "lt"; bcp47 = "lt-LT"; accept = "lt-LT,lt,en-US,en"; langDisp = "Lietuvių (lt-LT)";
                    defaultTz = "FLE Standard Time";
                    break;
                case "TR":
                    pak = "tr"; bcp47 = "tr-TR"; accept = "tr-TR,tr,en-US,en"; langDisp = "Türkçe (tr-TR)";
                    defaultTz = "Turkey Standard Time";
                    break;
                case "TH":
                    pak = "th"; bcp47 = "th-TH"; accept = "th-TH,th,en-US,en"; langDisp = "ไทย (th-TH)";
                    defaultTz = "SE Asia Standard Time";
                    break;
                case "VN":
                    pak = "vi"; bcp47 = "vi-VN"; accept = "vi-VN,vi,en-US,en"; langDisp = "Tiếng Việt (vi-VN)";
                    defaultTz = "SE Asia Standard Time";
                    break;
                case "ID":
                    pak = "id"; bcp47 = "id-ID"; accept = "id-ID,id,en-US,en"; langDisp = "Bahasa Indonesia (id-ID)";
                    defaultTz = "SE Asia Standard Time";
                    break;
                case "MY":
                    pak = "ms"; bcp47 = "ms-MY"; accept = "ms-MY,ms,en-US,en"; langDisp = "Bahasa Melayu (ms-MY)";
                    defaultTz = "Singapore Standard Time";
                    break;
                case "PH":
                    pak = "fil"; bcp47 = "en-PH"; accept = "en-PH,fil-PH,en-US,en"; langDisp = "English / Filipino (en-PH)";
                    defaultTz = "Singapore Standard Time";
                    break;
                case "IN":
                    pak = "en-US"; bcp47 = "en-IN"; accept = "en-IN,en-US,en"; langDisp = "English (en-IN)";
                    defaultTz = "India Standard Time";
                    break;
                case "IL":
                    pak = "he"; bcp47 = "he-IL"; accept = "he-IL,he,en-US,en"; langDisp = "עברית (he-IL)";
                    defaultTz = "Israel Standard Time";
                    break;
                case "AE":
                    pak = "ar"; bcp47 = "ar-AE"; accept = "en-US,en,ar-AE,ar"; langDisp = "العربية / English (ar-AE)";
                    defaultTz = "Arabian Standard Time";
                    break;
                case "SA":
                    pak = "ar"; bcp47 = "ar-SA"; accept = "ar-SA,ar,en-US,en"; langDisp = "العربية (ar-SA)";
                    defaultTz = "Arab Standard Time";
                    break;
                case "ZA":
                    pak = "en-GB"; bcp47 = "en-ZA"; accept = "en-ZA,en-GB,en"; langDisp = "English (en-ZA)";
                    defaultTz = "South Africa Standard Time";
                    break;
                case "TW":
                    // Avoid Chinese-script locale by default; fallback to clean en-US while keeping exact Taipei TZ.
                    pak = null;
                    defaultTz = "Taipei Standard Time";
                    break;
                default:
                    pak = null;
                    break;
            }

            // Verify actual Claude .pak support on disk; if missing or unsupported, fall back to English (en-US).
            bool usedFallback = false;
            if (string.IsNullOrEmpty(pak) || !HasClaudeLocalePack(claudeInstallRoot, pak))
            {
                pak = "en-US";
                bcp47 = "en-US";
                accept = "en-US,en";
                langDisp = "English (en-US · 默认回退)";
                usedFallback = true;
            }

            // Prefer exact city-level IANA timezone from GeoIP over country-level fallback!
            string exactWinTz = null;
            if (!string.IsNullOrEmpty(iana) && IanaToWindowsTz.ContainsKey(iana))
                exactWinTz = IanaToWindowsTz[iana];

            string finalTz = !string.IsNullOrEmpty(exactWinTz) ? exactWinTz : defaultTz;
            var allowedList = new List<string>();
            if (!string.IsNullOrEmpty(exactWinTz))
            {
                // When we know the exact city timezone, require that exact timezone (strict city-level accuracy!).
                allowedList.Add(exactWinTz);
            }
            else if (countryAllowedTz != null && countryAllowedTz.Length > 0)
            {
                allowedList.AddRange(countryAllowedTz);
            }
            else if (!string.IsNullOrEmpty(finalTz))
            {
                allowedList.Add(finalTz);
            }

            return new RegionProfile
            {
                CountryCode = cc,
                CityHint = !string.IsNullOrEmpty(city) ? city : colo,
                IanaTimeZone = iana,
                WindowsTimeZoneId = finalTz,
                AllowedWindowsTimeZones = allowedList.ToArray(),
                ClaudePakLocale = pak,
                FullBcp47Locale = bcp47,
                AcceptLanguages = accept,
                LanguageDisplay = langDisp,
                UsedEnglishFallback = usedFallback
            };
        }

        public static bool LocaleMatches(string actual, string targetBcp47, string targetPak)
        {
            if (string.IsNullOrEmpty(actual)) return false;
            if (actual.StartsWith("zh", StringComparison.OrdinalIgnoreCase)) return false;
            if (!string.IsNullOrEmpty(targetBcp47) && string.Equals(actual, targetBcp47, StringComparison.OrdinalIgnoreCase))
                return true;
            if (!string.IsNullOrEmpty(targetPak) && string.Equals(actual, targetPak, StringComparison.OrdinalIgnoreCase))
                return true;
            string aBase = actual.Split('-', '_')[0];
            string tBase = (!string.IsNullOrEmpty(targetBcp47) ? targetBcp47 : (targetPak ?? "en")).Split('-', '_')[0];
            return string.Equals(aBase, tBase, StringComparison.OrdinalIgnoreCase);
        }

        private static bool HasClaudeLocalePack(string claudeRoot, string pak)
        {
            if (string.IsNullOrEmpty(pak)) return false;
            if (string.IsNullOrEmpty(claudeRoot) || !Directory.Exists(claudeRoot)) return true;

            bool hasAnyLocalesDir = false;
            var localeDirs = new List<string>
            {
                Path.Combine(claudeRoot, @"app\locales"),
                Path.Combine(claudeRoot, "locales")
            };
            // Also support Squirrel standalone installs (%LOCALAPPDATA%\AnthropicClaude\app-x.y.z\locales)
            try
            {
                string[] appDirs = Directory.GetDirectories(claudeRoot, "app-*");
                Array.Sort(appDirs, StringComparer.OrdinalIgnoreCase);
                for (int i = appDirs.Length - 1; i >= 0; i--)
                    localeDirs.Add(Path.Combine(appDirs[i], "locales"));
            }
            catch { }

            foreach (string ld in localeDirs)
            {
                if (!Directory.Exists(ld)) continue;
                hasAnyLocalesDir = true;
                if (File.Exists(Path.Combine(ld, pak + ".pak")))
                    return true;
            }
            // If no locales directory exists (custom build), don't falsely reject.
            return !hasAnyLocalesDir;
        }

        private static bool IsQuebec(string region, string city, string colo)
        {
            return colo == "YUL" ||
                   region.IndexOf("Quebec", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   city.IndexOf("Montreal", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   city.IndexOf("Quebec", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static bool IsSwissFrench(string region, string city, string colo)
        {
            return colo == "GVA" ||
                   region.IndexOf("Geneva", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   region.IndexOf("Vaud", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   city.IndexOf("Geneva", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   city.IndexOf("Lausanne", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static bool IsSwissItalian(string region, string city)
        {
            return region.IndexOf("Ticino", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   city.IndexOf("Lugano", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static bool IsBelgianFrench(string region, string city)
        {
            return region.IndexOf("Wallonia", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   city.IndexOf("Liege", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   city.IndexOf("Charleroi", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static string ResolveUsTimezoneFromColo(string colo)
        {
            if (colo == "LAX" || colo == "SJC" || colo == "SEA" || colo == "PDX" || colo == "SMF" || colo == "SAN" || colo == "LAS")
                return "Pacific Standard Time";
            if (colo == "PHX") return "US Mountain Standard Time";
            if (colo == "DEN" || colo == "SLC" || colo == "ABQ") return "Mountain Standard Time";
            if (colo == "ORD" || colo == "DFW" || colo == "IAH" || colo == "MSP" || colo == "MCI" || colo == "STL" || colo == "AUS")
                return "Central Standard Time";
            if (colo == "HNL") return "Hawaiian Standard Time";
            if (colo == "ANC") return "Alaskan Standard Time";
            return "Eastern Standard Time";
        }

        private static Dictionary<string, string> BuildIanaMap()
        {
            var m = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            // Asia-Pacific
            m["Asia/Tokyo"] = "Tokyo Standard Time";
            m["Asia/Osaka"] = "Tokyo Standard Time";
            m["Asia/Seoul"] = "Korea Standard Time";
            m["Asia/Singapore"] = "Singapore Standard Time";
            m["Asia/Taipei"] = "Taipei Standard Time";
            m["Asia/Bangkok"] = "SE Asia Standard Time";
            m["Asia/Ho_Chi_Minh"] = "SE Asia Standard Time";
            m["Asia/Saigon"] = "SE Asia Standard Time";
            m["Asia/Jakarta"] = "SE Asia Standard Time";
            m["Asia/Kuala_Lumpur"] = "Singapore Standard Time";
            m["Asia/Manila"] = "Singapore Standard Time";
            m["Asia/Kolkata"] = "India Standard Time";
            m["Asia/Calcutta"] = "India Standard Time";
            m["Asia/Dhaka"] = "Bangladesh Standard Time";
            m["Asia/Karachi"] = "Pakistan Standard Time";
            m["Asia/Dubai"] = "Arabian Standard Time";
            m["Asia/Riyadh"] = "Arab Standard Time";
            m["Asia/Jerusalem"] = "Israel Standard Time";
            m["Asia/Tel_Aviv"] = "Israel Standard Time";
            m["Asia/Hong_Kong"] = "China Standard Time";
            m["Asia/Shanghai"] = "China Standard Time";
            m["Asia/Macau"] = "China Standard Time";
            m["Australia/Sydney"] = "AUS Eastern Standard Time";
            m["Australia/Melbourne"] = "AUS Eastern Standard Time";
            m["Australia/Brisbane"] = "E. Australia Standard Time";
            m["Australia/Adelaide"] = "Cen. Australia Standard Time";
            m["Australia/Darwin"] = "AUS Central Standard Time";
            m["Australia/Perth"] = "W. Australia Standard Time";
            m["Australia/Hobart"] = "Tasmania Standard Time";
            m["Pacific/Auckland"] = "New Zealand Standard Time";
            m["Pacific/Honolulu"] = "Hawaiian Standard Time";
            m["Pacific/Guam"] = "West Pacific Standard Time";
            // Americas
            m["America/Los_Angeles"] = "Pacific Standard Time";
            m["US/Pacific"] = "Pacific Standard Time";
            m["America/Vancouver"] = "Pacific Standard Time";
            m["America/Tijuana"] = "Pacific Standard Time (Mexico)";
            m["America/Phoenix"] = "US Mountain Standard Time";
            m["America/Denver"] = "Mountain Standard Time";
            m["US/Mountain"] = "Mountain Standard Time";
            m["America/Edmonton"] = "Mountain Standard Time";
            m["America/Chicago"] = "Central Standard Time";
            m["US/Central"] = "Central Standard Time";
            m["America/Winnipeg"] = "Central Standard Time";
            m["America/Mexico_City"] = "Central Standard Time (Mexico)";
            m["America/New_York"] = "Eastern Standard Time";
            m["US/Eastern"] = "Eastern Standard Time";
            m["America/Detroit"] = "Eastern Standard Time";
            m["America/Toronto"] = "Eastern Standard Time";
            m["America/Montreal"] = "Eastern Standard Time";
            m["America/Indiana/Indianapolis"] = "US Eastern Standard Time";
            m["America/Halifax"] = "Atlantic Standard Time";
            m["America/St_Johns"] = "Newfoundland Standard Time";
            m["America/Anchorage"] = "Alaskan Standard Time";
            m["America/Sao_Paulo"] = "E. South America Standard Time";
            m["America/Argentina/Buenos_Aires"] = "Argentina Standard Time";
            m["America/Buenos_Aires"] = "Argentina Standard Time";
            m["America/Santiago"] = "Pacific SA Standard Time";
            m["America/Bogota"] = "SA Pacific Standard Time";
            m["America/Lima"] = "SA Pacific Standard Time";
            m["America/Montevideo"] = "Montevideo Standard Time";
            m["America/Costa_Rica"] = "Central America Standard Time";
            m["America/Panama"] = "SA Pacific Standard Time";
            // Europe & Africa
            m["Europe/London"] = "GMT Standard Time";
            m["Europe/Dublin"] = "GMT Standard Time";
            m["Europe/Lisbon"] = "GMT Standard Time";
            m["Atlantic/Reykjavik"] = "Greenwich Standard Time";
            m["Europe/Berlin"] = "W. Europe Standard Time";
            m["Europe/Amsterdam"] = "W. Europe Standard Time";
            m["Europe/Zurich"] = "W. Europe Standard Time";
            m["Europe/Vienna"] = "W. Europe Standard Time";
            m["Europe/Rome"] = "W. Europe Standard Time";
            m["Europe/Stockholm"] = "W. Europe Standard Time";
            m["Europe/Oslo"] = "W. Europe Standard Time";
            m["Europe/Luxembourg"] = "W. Europe Standard Time";
            m["Europe/Paris"] = "Romance Standard Time";
            m["Europe/Brussels"] = "Romance Standard Time";
            m["Europe/Madrid"] = "Romance Standard Time";
            m["Europe/Copenhagen"] = "Romance Standard Time";
            m["Europe/Warsaw"] = "Central European Standard Time";
            m["Europe/Zagreb"] = "Central European Standard Time";
            m["Europe/Prague"] = "Central Europe Standard Time";
            m["Europe/Budapest"] = "Central Europe Standard Time";
            m["Europe/Bratislava"] = "Central Europe Standard Time";
            m["Europe/Ljubljana"] = "Central Europe Standard Time";
            m["Europe/Belgrade"] = "Central Europe Standard Time";
            m["Europe/Helsinki"] = "FLE Standard Time";
            m["Europe/Tallinn"] = "FLE Standard Time";
            m["Europe/Riga"] = "FLE Standard Time";
            m["Europe/Vilnius"] = "FLE Standard Time";
            m["Europe/Sofia"] = "FLE Standard Time";
            m["Europe/Kyiv"] = "FLE Standard Time";
            m["Europe/Kiev"] = "FLE Standard Time";
            m["Europe/Bucharest"] = "GTB Standard Time";
            m["Europe/Athens"] = "GTB Standard Time";
            m["Europe/Istanbul"] = "Turkey Standard Time";
            m["Africa/Johannesburg"] = "South Africa Standard Time";
            m["Africa/Cairo"] = "Egypt Standard Time";
            m["UTC"] = "UTC";
            m["Etc/UTC"] = "UTC";
            return m;
        }
    }
}
