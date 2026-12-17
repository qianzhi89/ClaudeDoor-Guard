using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace ClaudeDoor
{
    public enum CheckStatus
    {
        Pending,
        Running,
        Pass,
        Warn,
        Fail
    }

    public enum CheckCategory
    {
        Network,
        Device
    }

    public sealed class CheckItemResult
    {
        public string Id { get; set; }
        public CheckCategory Category { get; set; }
        public string Title { get; set; }
        public CheckStatus Status { get; set; }
        public string Summary { get; set; }
        public string Detail { get; set; }
        public bool CanAutoFix { get; set; }
        public bool NeedsAdminFix { get; set; }
    }

    public sealed class ScanReport
    {
        public List<CheckItemResult> Items { get; set; }
        public ProxyKernelInfo ProxyInfo { get; set; }
        public ClaudeInstallInfo ClaudeInfo { get; set; }
        public GeoIpInfo GeoInfo { get; set; }
        public RegionProfile TargetRegion { get; set; }
        public string ExitIp { get; set; }
        public string ExitCountry { get; set; }
        public string ExitColo { get; set; }
        public long ClaudeLatencyMs { get; set; }
        public long ApiLatencyMs { get; set; }
        public DateTime? ServerUtc { get; set; }
        public DateTime CheckedAt { get; set; }

        public ScanReport()
        {
            Items = new List<CheckItemResult>();
            CheckedAt = DateTime.Now;
        }

        public int PassCount
        {
            get { return Items.Count(delegate(CheckItemResult i) { return i.Status == CheckStatus.Pass; }); }
        }

        public int WarnCount
        {
            get { return Items.Count(delegate(CheckItemResult i) { return i.Status == CheckStatus.Warn; }); }
        }

        public int FailCount
        {
            get { return Items.Count(delegate(CheckItemResult i) { return i.Status == CheckStatus.Fail; }); }
        }

        public bool CanEnter
        {
            get { return Items.Count > 0 && FailCount == 0; }
        }

        public bool HasLanguageWarn
        {
            get
            {
                return Items.Any(delegate(CheckItemResult i)
                {
                    return i.Id == "lang_match" && i.Status == CheckStatus.Warn && i.CanAutoFix;
                });
            }
        }

        public int AutoFixableFailCount
        {
            get
            {
                return Items.Count(delegate(CheckItemResult i)
                {
                    return i.Status == CheckStatus.Fail && i.CanAutoFix;
                });
            }
        }

        public bool AnyFailNeedsAdmin
        {
            get
            {
                return Items.Any(delegate(CheckItemResult i)
                {
                    return i.Status == CheckStatus.Fail && i.CanAutoFix && i.NeedsAdminFix;
                });
            }
        }
    }

    internal sealed class TraceResult
    {
        public bool Ok;
        public string Ip;
        public string Colo;
        public string Loc;
        public long ElapsedMs;
        public DateTime? ServerUtc;
        public string Error;
    }

    internal sealed class FirewallEntry
    {
        public string Name;
        public string Action;
        public string Active;
        public string Dir;
        public string InterfaceGuid;
        public string App;
    }

    public static class SecurityScanner
    {
        private static readonly string[] BlockedCountries = new string[] { "CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU" };

        static SecurityScanner()
        {
            ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072 | SecurityProtocolType.Tls11 | SecurityProtocolType.Tls;
            ServicePointManager.DefaultConnectionLimit = 24;
        }

        public static List<CheckItemResult> CreatePendingSkeleton()
        {
            return new List<CheckItemResult>
            {
                // Network (10)
                MakePending("proxy_core", CheckCategory.Network, "代理内核与接管模式"),
                MakePending("exit_ip", CheckCategory.Network, "Claude 三域名出口与防分流"),
                MakePending("ip_quality", CheckCategory.Network, "IP 纯净度、属性与黑名单"),
                MakePending("dns_ecs", CheckCategory.Network, "DNS / ECS 与 UDP+TCP 53 劫持"),
                MakePending("doh_bypass", CheckCategory.Network, "国内 DoH (443) 旁路防泄露"),
                MakePending("ipv6", CheckCategory.Network, "IPv6 全链路防泄露"),
                MakePending("stun_quic", CheckCategory.Network, "UDP STUN 与 QUIC (443)"),
                MakePending("http_tls", CheckCategory.Network, "HTTP 代理头与 TLS 证书校验"),
                MakePending("latency", CheckCategory.Network, "Claude 节点延迟与连通质量"),
                MakePending("lan_hygiene", CheckCategory.Network, "SMHNR、局域网广播与暴露面"),

                // Device & Claude (7)
                MakePending("fw_profiles", CheckCategory.Device, "Windows 防火墙三配置全开"),
                MakePending("claude_fw", CheckCategory.Device, "Claude 全家桶内核防直连"),
                MakePending("kernel_live", CheckCategory.Device, "物理网卡内核拦截实测"),
                MakePending("store_update", CheckCategory.Device, "商店自动更新防破坏保护"),
                MakePending("tz_clock", CheckCategory.Device, "出口城市精确时区与时钟同步"),
                MakePending("claude_sec", CheckCategory.Device, "Claude 安全策略与 WebRTC"),
                MakePending("lang_match", CheckCategory.Device, "语言与出口国家一致性（提醒）")
            };
        }

        private static CheckItemResult MakePending(string id, CheckCategory cat, string title)
        {
            return new CheckItemResult
            {
                Id = id,
                Category = cat,
                Title = title,
                Status = CheckStatus.Running,
                Summary = "检测中…",
                Detail = "正在执行检查…"
            };
        }

        public static Task<ScanReport> RunFullScanAsync()
        {
            return Task.Run(delegate() { return RunFullScan(); });
        }

        private static ScanReport RunFullScan()
        {
            var report = new ScanReport();

            NetworkInterface[] allNics = NetworkInterface.GetAllNetworkInterfaces();
            List<FirewallEntry> fwEntries = ReadFirewallEntries();
            ProxyKernelInfo proxyInfo = EnvironmentDiscovery.DetectProxyKernel(allNics);
            ClaudeInstallInfo claudeInfo = EnvironmentDiscovery.DiscoverClaude();
            report.ProxyInfo = proxyInfo;
            report.ClaudeInfo = claudeInfo;

            // Stage 1: Independent network & local checks in parallel
            Task<Tuple<CheckItemResult, string, string, string, long, long, DateTime?>> tExit =
                Task.Run(delegate() { return CheckExitAndSplitTunnel(); });
            Task<GeoIpInfo> tGeo = Task.Run(delegate() { return FetchGeoAndReputation(); });
            Task<CheckItemResult> tDoh = Task.Run(delegate() { return SafeRunCheck("doh_bypass", CheckCategory.Network, "国内 DoH (443) 旁路防泄露", CheckDohBypass); });
            Task<CheckItemResult> tIpv6 = Task.Run(delegate() { return SafeRunCheck("ipv6", CheckCategory.Network, "IPv6 全链路防泄露", delegate() { return CheckIpv6Leak(allNics); }); });
            Task<CheckItemResult> tHttpTls = Task.Run(delegate() { return SafeRunCheck("http_tls", CheckCategory.Network, "HTTP 代理头与 TLS 证书校验", CheckHttpAndTls); });
            Task<CheckItemResult> tLan = Task.Run(delegate() { return SafeRunCheck("lan_hygiene", CheckCategory.Network, "SMHNR、局域网广播与暴露面", delegate() { return CheckLanHygiene(allNics); }); });
            Task<CheckItemResult> tFwProf = Task.Run(delegate() { return SafeRunCheck("fw_profiles", CheckCategory.Device, "Windows 防火墙三配置全开", CheckFirewallProfiles); });
            Task<CheckItemResult> tStore = Task.Run(delegate() { return SafeRunCheck("store_update", CheckCategory.Device, "商店自动更新防破坏保护", delegate() { return CheckStoreAutoUpdate(claudeInfo); }); });
            Task<CheckItemResult> tClaudeSec = Task.Run(delegate() { return SafeRunCheck("claude_sec", CheckCategory.Device, "Claude 安全策略与 WebRTC", delegate() { return CheckClaudeAndBrowserSecurity(claudeInfo); }); });

            Task.WaitAll(tExit, tGeo, tDoh, tIpv6, tHttpTls, tLan, tFwProf, tStore, tClaudeSec);

            var exitRes = tExit.Result;
            report.ExitIp = exitRes.Item2;
            report.ExitCountry = exitRes.Item3;
            report.ExitColo = exitRes.Item4;
            report.ClaudeLatencyMs = exitRes.Item5;
            report.ApiLatencyMs = exitRes.Item6;
            report.ServerUtc = exitRes.Item7;
            report.GeoInfo = tGeo.Result;

            if (string.IsNullOrEmpty(report.ExitCountry) && report.GeoInfo != null)
                report.ExitCountry = report.GeoInfo.CountryCode;
            if (string.IsNullOrEmpty(report.ExitIp) && report.GeoInfo != null)
                report.ExitIp = report.GeoInfo.Ip;

            bool overseasExit = !string.IsNullOrEmpty(report.ExitCountry) &&
                                !BlockedCountries.Contains(report.ExitCountry.ToUpperInvariant());

            report.TargetRegion = RegionMatcher.Resolve(
                report.GeoInfo, report.ExitCountry, report.ExitColo, claudeInfo.InstallRoot);

            // Stage 2: Dependent checks using ExitIp / GeoInfo / TargetRegion / overseasExit
            Task<CheckItemResult> tProxy = Task.Run(delegate() { return SafeRunCheck("proxy_core", CheckCategory.Network, "代理内核与接管模式", delegate() { return EvaluateProxyCore(proxyInfo, report.ExitIp, report.ExitCountry); }); });
            Task<CheckItemResult> tIpQual = Task.Run(delegate() { return SafeRunCheck("ip_quality", CheckCategory.Network, "IP 纯净度、属性与黑名单", delegate() { return EvaluateIpQuality(report.GeoInfo, report.ExitIp); }); });
            Task<CheckItemResult> tDns = Task.Run(delegate() { return SafeRunCheck("dns_ecs", CheckCategory.Network, "DNS / ECS 与 UDP+TCP 53 劫持", delegate() { return CheckDnsAndHijack(allNics, proxyInfo, report.ExitIp); }); });
            Task<CheckItemResult> tStunQuic = Task.Run(delegate() { return SafeRunCheck("stun_quic", CheckCategory.Network, "UDP STUN 与 QUIC (443)", delegate() { return CheckStunAndQuic(report.ExitIp); }); });
            Task<CheckItemResult> tLat = Task.Run(delegate() { return SafeRunCheck("latency", CheckCategory.Network, "Claude 节点延迟与连通质量", delegate() { return EvaluateLatency(report.ClaudeLatencyMs, report.ApiLatencyMs, report.ExitColo); }); });
            Task<CheckItemResult> tClaudeFw = Task.Run(delegate() { return SafeRunCheck("claude_fw", CheckCategory.Device, "Claude 全家桶内核防直连", delegate() { return CheckClaudeFirewallCoverage(allNics, fwEntries, claudeInfo, proxyInfo, overseasExit); }); });
            Task<CheckItemResult> tKernel = Task.Run(delegate() { return SafeRunCheck("kernel_live", CheckCategory.Device, "物理网卡内核拦截实测", delegate() { return CheckKernelBlockLive(allNics, fwEntries, proxyInfo, overseasExit); }); });
            Task<CheckItemResult> tTz = Task.Run(delegate() { return SafeRunCheck("tz_clock", CheckCategory.Device, "出口城市精确时区与时钟同步", delegate() { return CheckTimezoneAndClock(report.TargetRegion, report.ServerUtc); }); });
            Task<CheckItemResult> tLang = Task.Run(delegate() { return SafeRunCheck("lang_match", CheckCategory.Device, "语言与出口国家一致性（提醒）", delegate() { return CheckLanguageAdvisory(report.TargetRegion, claudeInfo); }); });

            Task.WaitAll(tProxy, tIpQual, tDns, tStunQuic, tLat, tClaudeFw, tKernel, tTz, tLang);

            // Network (10)
            report.Items.Add(tProxy.Result);
            report.Items.Add(exitRes.Item1);
            report.Items.Add(tIpQual.Result);
            report.Items.Add(tDns.Result);
            report.Items.Add(tDoh.Result);
            report.Items.Add(tIpv6.Result);
            report.Items.Add(tStunQuic.Result);
            report.Items.Add(tHttpTls.Result);
            report.Items.Add(tLat.Result);
            report.Items.Add(tLan.Result);

            // Device & Claude (7)
            report.Items.Add(tFwProf.Result);
            report.Items.Add(tClaudeFw.Result);
            report.Items.Add(tKernel.Result);
            report.Items.Add(tStore.Result);
            report.Items.Add(tTz.Result);
            report.Items.Add(tClaudeSec.Result);
            report.Items.Add(tLang.Result);

            report.CheckedAt = DateTime.Now;
            return report;
        }

        private static CheckItemResult SafeRunCheck(string id, CheckCategory cat, string title, Func<CheckItemResult> fn)
        {
            try
            {
                return fn();
            }
            catch (Exception ex)
            {
                return new CheckItemResult
                {
                    Id = id,
                    Category = cat,
                    Title = title,
                    Status = CheckStatus.Fail,
                    Summary = "检查执行异常",
                    Detail = ex.Message,
                    CanAutoFix = false
                };
            }
        }

        // ==================== 1. Universal Proxy Core Detection ====================
        private static CheckItemResult EvaluateProxyCore(ProxyKernelInfo p, string exitIp, string exitCountry)
        {
            bool overseasExit = !string.IsNullOrEmpty(exitCountry) &&
                                !BlockedCountries.Contains(exitCountry.ToUpperInvariant());

            if (p.Detected && p.TunActive)
            {
                if (p.ConfigIssues.Count > 0)
                {
                    return new CheckItemResult
                    {
                        Id = "proxy_core",
                        Category = CheckCategory.Network,
                        Title = "代理内核与接管模式",
                        Status = CheckStatus.Warn,
                        Summary = p.KernelName + " TUN · 配置建议优化",
                        Detail = string.Format("检测到 {0} ({1})，TUN 网卡 {2} ({3}) 已激活；配置提示：{4}。",
                            p.KernelName, p.ClientName, p.TunAdapterName, p.TunAdapterIp, string.Join("；", p.ConfigIssues.ToArray()))
                    };
                }
                return new CheckItemResult
                {
                    Id = "proxy_core",
                    Category = CheckCategory.Network,
                    Title = "代理内核与接管模式",
                    Status = CheckStatus.Pass,
                    Summary = string.Format("{0} · TUN ({1})", p.KernelName, p.TunAdapterName),
                    Detail = string.Format("自动识别内核：{0}（客户端 {1}），TUN 网卡 {2} ({3}) 透明接管，无系统代理冲突。",
                        p.KernelName, p.ClientName, p.TunAdapterName, p.TunAdapterIp)
                };
            }

            if (p.Detected && !p.TunActive)
            {
                string mode = p.SystemProxyEnabled ? ("系统代理 " + p.SystemProxyServer) : "未开 TUN";
                return new CheckItemResult
                {
                    Id = "proxy_core",
                    Category = CheckCategory.Network,
                    Title = "代理内核与接管模式",
                    Status = overseasExit ? CheckStatus.Warn : CheckStatus.Fail,
                    Summary = p.KernelName + " · " + mode,
                    Detail = string.Format("检测到内核 {0} ({1})，但未开启 TUN 模式（当前 {2}）。非 TUN 模式下部分应用和 UDP/DNS 易旁路泄露，强烈建议开启 TUN。",
                        p.KernelName, p.ClientName, mode),
                    CanAutoFix = !overseasExit,
                    NeedsAdminFix = false
                };
            }

            if (!p.Detected && overseasExit)
            {
                return new CheckItemResult
                {
                    Id = "proxy_core",
                    Category = CheckCategory.Network,
                    Title = "代理内核与接管模式",
                    Status = CheckStatus.Pass,
                    Summary = "上游透明代理 / 软路由模式",
                    Detail = "本机未运行代理进程或 TUN 虚拟网卡，但公网出口已位于海外 (" + exitCountry + " / " + exitIp + ")，判定为上游软路由或原生海外网络。"
                };
            }

            return new CheckItemResult
            {
                Id = "proxy_core",
                Category = CheckCategory.Network,
                Title = "代理内核与接管模式",
                Status = CheckStatus.Fail,
                Summary = "未检测到活跃代理内核",
                Detail = "本机未检测到 Mihomo / sing-box / Xray / WireGuard / WARP / OpenVPN 等代理内核，且出口未到达海外。",
                CanAutoFix = true,
                NeedsAdminFix = false
            };
        }

        // ==================== 2. Claude 3-Domain Exit & Split-Tunnel ====================
        private static Tuple<CheckItemResult, string, string, string, long, long, DateTime?> CheckExitAndSplitTunnel()
        {
            Task<TraceResult> tClaude = Task.Run(delegate() { return FetchCloudflareTrace("https://claude.ai/cdn-cgi/trace"); });
            Task<TraceResult> tApi = Task.Run(delegate() { return FetchCloudflareTrace("https://api.anthropic.com/cdn-cgi/trace"); });
            Task<TraceResult> tConsole = Task.Run(delegate() { return FetchCloudflareTrace("https://console.anthropic.com/cdn-cgi/trace"); });
            Task<string> tBili = Task.Run(delegate() { return FetchBilibiliExitIp(); });

            Task.WaitAll(tClaude, tApi, tConsole, tBili);

            TraceResult rClaude = tClaude.Result;
            TraceResult rApi = tApi.Result;
            TraceResult rConsole = tConsole.Result;
            string biliIp = tBili.Result;

            DateTime? serverUtc = rClaude.ServerUtc ?? rApi.ServerUtc ?? rConsole.ServerUtc;
            string exitIp = rClaude.Ok ? rClaude.Ip : (rApi.Ok ? rApi.Ip : rConsole.Ip);
            string exitLoc = rClaude.Ok ? rClaude.Loc : (rApi.Ok ? rApi.Loc : rConsole.Loc);
            string exitColo = rClaude.Ok ? rClaude.Colo : (rApi.Ok ? rApi.Colo : rConsole.Colo);

            var issues = new List<string>();
            if (!rClaude.Ok) issues.Add("无法连通 claude.ai");
            if (!rApi.Ok) issues.Add("无法连通 api.anthropic.com");
            if (!string.IsNullOrEmpty(exitLoc) && BlockedCountries.Contains(exitLoc.ToUpperInvariant()))
                issues.Add("出口位于受限地区: " + exitLoc);
            if (rClaude.Ok && rApi.Ok && !string.Equals(rClaude.Ip, rApi.Ip, StringComparison.OrdinalIgnoreCase))
                issues.Add("claude.ai 与 api.anthropic.com 出口不一致");
            if (rClaude.Ok && rConsole.Ok && !string.Equals(rClaude.Ip, rConsole.Ip, StringComparison.OrdinalIgnoreCase))
                issues.Add("claude.ai 与 console.anthropic.com 出口不一致");

            string splitWarn = null;
            if (issues.Count == 0 && rClaude.Ok && !string.IsNullOrEmpty(biliIp) &&
                !string.Equals(rClaude.Ip, biliIp, StringComparison.OrdinalIgnoreCase))
            {
                string biliCountry = LookupCountryQuick(biliIp);
                if (!string.IsNullOrEmpty(biliCountry) && BlockedCountries.Contains(biliCountry.ToUpperInvariant()))
                    splitWarn = string.Format("规则分流 · 国内站直连 ({0} / {1})", biliIp, biliCountry);
            }

            if (issues.Count == 0 && !string.IsNullOrEmpty(exitIp))
            {
                if (!string.IsNullOrEmpty(splitWarn))
                {
                    var warn = new CheckItemResult
                    {
                        Id = "exit_ip",
                        Category = CheckCategory.Network,
                        Title = "Claude 三域名出口与防分流",
                        Status = CheckStatus.Warn,
                        Summary = string.Format("{0} · {1}（规则分流）", exitLoc, exitColo),
                        Detail = string.Format("Claude 三域名一致出境 {0} ({1} · {2})，但国内站探测见 {3}（当前为规则分流模式；如追求零分流泄露，建议切换为全局模式）。",
                            exitIp, exitLoc, exitColo, splitWarn)
                    };
                    return Tuple.Create(warn, exitIp, exitLoc, exitColo, rClaude.ElapsedMs, rApi.ElapsedMs, serverUtc);
                }
                var pass = new CheckItemResult
                {
                    Id = "exit_ip",
                    Category = CheckCategory.Network,
                    Title = "Claude 三域名出口与防分流",
                    Status = CheckStatus.Pass,
                    Summary = string.Format("{0} · {1} ({2})", exitLoc, exitColo, exitIp),
                    Detail = string.Format("claude.ai / api.anthropic.com / console.anthropic.com 均认定 {0} ({1} · {2})；国内站探测同样见 {3}，全局无分流泄露。",
                        exitIp, exitLoc, exitColo, string.IsNullOrEmpty(biliIp) ? "未返回" : biliIp)
                };
                return Tuple.Create(pass, exitIp, exitLoc, exitColo, rClaude.ElapsedMs, rApi.ElapsedMs, serverUtc);
            }

            var fail = new CheckItemResult
            {
                Id = "exit_ip",
                Category = CheckCategory.Network,
                Title = "Claude 三域名出口与防分流",
                Status = CheckStatus.Fail,
                Summary = issues.Count > 0 ? issues[0] : "无法获取出口 IP",
                Detail = issues.Count > 0 ? string.Join("；", issues.ToArray()) : "请启动代理并选择可用海外节点。",
                CanAutoFix = true,
                NeedsAdminFix = false
            };
            return Tuple.Create(fail, exitIp, exitLoc, exitColo, rClaude.ElapsedMs, rApi.ElapsedMs, serverUtc);
        }

        // ==================== 3. IP Quality, Datacenter & Blacklist ====================
        private static GeoIpInfo FetchGeoAndReputation()
        {
            var geo = new GeoIpInfo();

            Task<string> tIpApi = Task.Run(delegate()
            {
                return HttpGetString("http://ip-api.com/json/?fields=status,country,countryCode,regionName,city,timezone,isp,org,as,mobile,proxy,hosting,query", 4500);
            });
            Task<string> tMullvad = Task.Run(delegate()
            {
                return HttpGetString("https://am.i.mullvad.net/json", 4500);
            });
            Task<string> tIpLeak = Task.Run(delegate()
            {
                return HttpGetString("https://ipleak.net/json/", 4500);
            });

            Task.WaitAll(tIpApi, tMullvad, tIpLeak);

            string apiJson = tIpApi.Result;
            if (!string.IsNullOrEmpty(apiJson))
            {
                geo.Ip = ExtractJsonString(apiJson, "query") ?? geo.Ip;
                geo.CountryCode = ExtractJsonString(apiJson, "countryCode") ?? geo.CountryCode;
                geo.CountryName = ExtractJsonString(apiJson, "country") ?? geo.CountryName;
                geo.RegionName = ExtractJsonString(apiJson, "regionName") ?? geo.RegionName;
                geo.CityName = ExtractJsonString(apiJson, "city") ?? geo.CityName;
                geo.IanaTimeZone = ExtractJsonString(apiJson, "timezone") ?? geo.IanaTimeZone;
                geo.Isp = ExtractJsonString(apiJson, "isp") ?? geo.Isp;
                geo.Org = ExtractJsonString(apiJson, "org") ?? geo.Org;
                geo.Asn = ExtractJsonString(apiJson, "as") ?? geo.Asn;
                geo.IsHosting = ExtractJsonBool(apiJson, "hosting");
                geo.IsProxy = ExtractJsonBool(apiJson, "proxy");
                geo.IsMobile = ExtractJsonBool(apiJson, "mobile");
            }

            string leakJson = tIpLeak.Result;
            if (!string.IsNullOrEmpty(leakJson))
            {
                if (string.IsNullOrEmpty(geo.Ip)) geo.Ip = ExtractJsonString(leakJson, "ip");
                if (string.IsNullOrEmpty(geo.CountryCode)) geo.CountryCode = ExtractJsonString(leakJson, "country_code");
                if (string.IsNullOrEmpty(geo.RegionName)) geo.RegionName = ExtractJsonString(leakJson, "region_name");
                if (string.IsNullOrEmpty(geo.CityName)) geo.CityName = ExtractJsonString(leakJson, "city_name");
                if (string.IsNullOrEmpty(geo.IanaTimeZone))
                {
                    string tz = ExtractJsonString(leakJson, "time_zone");
                    if (!string.IsNullOrEmpty(tz)) geo.IanaTimeZone = tz.Replace("\\/", "/");
                }
            }

            string mulJson = tMullvad.Result;
            if (!string.IsNullOrEmpty(mulJson))
            {
                geo.IsBlacklisted = ExtractJsonBool(mulJson, "blacklisted");
                if (string.IsNullOrEmpty(geo.CityName)) geo.CityName = ExtractJsonString(mulJson, "city");
            }

            return geo;
        }

        private static CheckItemResult EvaluateIpQuality(GeoIpInfo geo, string exitIp)
        {
            if (geo == null || string.IsNullOrEmpty(exitIp))
            {
                return new CheckItemResult
                {
                    Id = "ip_quality",
                    Category = CheckCategory.Network,
                    Title = "IP 纯净度、属性与黑名单",
                    Status = CheckStatus.Warn,
                    Summary = "纯净度接口未返回",
                    Detail = "未获取到 GeoIP / 黑名单评估结果，请稍后重检。"
                };
            }

            string location = string.Format("{0} {1}", geo.CountryCode ?? "", geo.CityName ?? "").Trim();
            string asnIsp = !string.IsNullOrEmpty(geo.Isp) ? geo.Isp : (geo.Asn ?? "未知运营商");

            if (geo.IsBlacklisted == true || geo.IsProxy == true)
            {
                return new CheckItemResult
                {
                    Id = "ip_quality",
                    Category = CheckCategory.Network,
                    Title = "IP 纯净度、属性与黑名单",
                    Status = CheckStatus.Fail,
                    Summary = geo.IsBlacklisted == true ? "命中黑名单 IP！" : "被标记为公共代理 IP",
                    Detail = string.Format("出口 {0} ({1} · {2})：blacklisted={3}，proxy={4}，hosting={5}。强烈建议更换干净节点！",
                        exitIp, location, asnIsp, geo.IsBlacklisted, geo.IsProxy, geo.IsHosting),
                    CanAutoFix = false
                };
            }

            if (geo.IsHosting == true)
            {
                return new CheckItemResult
                {
                    Id = "ip_quality",
                    Category = CheckCategory.Network,
                    Title = "IP 纯净度、属性与黑名单",
                    Status = CheckStatus.Warn,
                    Summary = "机房 IP · 未进黑名单",
                    Detail = string.Format("出口 {0} ({1} · {2}) 属于数据中心/机房段 (hosting=true)，但 proxy=false 且 Mullvad 黑名单清白；普通使用正常，极严风控场景可考虑住宅 IP。",
                        exitIp, location, asnIsp)
                };
            }

            string ipKind = geo.IsMobile == true ? "移动网络 IP" : "原生住宅/非机房 IP";
            return new CheckItemResult
            {
                Id = "ip_quality",
                Category = CheckCategory.Network,
                Title = "IP 纯净度、属性与黑名单",
                Status = CheckStatus.Pass,
                Summary = ipKind + " · 0 黑名单",
                Detail = string.Format("出口 {0} ({1} · {2})：hosting=false，proxy=false，blacklisted=false，纯净度优秀。",
                    exitIp, location, asnIsp)
            };
        }

        // ==================== 4. DNS / ECS + UDP & TCP 53 Hijack (Dynamic ISP DNS!) ====================
        private static CheckItemResult CheckDnsAndHijack(NetworkInterface[] allNics, ProxyKernelInfo proxyInfo, string exitIp)
        {
            var issues = new List<string>();
            string resolvedA = "";
            bool hasAaaa = false;
            try
            {
                IPAddress[] addrs = Dns.GetHostAddresses("example.com");
                foreach (IPAddress ip in addrs)
                {
                    if (ip.AddressFamily == AddressFamily.InterNetwork && string.IsNullOrEmpty(resolvedA))
                        resolvedA = ip.ToString();
                    else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
                        hasAaaa = true;
                }
                if (hasAaaa) issues.Add("DNS 返回了 IPv6 AAAA 记录");
            }
            catch
            {
                issues.Add("系统 DNS 解析失败");
            }

            bool isFakeIp = resolvedA.StartsWith("198.18.") || resolvedA.StartsWith("198.19.") || resolvedA.StartsWith("172.19.");
            string primaryDns = !string.IsNullOrEmpty(proxyInfo.TunDnsServer) ? proxyInfo.TunDnsServer : "1.1.1.1";
            string prefix24 = GetPrefix24(exitIp);

            // Dynamically discover user's own physical NIC DNS + fallback AliDNS 223.5.5.5 for hijack verification
            List<string> physDns = EnvironmentDiscovery.GetPhysicalDnsServers(allNics);
            string hijackTarget = physDns.Count > 0 ? physDns[0] : "223.5.5.5";

            Task<List<string>> tAkamai = Task.Run(delegate() { return QueryDnsTxtUdp(primaryDns, "whoami.ds.akahelp.net", 2500); });
            Task<List<string>> tGoogle = Task.Run(delegate() { return QueryDnsTxtUdp(primaryDns, "o-o.myaddr.l.google.com", 2500); });
            Task<List<string>> tUdp53 = Task.Run(delegate() { return QueryDnsTxtUdp(hijackTarget, "whoami.ds.akahelp.net", 2500); });
            Task<List<string>> tTcp53 = Task.Run(delegate() { return QueryDnsTxtTcp(hijackTarget, "whoami.ds.akahelp.net", 2500); });

            Task.WaitAll(tAkamai, tGoogle, tUdp53, tTcp53);

            string ecsVal = ExtractTxtTag(tAkamai.Result, "ecs");
            string ipVal = ExtractTxtTag(tAkamai.Result, "ip");
            string nsVal = ExtractTxtTag(tAkamai.Result, "ns");
            string gEcs = ExtractGoogleEcs(tGoogle.Result);

            if (tAkamai.Result.Count == 0 && tGoogle.Result.Count == 0)
            {
                issues.Add("DNS TXT 出口探测超时");
            }
            else if (!string.IsNullOrEmpty(prefix24))
            {
                bool ok = MatchesPrefix(ecsVal, prefix24) || MatchesPrefix(ipVal, prefix24) || MatchesPrefix(gEcs, prefix24);
                string candidateEcs = ecsVal ?? ipVal ?? gEcs;
                if (!ok && !string.IsNullOrEmpty(candidateEcs))
                {
                    // Double check if resolver/ECS belongs to a blocked country (in case DNS egress uses a different overseas IP)
                    string checkIp = StripCidr(candidateEcs);
                    string dnsCountry = LookupCountryQuick(checkIp);
                    if (!string.IsNullOrEmpty(dnsCountry) && BlockedCountries.Contains(dnsCountry))
                        issues.Add("DNS/ECS 泄露受限地区 (" + checkIp + " / " + dnsCountry + ")");
                }
            }

            // Verify UDP 53 & TCP 53 hijack against user's physical ISP DNS (or 223.5.5.5)
            string udpEcs = ExtractTxtTag(tUdp53.Result, "ecs") ?? ExtractTxtTag(tUdp53.Result, "ip");
            string tcpEcs = ExtractTxtTag(tTcp53.Result, "ecs") ?? ExtractTxtTag(tTcp53.Result, "ip");
            if (tUdp53.Result.Count > 0 && !string.IsNullOrEmpty(prefix24) && !MatchesPrefix(udpEcs, prefix24))
            {
                string c = LookupCountryQuick(StripCidr(udpEcs));
                if (!string.IsNullOrEmpty(c) && BlockedCountries.Contains(c))
                    issues.Add("UDP 53 直连 " + hijackTarget + " 未劫持，泄露 " + c);
            }
            if (tTcp53.Result.Count > 0 && !string.IsNullOrEmpty(prefix24) && !MatchesPrefix(tcpEcs, prefix24))
            {
                string c = LookupCountryQuick(StripCidr(tcpEcs));
                if (!string.IsNullOrEmpty(c) && BlockedCountries.Contains(c))
                    issues.Add("TCP 53 直连 " + hijackTarget + " 未劫持，泄露 " + c);
            }

            if (issues.Count == 0)
            {
                string modeLabel = isFakeIp ? "Fake-IP" : "远端解析";
                string tcpOk = tTcp53.Result.Count > 0 ? "UDP+TCP 53 劫持" : "UDP 53 劫持";
                return new CheckItemResult
                {
                    Id = "dns_ecs",
                    Category = CheckCategory.Network,
                    Title = "DNS / ECS 与 UDP+TCP 53 劫持",
                    Status = CheckStatus.Pass,
                    Summary = modeLabel + " · " + tcpOk,
                    Detail = string.Format("example.com->{0} (无 AAAA)；ECS={1}，解析器={2}；针对 {3} 的 UDP/TCP 53 探测均安全无泄露。",
                        resolvedA, ecsVal ?? gEcs ?? ipVal ?? "海外", nsVal ?? "DoH", hijackTarget)
                };
            }

            int? smhnrVal = ReadDword(Registry.LocalMachine, @"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "DisableSmartNameResolution");
            return new CheckItemResult
            {
                Id = "dns_ecs",
                Category = CheckCategory.Network,
                Title = "DNS / ECS 与 UDP+TCP 53 劫持",
                Status = CheckStatus.Fail,
                Summary = issues[0],
                Detail = string.Join("；", issues.ToArray()),
                CanAutoFix = true,
                NeedsAdminFix = (smhnrVal != 1)
            };
        }

        // ==================== 5. Domestic DoH (443) Bypass Probe ====================
        private static CheckItemResult CheckDohBypass()
        {
            string resp = HttpGetString("https://223.5.5.5/resolve?name=whoami.ds.akahelp.net&type=TXT", 3500);
            if (string.IsNullOrEmpty(resp))
            {
                return new CheckItemResult
                {
                    Id = "doh_bypass",
                    Category = CheckCategory.Network,
                    Title = "国内 DoH (443) 旁路防泄露",
                    Status = CheckStatus.Pass,
                    Summary = "国内 DoH 已阻断/不可达",
                    Detail = "直连 https://223.5.5.5/resolve 无响应，应用内硬编码国内 DoH 无法绕过代理。"
                };
            }

            Match mIp = Regex.Match(resp, "\\\\\"ip\\\\\"\\s+\\\\\"([0-9\\.]+)\\\\\"");
            Match mEcs = Regex.Match(resp, "\\\\\"ecs\\\\\"\\s+\\\\\"([0-9\\.]+)/");
            string seenIp = mIp.Success ? mIp.Groups[1].Value : (mEcs.Success ? mEcs.Groups[1].Value : null);
            if (!string.IsNullOrEmpty(seenIp))
            {
                string country = LookupCountryQuick(seenIp);
                if (!string.IsNullOrEmpty(country) && BlockedCountries.Contains(country))
                {
                    return new CheckItemResult
                    {
                        Id = "doh_bypass",
                        Category = CheckCategory.Network,
                        Title = "国内 DoH (443) 旁路防泄露",
                        Status = CheckStatus.Fail,
                        Summary = "国内 DoH 暴露国内 IP (" + seenIp + ")",
                        Detail = "强制访问 223.5.5.5 DoH 时绕过了海外代理，返回国内 IP " + seenIp + " (" + country + ")，建议在代理规则中将 223.5.5.5 走代理或 REJECT。",
                        CanAutoFix = false
                    };
                }
                return new CheckItemResult
                {
                    Id = "doh_bypass",
                    Category = CheckCategory.Network,
                    Title = "国内 DoH (443) 旁路防泄露",
                    Status = CheckStatus.Pass,
                    Summary = "已走海外出口 (" + (country ?? "海外") + ")",
                    Detail = "即使强制访问 223.5.5.5/resolve，也经由海外代理出境（对端见 " + seenIp + " / " + (country ?? "海外") + "），未暴露国内真实 IP。"
                };
            }

            return new CheckItemResult
            {
                Id = "doh_bypass",
                Category = CheckCategory.Network,
                Title = "国内 DoH (443) 旁路防泄露",
                Status = CheckStatus.Pass,
                Summary = "无国内 DoH 泄露",
                Detail = "223.5.5.5 DoH 探测未返回任何国内客户端 IP。"
            };
        }

        // ==================== 6. IPv6 Leak ====================
        private static CheckItemResult CheckIpv6Leak(NetworkInterface[] allNics)
        {
            var issues = new List<string>();
            string[] bindList = null;
            using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Tcpip6\Linkage"))
            {
                if (k != null) bindList = k.GetValue("Bind") as string[];
            }
            string bindJoined = bindList == null ? "" : string.Join(";", bindList);

            foreach (NetworkInterface nic in EnvironmentDiscovery.GetPhysicalNics(allNics))
            {
                if (bindJoined.IndexOf(nic.Id, StringComparison.OrdinalIgnoreCase) >= 0)
                    issues.Add(nic.Name + " 仍绑定 IPv6");
                foreach (UnicastIPAddressInformation ua in nic.GetIPProperties().UnicastAddresses)
                {
                    if (ua.Address.AddressFamily == AddressFamily.InterNetworkV6 && !ua.Address.IsIPv6LinkLocal)
                        issues.Add(nic.Name + " 存在 IPv6 " + ua.Address);
                }
            }

            string teredoOut = RunHiddenProcess("netsh.exe", "interface teredo show state", 2500);
            if (!string.IsNullOrEmpty(teredoOut) &&
                teredoOut.IndexOf("disabled", StringComparison.OrdinalIgnoreCase) < 0 &&
                teredoOut.IndexOf("offline", StringComparison.OrdinalIgnoreCase) < 0 &&
                teredoOut.IndexOf("禁用", StringComparison.OrdinalIgnoreCase) < 0 &&
                teredoOut.IndexOf("脱机", StringComparison.OrdinalIgnoreCase) < 0 &&
                teredoOut.IndexOf("無効", StringComparison.OrdinalIgnoreCase) < 0 &&
                teredoOut.IndexOf("オフライン", StringComparison.OrdinalIgnoreCase) < 0)
            {
                issues.Add("Teredo 隧道未关闭");
            }

            bool v6Reachable = false;
            try
            {
                using (var tcp = new TcpClient(AddressFamily.InterNetworkV6))
                {
                    IAsyncResult ar = tcp.BeginConnect(IPAddress.Parse("2606:4700:4700::1111"), 443, null, null);
                    using (ar.AsyncWaitHandle)
                    {
                        if (ar.AsyncWaitHandle.WaitOne(1200, false))
                        {
                            tcp.EndConnect(ar);
                            v6Reachable = true;
                        }
                    }
                }
            }
            catch { }
            if (v6Reachable) issues.Add("字面量 IPv6 可直连外网！");

            if (issues.Count == 0)
            {
                return new CheckItemResult
                {
                    Id = "ipv6",
                    Category = CheckCategory.Network,
                    Title = "IPv6 全链路防泄露",
                    Status = CheckStatus.Pass,
                    Summary = "物理网卡全解绑 · Teredo 关",
                    Detail = "全部物理网卡已解除 IPv6 绑定，Teredo 已禁用，字面量 [2606:4700:4700::1111]:443 不可达。"
                };
            }

            return new CheckItemResult
            {
                Id = "ipv6",
                Category = CheckCategory.Network,
                Title = "IPv6 全链路防泄露",
                Status = CheckStatus.Fail,
                Summary = issues[0],
                Detail = string.Join("；", issues.ToArray()),
                CanAutoFix = true,
                NeedsAdminFix = true
            };
        }

        // ==================== 7. UDP STUN & QUIC (UDP 443) ====================
        private static CheckItemResult CheckStunAndQuic(string exitIp)
        {
            Task<string> tCf = Task.Run(delegate() { return ProbeStun("162.159.207.0", 3478, 1500); });
            Task<string> tGoo = Task.Run(delegate() { return ProbeStun("74.125.250.129", 19302, 1500); });
            Task<string> tCn = Task.Run(delegate() { return ProbeStun("120.24.59.150", 3478, 1500); });
            Task<bool> tQuic = Task.Run(delegate() { return ProbeQuicUdp443("1.1.1.1", 1200); });

            Task.WaitAll(tCf, tGoo, tCn, tQuic);

            var issues = new List<string>();
            if (!string.IsNullOrEmpty(tCf.Result) && !string.Equals(tCf.Result, exitIp, StringComparison.OrdinalIgnoreCase))
                issues.Add("Cloudflare STUN 暴露不同 IP: " + tCf.Result);
            if (!string.IsNullOrEmpty(tGoo.Result) && !string.Equals(tGoo.Result, exitIp, StringComparison.OrdinalIgnoreCase))
                issues.Add("Google STUN 暴露不同 IP: " + tGoo.Result);
            if (!string.IsNullOrEmpty(tCn.Result) && !string.Equals(tCn.Result, exitIp, StringComparison.OrdinalIgnoreCase))
                issues.Add("国内 STUN 暴露真实 IP: " + tCn.Result);

            if (issues.Count == 0)
            {
                string stunTxt = (string.IsNullOrEmpty(tCf.Result) && string.IsNullOrEmpty(tGoo.Result) && string.IsNullOrEmpty(tCn.Result))
                    ? "STUN 阻断"
                    : "STUN 走代理";
                string quicTxt = tQuic.Result ? "QUIC 443 经代理" : "QUIC 443 阻断";
                return new CheckItemResult
                {
                    Id = "stun_quic",
                    Category = CheckCategory.Network,
                    Title = "UDP STUN 与 QUIC (443)",
                    Status = CheckStatus.Pass,
                    Summary = stunTxt + " · " + quicTxt,
                    Detail = "三组国内外 UDP STUN 均未泄露真实公网 IP；UDP 443 QUIC 探测结果：" + quicTxt + "。"
                };
            }

            return new CheckItemResult
            {
                Id = "stun_quic",
                Category = CheckCategory.Network,
                Title = "UDP STUN 与 QUIC (443)",
                Status = CheckStatus.Fail,
                Summary = issues[0],
                Detail = string.Join("；", issues.ToArray()),
                CanAutoFix = false
            };
        }

        private static bool ProbeQuicUdp443(string targetIp, int timeoutMs)
        {
            try
            {
                // RFC 9000 Version Negotiation trigger (long header, reserved version 0x0a0a0a0a, 1200-byte UDP datagram)
                byte[] pkt = new byte[1200];
                pkt[0] = 0xC0;
                pkt[1] = 0x0A; pkt[2] = 0x0A; pkt[3] = 0x0A; pkt[4] = 0x0A;
                pkt[5] = 0x08;
                for (int i = 6; i < 14; i++) pkt[i] = (byte)(i * 17);
                pkt[14] = 0x08;
                for (int i = 15; i < 23; i++) pkt[i] = (byte)(i * 23);

                using (var udp = new UdpClient())
                {
                    udp.Client.ReceiveTimeout = timeoutMs;
                    udp.Send(pkt, pkt.Length, targetIp, 443);
                    IPEndPoint ep = new IPEndPoint(IPAddress.Any, 0);
                    byte[] resp = udp.Receive(ref ep);
                    return resp != null && resp.Length > 0;
                }
            }
            catch
            {
                return false;
            }
        }

        // ==================== 8. HTTP Proxy Headers & TLS Certificate MITM Check ====================
        private static CheckItemResult CheckHttpAndTls()
        {
            Task<Tuple<bool, string>> tHdr = Task.Run(delegate() { return CheckProxyHeaders(); });
            Task<Tuple<bool, string>> tTls = Task.Run(delegate() { return VerifyClaudeTlsCert(); });
            Task.WaitAll(tHdr, tTls);

            var issues = new List<string>();
            if (tHdr.Result.Item1 && !string.IsNullOrEmpty(tHdr.Result.Item2))
                issues.Add("HTTP 含代理头: " + tHdr.Result.Item2);
            if (!tTls.Result.Item1)
                issues.Add("TLS 证书异常: " + tTls.Result.Item2);

            if (issues.Count == 0)
            {
                if (!tHdr.Result.Item1)
                {
                    return new CheckItemResult
                    {
                        Id = "http_tls",
                        Category = CheckCategory.Network,
                        Title = "HTTP 代理头与 TLS 证书校验",
                        Status = CheckStatus.Warn,
                        Summary = "代理头超时 · " + tTls.Result.Item2,
                        Detail = "httpbin 与 postman-echo 代理头回显接口均超时（跳过）；claude.ai:443 TLS 证书链校验通过（" + tTls.Result.Item2 + "），无中间人劫持。"
                    };
                }
                return new CheckItemResult
                {
                    Id = "http_tls",
                    Category = CheckCategory.Network,
                    Title = "HTTP 代理头与 TLS 证书校验",
                    Status = CheckStatus.Pass,
                    Summary = "无代理头 · " + tTls.Result.Item2,
                    Detail = "HTTP 代理头回显未发现 Via / X-Forwarded-For 代理头；claude.ai:443 TLS 证书链校验通过（" + tTls.Result.Item2 + "），无本地/中间人劫持。"
                };
            }

            return new CheckItemResult
            {
                Id = "http_tls",
                Category = CheckCategory.Network,
                Title = "HTTP 代理头与 TLS 证书校验",
                Status = CheckStatus.Fail,
                Summary = issues[0],
                Detail = string.Join("；", issues.ToArray()),
                CanAutoFix = false
            };
        }

        private static Tuple<bool, string> VerifyClaudeTlsCert()
        {
            try
            {
                string issuerCn = "";
                bool valid = false;
                using (var tcp = new TcpClient())
                {
                    IAsyncResult ar = tcp.BeginConnect("claude.ai", 443, null, null);
                    using (ar.AsyncWaitHandle)
                    {
                        if (!ar.AsyncWaitHandle.WaitOne(4000, false))
                            return Tuple.Create(false, "TLS 连接超时");
                        tcp.EndConnect(ar);
                    }

                    using (var ssl = new SslStream(tcp.GetStream(), false, delegate(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errs)
                    {
                        valid = (errs == SslPolicyErrors.None);
                        if (cert != null)
                        {
                            string iss = cert.Issuer ?? "";
                            Match m = Regex.Match(iss, "O=([^,]+)");
                            issuerCn = m.Success ? m.Groups[1].Value.Trim() : iss;
                            if (Regex.IsMatch(iss, "Clash|Mihomo|Fiddler|Charles|Burp|Mitmproxy|Proxy", RegexOptions.IgnoreCase))
                                valid = false;
                        }
                        return valid;
                    }))
                    {
                        ssl.ReadTimeout = 4000;
                        // Explicitly specify TLS 1.2 (3072): standalone csc.exe binaries without app.config
                        // otherwise default SslStream to legacy TLS 1.0, which Cloudflare rejects.
                        ssl.AuthenticateAsClient("claude.ai", null, (SslProtocols)3072, false);
                    }
                }
                return Tuple.Create(valid, string.IsNullOrEmpty(issuerCn) ? "CA 正常" : ("CA: " + issuerCn));
            }
            catch (Exception ex)
            {
                return Tuple.Create(false, ex.Message);
            }
        }

        // ==================== 9. Node Latency Benchmark ====================
        private static CheckItemResult EvaluateLatency(long claudeMs, long apiMs, string colo)
        {
            if (claudeMs <= 0 && apiMs <= 0)
            {
                return new CheckItemResult
                {
                    Id = "latency",
                    Category = CheckCategory.Network,
                    Title = "Claude 节点延迟与连通质量",
                    Status = CheckStatus.Fail,
                    Summary = "无法测速（节点不可达）",
                    Detail = "claude.ai 与 api.anthropic.com 均未响应。"
                };
            }

            long best = (claudeMs > 0 && apiMs > 0) ? Math.Min(claudeMs, apiMs) : Math.Max(claudeMs, apiMs);
            string detail = string.Format("claude.ai 首包 {0} ms，api.anthropic.com 首包 {1} ms（边缘节点 {2}）。",
                claudeMs, apiMs, string.IsNullOrEmpty(colo) ? "-" : colo);

            if (best > 1800)
            {
                return new CheckItemResult
                {
                    Id = "latency",
                    Category = CheckCategory.Network,
                    Title = "Claude 节点延迟与连通质量",
                    Status = CheckStatus.Warn,
                    Summary = string.Format("延迟较高 ({0} ms)", best),
                    Detail = detail + " 节点响应较慢，建议切换更近或更稳的线路。"
                };
            }

            return new CheckItemResult
            {
                Id = "latency",
                Category = CheckCategory.Network,
                Title = "Claude 节点延迟与连通质量",
                Status = CheckStatus.Pass,
                Summary = string.Format("Web {0}ms · API {1}ms", claudeMs, apiMs),
                Detail = detail
            };
        }

        // ==================== 10. SMHNR, LAN Broadcast & Local Exposure ====================
        private static CheckItemResult CheckLanHygiene(NetworkInterface[] allNics)
        {
            var issues = new List<string>();
            int? smhnr = ReadDword(Registry.LocalMachine, @"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "DisableSmartNameResolution");
            int? llmnr = ReadDword(Registry.LocalMachine, @"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast");
            int? mdns = ReadDword(Registry.LocalMachine, @"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters", "EnableMDNS");

            if (smhnr != 1) issues.Add("SMHNR 未禁用");
            if (llmnr != 0) issues.Add("LLMNR 未关闭");
            if (mdns != 0) issues.Add("mDNS 未关闭");

            foreach (NetworkInterface pnic in EnvironmentDiscovery.GetPhysicalNics(allNics))
            {
                int? nb = ReadDword(Registry.LocalMachine, @"SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\Tcpip_" + pnic.Id, "NetbiosOptions");
                if (nb.HasValue && nb.Value != 2)
                    issues.Add(pnic.Name + " NetBIOS 未禁用");
            }

            object nlm = null;
            object networks = null;
            try
            {
                Type nlmType = Type.GetTypeFromCLSID(new Guid("DCB00C01-570F-4A9B-8D69-199FDBA5723B"));
                if (nlmType != null)
                {
                    nlm = Activator.CreateInstance(nlmType);
                    networks = nlmType.InvokeMember("GetNetworks", System.Reflection.BindingFlags.InvokeMethod, null, nlm, new object[] { 1 });
                    var enumerator = ((System.Collections.IEnumerable)networks).GetEnumerator();
                    while (enumerator.MoveNext())
                    {
                        object net = enumerator.Current;
                        try
                        {
                            string name = net.GetType().InvokeMember("GetName", System.Reflection.BindingFlags.InvokeMethod, null, net, null) as string;
                            if (!string.IsNullOrEmpty(name) && Regex.IsMatch(name, "ChinaNet|CMCC|ChinaUnicom|CU_|中国电信|中国移动|中国联通|宽带连接", RegexOptions.IgnoreCase))
                                issues.Add("网络名含国内运营商: " + name);
                        }
                        finally
                        {
                            if (net != null && Marshal.IsComObject(net))
                                Marshal.ReleaseComObject(net);
                        }
                    }
                }
            }
            catch { }
            finally
            {
                if (networks != null && Marshal.IsComObject(networks)) Marshal.ReleaseComObject(networks);
                if (nlm != null && Marshal.IsComObject(nlm)) Marshal.ReleaseComObject(nlm);
            }

            string locVal = ReadString(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location", "Value");
            if (!string.Equals(locVal, "Deny", StringComparison.OrdinalIgnoreCase))
                issues.Add("系统定位权限未设为 Deny");

            try
            {
                IPEndPoint[] listeners = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners();
                int[] proxyPorts = new int[] { 7890, 7891, 7897, 9090, 9097, 1080, 10808, 10809 };
                foreach (IPEndPoint ep in listeners)
                {
                    if ((ep.Address.Equals(IPAddress.Any) || ep.Address.Equals(IPAddress.IPv6Any)) && proxyPorts.Contains(ep.Port))
                        issues.Add("代理端口暴露局域网: " + ep.Port);
                }
            }
            catch { }

            if (issues.Count == 0)
            {
                return new CheckItemResult
                {
                    Id = "lan_hygiene",
                    Category = CheckCategory.Network,
                    Title = "SMHNR、局域网广播与暴露面",
                    Status = CheckStatus.Pass,
                    Summary = "全项关闭 · 脱敏 · 0 暴露",
                    Detail = "已禁用 SMHNR、LLMNR、mDNS、物理网卡 NetBIOS；网络名脱敏；系统定位 Deny；无代理端口暴露于 0.0.0.0。"
                };
            }

            return new CheckItemResult
            {
                Id = "lan_hygiene",
                Category = CheckCategory.Network,
                Title = "SMHNR、局域网广播与暴露面",
                Status = CheckStatus.Fail,
                Summary = issues[0],
                Detail = string.Join("；", issues.ToArray()),
                CanAutoFix = true,
                NeedsAdminFix = true
            };
        }

        // ==================== 11. Firewall Profiles ====================
        private static CheckItemResult CheckFirewallProfiles()
        {
            var issues = new List<string>();
            int? dom = ReadDword(Registry.LocalMachine, @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile", "EnableFirewall");
            int? prv = ReadDword(Registry.LocalMachine, @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile", "EnableFirewall");
            int? pub = ReadDword(Registry.LocalMachine, @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile", "EnableFirewall");

            if (dom != 1) issues.Add("域防火墙未开启");
            if (prv != 1) issues.Add("专用防火墙未开启");
            if (pub != 1) issues.Add("公用防火墙未开启");

            if (issues.Count == 0)
            {
                return new CheckItemResult
                {
                    Id = "fw_profiles",
                    Category = CheckCategory.Device,
                    Title = "Windows 防火墙三配置全开",
                    Status = CheckStatus.Pass,
                    Summary = "域 / 专用 / 公用全开",
                    Detail = "Domain、Private、Public 三套防火墙均已开启，默认出站放行游戏与日常应用，仅对敏感进程执行内核级防直连。"
                };
            }

            return new CheckItemResult
            {
                Id = "fw_profiles",
                Category = CheckCategory.Device,
                Title = "Windows 防火墙三配置全开",
                Status = CheckStatus.Fail,
                Summary = issues[0],
                Detail = string.Join("；", issues.ToArray()),
                CanAutoFix = true,
                NeedsAdminFix = true
            };
        }

        // ==================== 12. Claude Full .exe Firewall Coverage ====================
        private static CheckItemResult CheckClaudeFirewallCoverage(NetworkInterface[] allNics, List<FirewallEntry> fwEntries, ClaudeInstallInfo claudeInfo, ProxyKernelInfo proxyInfo, bool overseasExit)
        {
            if (!claudeInfo.Installed || claudeInfo.Executables.Count == 0)
            {
                return new CheckItemResult
                {
                    Id = "claude_fw",
                    Category = CheckCategory.Device,
                    Title = "Claude 全家桶内核防直连",
                    Status = CheckStatus.Fail,
                    Summary = "未检测到已安装的 Claude 桌面端",
                    Detail = "未找到 Microsoft Store MSIX 版或独立安装包版 Claude 桌面端。",
                    CanAutoFix = false
                };
            }

            // Only treat as upstream transparent router if exit is ACTUALLY overseas with no local proxy/TUN.
            if (!proxyInfo.Detected && !proxyInfo.TunActive && overseasExit)
            {
                return new CheckItemResult
                {
                    Id = "claude_fw",
                    Category = CheckCategory.Device,
                    Title = "Claude 全家桶内核防直连",
                    Status = CheckStatus.Pass,
                    Summary = "上游透明代理模式（免本机封锁）",
                    Detail = "未检测到本机 TUN 网卡，流量由上游路由器透明代理接管，本机物理网卡即为出口，无需按网卡封锁。"
                };
            }

            List<NetworkInterface> physNics = EnvironmentDiscovery.GetPhysicalNics(allNics);
            int covered = 0;
            var missing = new List<string>();
            foreach (string exe in claudeInfo.Executables)
            {
                bool allPhysBlocked = true;
                foreach (NetworkInterface pnic in physNics)
                {
                    if (!HasActiveOutboundBlock(fwEntries, exe, pnic.Id))
                    {
                        allPhysBlocked = false;
                        break;
                    }
                }
                if (allPhysBlocked) covered++;
                else missing.Add(Path.GetFileName(exe));
            }

            if (missing.Count == 0)
            {
                return new CheckItemResult
                {
                    Id = "claude_fw",
                    Category = CheckCategory.Device,
                    Title = "Claude 全家桶内核防直连",
                    Status = CheckStatus.Pass,
                    Summary = string.Format("{0}/{1} 个进程全锁 ({2} 物理网卡)", covered, claudeInfo.Executables.Count, physNics.Count),
                    Detail = string.Format("Claude ({0}) 目录下全部 {1} 个可执行文件已在所有物理网卡上内核级出站阻止。",
                        claudeInfo.Version, claudeInfo.Executables.Count)
                };
            }

            return new CheckItemResult
            {
                Id = "claude_fw",
                Category = CheckCategory.Device,
                Title = "Claude 全家桶内核防直连",
                Status = CheckStatus.Fail,
                Summary = string.Format("缺 {0} 个未锁 ({1}/{2})", missing.Count, covered, claudeInfo.Executables.Count),
                Detail = "未覆盖物理网卡拦截的进程（可能版本已更新）：" + string.Join(", ", missing.ToArray()),
                CanAutoFix = true,
                NeedsAdminFix = true
            };
        }

        // ==================== 13. Live Kernel Block Probe ====================
        private static CheckItemResult CheckKernelBlockLive(NetworkInterface[] allNics, List<FirewallEntry> fwEntries, ProxyKernelInfo proxyInfo, bool overseasExit)
        {
            if (!proxyInfo.Detected && !proxyInfo.TunActive && overseasExit)
            {
                return new CheckItemResult
                {
                    Id = "kernel_live",
                    Category = CheckCategory.Device,
                    Title = "物理网卡内核拦截实测",
                    Status = CheckStatus.Pass,
                    Summary = "上游透明代理模式",
                    Detail = "当前无本机 TUN，网络出口完全由上游网关控制。"
                };
            }

            var issues = new List<string>();
            List<NetworkInterface> physNics = EnvironmentDiscovery.GetPhysicalNics(allNics);
            Dictionary<string, string> apps = EnvironmentDiscovery.DiscoverProtectedApps();

            string[] keyApps = new string[] { "Edge", "Firefox", "PowerShell", "Curl" };
            foreach (string k in keyApps)
            {
                if (!apps.ContainsKey(k)) continue;
                string exe = apps[k];
                foreach (NetworkInterface pnic in physNics)
                {
                    if (!HasActiveOutboundBlock(fwEntries, exe, pnic.Id))
                        issues.Add(k + " 未锁 " + pnic.Name);
                }
            }

            NetworkInterface activePhys = EnvironmentDiscovery.GetActivePhysicalNic(allNics);
            string physIp = EnvironmentDiscovery.GetIpv4(activePhys);
            string curlPath = apps.ContainsKey("Curl") ? apps["Curl"] : Path.Combine(Environment.SystemDirectory, "curl.exe");
            string probeNote = "无活跃物理 IPv4";
            if (!string.IsNullOrEmpty(physIp) && File.Exists(curlPath))
            {
                Stopwatch sw = Stopwatch.StartNew();
                int code;
                RunHiddenProcessWithExit(curlPath, "-4 -sS --interface " + physIp + " --max-time 2 https://1.1.1.1/", 3000, out code);
                sw.Stop();
                if (code == 0)
                    issues.Add("实测 curl 绑物理网卡 " + physIp + " 可直连外网！");
                else
                    probeNote = string.Format("curl 绑 {0} 直连被内核拦截 ({1}ms, code={2})", physIp, sw.ElapsedMilliseconds, code);
            }

            if (issues.Count == 0)
            {
                return new CheckItemResult
                {
                    Id = "kernel_live",
                    Category = CheckCategory.Device,
                    Title = "物理网卡内核拦截实测",
                    Status = CheckStatus.Pass,
                    Summary = "内核秒拒 · 终端与浏览器已锁",
                    Detail = "已发现的浏览器与终端均已锁定全部物理网卡；实时对抗测试：" + probeNote + "。"
                };
            }

            return new CheckItemResult
            {
                Id = "kernel_live",
                Category = CheckCategory.Device,
                Title = "物理网卡内核拦截实测",
                Status = CheckStatus.Fail,
                Summary = issues[0],
                Detail = string.Join("；", issues.ToArray()),
                CanAutoFix = true,
                NeedsAdminFix = true
            };
        }

        // ==================== 14. Microsoft Store Auto-Update ====================
        private static CheckItemResult CheckStoreAutoUpdate(ClaudeInstallInfo claudeInfo)
        {
            if (claudeInfo.Installed && !claudeInfo.IsMsixStore)
            {
                return new CheckItemResult
                {
                    Id = "store_update",
                    Category = CheckCategory.Device,
                    Title = "商店自动更新防破坏保护",
                    Status = CheckStatus.Pass,
                    Summary = "独立安装包版（无需锁商店）",
                    Detail = "当前 Claude 非 Microsoft Store MSIX 版，不受商店自动更新路径变更影响。"
                };
            }

            int? homeVal = ReadDword(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsStore\WindowsUpdate", "AutoDownload");
            int? polVal = ReadDword(Registry.LocalMachine, @"SOFTWARE\Policies\Microsoft\WindowsStore", "AutoDownload");

            if (homeVal == 2 && polVal == 2)
            {
                return new CheckItemResult
                {
                    Id = "store_update",
                    Category = CheckCategory.Device,
                    Title = "商店自动更新防破坏保护",
                    Status = CheckStatus.Pass,
                    Summary = "双保险 AutoDownload = 2",
                    Detail = "已关闭 Microsoft Store 自动更新，防止 MSIX Claude 后台升级后路径变化导致防火墙规则失效。"
                };
            }

            return new CheckItemResult
            {
                Id = "store_update",
                Category = CheckCategory.Device,
                Title = "商店自动更新防破坏保护",
                Status = CheckStatus.Fail,
                Summary = "商店自动更新未完全锁定",
                Detail = string.Format("WindowsUpdate={0}，Policy={1}（均需为 2）。", homeVal.HasValue ? homeVal.Value.ToString() : "空", polVal.HasValue ? polVal.Value.ToString() : "空"),
                CanAutoFix = true,
                NeedsAdminFix = true
            };
        }

        // ==================== 15. Exact City Timezone & Clock Drift ====================
        private static CheckItemResult CheckTimezoneAndClock(RegionProfile region, DateTime? serverUtc)
        {
            var issues = new List<string>();
            string tzId = TimeZoneInfo.Local.Id;

            if (region != null && region.AllowedWindowsTimeZones != null && region.AllowedWindowsTimeZones.Length > 0)
            {
                bool tzMatch = region.AllowedWindowsTimeZones.Any(delegate(string a)
                {
                    return string.Equals(tzId, a, StringComparison.OrdinalIgnoreCase);
                });
                if (!tzMatch)
                    issues.Add(string.Format("时区与 {0} ({1}) 不符，应为 {2}", region.CountryCode, region.CityHint, region.WindowsTimeZoneId));
            }
            else if (string.Equals(tzId, "China Standard Time", StringComparison.OrdinalIgnoreCase))
            {
                issues.Add("系统时区仍为中国标准时间");
            }

            double driftSec = 0;
            if (serverUtc.HasValue)
            {
                driftSec = Math.Abs((DateTime.UtcNow - serverUtc.Value).TotalSeconds);
                if (driftSec > 60)
                    issues.Add(string.Format("系统时钟偏差过大 ({0:F0}s)", driftSec));
            }

            if (issues.Count == 0)
            {
                string driftText = serverUtc.HasValue ? string.Format("误差 {0:F1}s", driftSec) : "时钟正常";
                string ianaLabel = (region != null && !string.IsNullOrEmpty(region.IanaTimeZone)) ? region.IanaTimeZone : tzId;
                return new CheckItemResult
                {
                    Id = "tz_clock",
                    Category = CheckCategory.Device,
                    Title = "出口城市精确时区与时钟同步",
                    Status = CheckStatus.Pass,
                    Summary = ianaLabel + " · " + driftText,
                    Detail = string.Format("Windows 时区={0}（严格匹配出口 {1} {2} / {3}），与服务器 UTC {4}。",
                        tzId, region != null ? region.CountryCode : "", region != null ? region.CityHint : "", ianaLabel, driftText)
                };
            }

            return new CheckItemResult
            {
                Id = "tz_clock",
                Category = CheckCategory.Device,
                Title = "出口城市精确时区与时钟同步",
                Status = CheckStatus.Fail,
                Summary = issues[0],
                Detail = string.Join("；", issues.ToArray()),
                CanAutoFix = true,
                NeedsAdminFix = true
            };
        }

        // ==================== 16. Claude Security, WebRTC & Startup ====================
        private static CheckItemResult CheckClaudeAndBrowserSecurity(ClaudeInstallInfo claudeInfo)
        {
            var issues = new List<string>();
            bool needsAdmin = false;

            string webrtcPol = ReadString(Registry.LocalMachine, @"SOFTWARE\Policies\Microsoft\Edge", "WebRtcIPHandling");
            if (!string.Equals(webrtcPol, "disable_non_proxied_udp", StringComparison.OrdinalIgnoreCase))
            {
                issues.Add("Edge WebRTC 策略未锁定");
                needsAdmin = true;
            }

            string edgeLs = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                @"Microsoft\Edge\User Data\Local State");
            if (File.Exists(edgeLs))
            {
                string raw = ReadTextSafe(edgeLs);
                Match m = Regex.Match(raw, "\"dns_over_https\"\\s*:\\s*\\{[^\\}]*\"mode\"\\s*:\\s*\"([^\"]+)\"");
                if (m.Success && !string.Equals(m.Groups[1].Value, "off", StringComparison.OrdinalIgnoreCase))
                    issues.Add("Edge DoH 未关闭 (" + m.Groups[1].Value + ")");
            }

            if (!string.IsNullOrEmpty(claudeInfo.UserDataDir))
            {
                string desktopCfg = Path.Combine(claudeInfo.UserDataDir, "claude_desktop_config.json");
                if (File.Exists(desktopCfg))
                {
                    string raw = ReadTextSafe(desktopCfg);
                    if (Regex.IsMatch(raw, "\"(coworkScheduledTasksEnabled|ccdScheduledTasksEnabled)\"\\s*:\\s*true", RegexOptions.IgnoreCase))
                        issues.Add("Claude 存在后台定时任务开启");
                }
            }

            if (claudeInfo.IsMsixStore)
            {
                int? startupState = ReadDword(Registry.CurrentUser,
                    @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData\Claude_pzs8sxrjxfjjc\ClaudeStartup",
                    "State");
                if (startupState == 2)
                    issues.Add("Claude 开机自启已开启");
            }

            using (RegistryKey runKey = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run"))
            {
                if (runKey != null)
                {
                    foreach (string vn in runKey.GetValueNames())
                    {
                        string val = runKey.GetValue(vn) as string ?? "";
                        if (val.IndexOf("claude", StringComparison.OrdinalIgnoreCase) >= 0)
                            issues.Add("HKCU\\Run 含 Claude 自启: " + vn);
                    }
                }
            }

            string coworkNote = "CoworkVM 未运行";
            try
            {
                using (var sc = new ServiceController("CoworkVMService"))
                {
                    if (sc.Status == ServiceControllerStatus.Running)
                        coworkNote = "CoworkVM 运行中（切勿关代理）";
                }
            }
            catch { }

            if (issues.Count == 0)
            {
                return new CheckItemResult
                {
                    Id = "claude_sec",
                    Category = CheckCategory.Device,
                    Title = "Claude 安全策略与 WebRTC",
                    Status = CheckStatus.Pass,
                    Summary = "WebRTC 锁死 · 无自启 · " + coworkNote,
                    Detail = "Edge WebRTC=disable_non_proxied_udp，DoH=off，Claude 无后台定时任务与开机自启，" + coworkNote + "。"
                };
            }

            return new CheckItemResult
            {
                Id = "claude_sec",
                Category = CheckCategory.Device,
                Title = "Claude 安全策略与 WebRTC",
                Status = CheckStatus.Fail,
                Summary = issues[0],
                Detail = string.Join("；", issues.ToArray()),
                CanAutoFix = true,
                NeedsAdminFix = needsAdmin
            };
        }

        // ==================== 17. Deep IP-to-Language Advisory (NON-BLOCKING WARN!) ====================
        private static CheckItemResult CheckLanguageAdvisory(RegionProfile region, ClaudeInstallInfo claudeInfo)
        {
            string targetBcp = region != null ? region.FullBcp47Locale : "en-US";
            string targetPak = region != null ? region.ClaudePakLocale : "en-US";
            string country = region != null ? region.CountryCode : "US";
            string fbTag = (region != null && region.UsedEnglishFallback) ? " [无该国语言包->默认英语]" : "";

            var mismatches = new List<string>();
            var detailParts = new List<string>();
            detailParts.Add(string.Format("出口 {0} ({1}) 对应推荐语言：{2}{3}",
                country, region != null ? region.CityHint : "", region != null ? region.LanguageDisplay : targetBcp, fbTag));

            // 1. Claude config.json locale
            string claudeLoc = "(未设置)";
            if (!string.IsNullOrEmpty(claudeInfo.UserDataDir))
            {
                string cfgPath = Path.Combine(claudeInfo.UserDataDir, "config.json");
                if (File.Exists(cfgPath))
                {
                    Match m = Regex.Match(ReadTextSafe(cfgPath), "\"locale\"\\s*:\\s*\"([^\"]+)\"");
                    if (m.Success)
                    {
                        claudeLoc = m.Groups[1].Value;
                        if (!RegionMatcher.LocaleMatches(claudeLoc, targetBcp, targetPak))
                            mismatches.Add("Claude=" + claudeLoc);
                    }
                }
                string sentryPath = Path.Combine(claudeInfo.UserDataDir, @"sentry\scope_v3.json");
                if (File.Exists(sentryPath))
                {
                    Match sm = Regex.Match(ReadTextSafe(sentryPath), "\"culture\"\\s*:\\s*\\{[^\\}]*\"locale\"\\s*:\\s*\"([^\"]+)\"");
                    if (sm.Success) detailParts.Add("Sentry=" + sm.Groups[1].Value);
                }
            }
            detailParts.Add("Claude=" + claudeLoc);

            // 2. Edge & Chrome Accept-Language
            var chromiumBrowsers = new Tuple<string, string>[]
            {
                Tuple.Create("Edge", Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Microsoft\Edge\User Data\Default\Preferences")),
                Tuple.Create("Chrome", Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Google\Chrome\User Data\Default\Preferences"))
            };
            foreach (var cb in chromiumBrowsers)
            {
                if (!File.Exists(cb.Item2)) continue;
                Match m = Regex.Match(ReadTextSafe(cb.Item2), "\"accept_languages\"\\s*:\\s*\"([^\"]+)\"");
                if (m.Success)
                {
                    string val = m.Groups[1].Value;
                    string first = val.Split(',')[0].Trim();
                    detailParts.Add(cb.Item1 + "=" + val);
                    if (Regex.IsMatch(val, "zh-CN|zh-TW|zh-Hans", RegexOptions.IgnoreCase) ||
                        !RegionMatcher.LocaleMatches(first, targetBcp, targetPak))
                    {
                        mismatches.Add(cb.Item1 + "=" + first);
                    }
                }
            }

            // 3. Firefox Accept-Language / Locale (checks user.js override first, then prefs.js)
            string ffRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"Mozilla\Firefox\Profiles");
            if (Directory.Exists(ffRoot))
            {
                try
                {
                    foreach (string dir in Directory.GetDirectories(ffRoot))
                    {
                        string ujs = Path.Combine(dir, "user.js");
                        string prefs = Path.Combine(dir, "prefs.js");
                        if (!File.Exists(prefs) && !File.Exists(ujs)) continue;
                        string combinedFf = (File.Exists(ujs) ? ReadTextSafe(ujs) : "") + "\n" + (File.Exists(prefs) ? ReadTextSafe(prefs) : "");
                        Match mAcc = Regex.Match(combinedFf, "user_pref\\(\"intl\\.accept_languages\",\\s*\"([^\"]+)\"\\);");
                        Match mLoc = Regex.Match(combinedFf, "user_pref\\(\"intl\\.locale\\.requested\",\\s*\"([^\"]+)\"\\);");
                        Match m = mAcc.Success ? mAcc : mLoc;
                        if (m.Success)
                        {
                            string val = m.Groups[1].Value;
                            string first = val.Split(',')[0].Trim();
                            detailParts.Add("Firefox=" + val);
                            if (Regex.IsMatch(val, "zh-CN|zh-TW|zh-Hans", RegexOptions.IgnoreCase) ||
                                !RegionMatcher.LocaleMatches(first, targetBcp, targetPak))
                            {
                                mismatches.Add("Firefox=" + first);
                            }
                            break;
                        }
                    }
                }
                catch { }
            }

            // 4. OS Culture (informational)
            string osCulture = CultureInfo.CurrentCulture.Name;
            detailParts.Add("OS区域=" + osCulture);
            if (!RegionMatcher.LocaleMatches(osCulture, targetBcp, targetPak))
                detailParts.Add("（提示：Windows 区域格式为 " + osCulture + "，不影响进入）");

            if (mismatches.Count == 0)
            {
                return new CheckItemResult
                {
                    Id = "lang_match",
                    Category = CheckCategory.Device,
                    Title = "语言与出口国家一致性（提醒）",
                    Status = CheckStatus.Pass,
                    Summary = string.Format("全对齐 {0} ({1})", targetBcp, country),
                    Detail = string.Join("；", detailParts.ToArray())
                };
            }

            // Advisory ONLY (CheckStatus.Warn) -> NEVER blocks entering Claude Desktop!
            return new CheckItemResult
            {
                Id = "lang_match",
                Category = CheckCategory.Device,
                Title = "语言与出口国家一致性（提醒）",
                Status = CheckStatus.Warn,
                Summary = string.Format("提醒：推荐 {0}（当前 {1}）", targetPak, mismatches[0]),
                Detail = string.Join("；", detailParts.ToArray()) + "。此项仅为提醒，不阻拦进入；如需严格对齐，可点「同步语言」。",
                CanAutoFix = true,
                NeedsAdminFix = false
            };
        }

        // ==================== Network Protocol Helpers ====================
        private static TraceResult FetchCloudflareTrace(string url)
        {
            var tr = new TraceResult();
            Stopwatch sw = Stopwatch.StartNew();
            try
            {
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
                req.Method = "GET";
                req.Timeout = 4500;
                req.ReadWriteTimeout = 4500;
                req.Proxy = null;
                req.UserAgent = "ClaudeDoor-Guard/3.0";
                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                {
                    sw.Stop();
                    tr.ElapsedMs = sw.ElapsedMilliseconds;
                    string dateHdr = resp.Headers["Date"];
                    DateTime parsedDate;
                    if (!string.IsNullOrEmpty(dateHdr) &&
                        DateTime.TryParse(dateHdr, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out parsedDate))
                    {
                        tr.ServerUtc = parsedDate;
                    }
                    using (Stream s = resp.GetResponseStream())
                    using (var sr = new StreamReader(s, Encoding.UTF8))
                    {
                        string body = sr.ReadToEnd();
                        foreach (string line in body.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                        {
                            int idx = line.IndexOf('=');
                            if (idx <= 0) continue;
                            string k = line.Substring(0, idx).Trim();
                            string v = line.Substring(idx + 1).Trim();
                            if (k == "ip") tr.Ip = v;
                            else if (k == "colo") tr.Colo = v;
                            else if (k == "loc") tr.Loc = v;
                        }
                        tr.Ok = !string.IsNullOrEmpty(tr.Ip) && !string.IsNullOrEmpty(tr.Loc);
                    }
                }
            }
            catch (Exception ex)
            {
                sw.Stop();
                tr.Error = ex.Message;
            }
            return tr;
        }

        private static string FetchBilibiliExitIp()
        {
            string json = HttpGetString("https://api.bilibili.com/x/web-interface/zone", 3800);
            return string.IsNullOrEmpty(json) ? null : ExtractJsonString(json, "addr");
        }

        private static string LookupCountryQuick(string ip)
        {
            if (string.IsNullOrEmpty(ip)) return null;
            string json = HttpGetString("http://ip-api.com/json/" + ip + "?fields=countryCode", 3000);
            return string.IsNullOrEmpty(json) ? null : ExtractJsonString(json, "countryCode");
        }

        private static Tuple<bool, string> CheckProxyHeaders()
        {
            string body = HttpGetString("https://httpbin.org/headers", 3500);
            if (string.IsNullOrEmpty(body))
                body = HttpGetString("https://postman-echo.com/headers", 3500);
            if (string.IsNullOrEmpty(body))
                return Tuple.Create(false, (string)null);

            var found = new List<string>();
            foreach (string h in new string[] { "Via", "X-Forwarded-For", "Forwarded", "Proxy-Connection", "X-Real-Ip" })
            {
                if (Regex.IsMatch(body, "\"" + h + "\"", RegexOptions.IgnoreCase))
                    found.Add(h);
            }
            return Tuple.Create(true, found.Count > 0 ? string.Join(", ", found.ToArray()) : null);
        }

        private static string HttpGetString(string url, int timeoutMs)
        {
            try
            {
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
                req.Method = "GET";
                req.Timeout = timeoutMs;
                req.ReadWriteTimeout = timeoutMs;
                req.Proxy = null;
                req.UserAgent = "ClaudeDoor-Guard/3.0";
                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                using (Stream s = resp.GetResponseStream())
                using (var sr = new StreamReader(s, Encoding.UTF8))
                    return sr.ReadToEnd();
            }
            catch { return null; }
        }

        private static string ProbeStun(string ip, int port, int timeoutMs)
        {
            try
            {
                byte[] req = new byte[] {
                    0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42,
                    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC
                };
                using (var udp = new UdpClient())
                {
                    udp.Client.ReceiveTimeout = timeoutMs;
                    udp.Send(req, req.Length, ip, port);
                    IPEndPoint ep = new IPEndPoint(IPAddress.Any, 0);
                    byte[] resp = udp.Receive(ref ep);
                    int i = 20;
                    while (i + 4 <= resp.Length)
                    {
                        int type = (resp[i] << 8) | resp[i + 1];
                        int len = (resp[i + 2] << 8) | resp[i + 3];
                        if (type == 0x0020 && len >= 8 && i + 12 <= resp.Length && resp[i + 5] == 1)
                            return string.Format("{0}.{1}.{2}.{3}", resp[i + 8] ^ 0x21, resp[i + 9] ^ 0x12, resp[i + 10] ^ 0xA4, resp[i + 11] ^ 0x42);
                        if (type == 0x0001 && len >= 8 && i + 12 <= resp.Length && resp[i + 5] == 1)
                            return string.Format("{0}.{1}.{2}.{3}", resp[i + 8], resp[i + 9], resp[i + 10], resp[i + 11]);
                        i += 4 + ((len + 3) & ~3);
                    }
                }
            }
            catch { }
            return null;
        }

        private static List<string> QueryDnsTxtUdp(string dnsServerIp, string domain, int timeoutMs)
        {
            var results = new List<string>();
            try
            {
                byte[] query = BuildDnsTxtQuery(domain);
                using (var udp = new UdpClient())
                {
                    udp.Client.ReceiveTimeout = timeoutMs;
                    udp.Client.SendTimeout = timeoutMs;
                    udp.Send(query, query.Length, dnsServerIp, 53);
                    IPEndPoint remote = new IPEndPoint(IPAddress.Any, 0);
                    byte[] resp = udp.Receive(ref remote);
                    ParseDnsTxtResponse(resp, results);
                }
            }
            catch { }
            return results;
        }

        private static List<string> QueryDnsTxtTcp(string dnsServerIp, string domain, int timeoutMs)
        {
            var results = new List<string>();
            try
            {
                byte[] query = BuildDnsTxtQuery(domain);
                byte[] frame = new byte[query.Length + 2];
                frame[0] = (byte)(query.Length >> 8);
                frame[1] = (byte)(query.Length & 0xFF);
                Buffer.BlockCopy(query, 0, frame, 2, query.Length);

                using (var tcp = new TcpClient())
                {
                    IAsyncResult ar = tcp.BeginConnect(dnsServerIp, 53, null, null);
                    using (ar.AsyncWaitHandle)
                    {
                        if (!ar.AsyncWaitHandle.WaitOne(timeoutMs, false)) return results;
                        tcp.EndConnect(ar);
                    }
                    NetworkStream ns = tcp.GetStream();
                    ns.ReadTimeout = timeoutMs;
                    ns.WriteTimeout = timeoutMs;
                    ns.Write(frame, 0, frame.Length);

                    byte[] lenBuf = ReadExact(ns, 2);
                    if (lenBuf == null) return results;
                    int respLen = (lenBuf[0] << 8) | lenBuf[1];
                    if (respLen <= 0 || respLen > 4096) return results;
                    byte[] resp = ReadExact(ns, respLen);
                    if (resp != null) ParseDnsTxtResponse(resp, results);
                }
            }
            catch { }
            return results;
        }

        private static byte[] ReadExact(NetworkStream ns, int count)
        {
            byte[] buf = new byte[count];
            int offset = 0;
            while (offset < count)
            {
                int n = ns.Read(buf, offset, count - offset);
                if (n <= 0) return null;
                offset += n;
            }
            return buf;
        }

        private static byte[] BuildDnsTxtQuery(string domain)
        {
            var buf = new List<byte>();
            ushort txid = (ushort)(Environment.TickCount & 0xFFFF);
            buf.Add((byte)(txid >> 8)); buf.Add((byte)(txid & 0xFF));
            buf.Add(0x01); buf.Add(0x00);
            buf.Add(0x00); buf.Add(0x01);
            buf.Add(0x00); buf.Add(0x00);
            buf.Add(0x00); buf.Add(0x00);
            buf.Add(0x00); buf.Add(0x00);
            foreach (string label in domain.Split('.'))
            {
                byte[] lb = Encoding.ASCII.GetBytes(label);
                buf.Add((byte)lb.Length);
                buf.AddRange(lb);
            }
            buf.Add(0x00);
            buf.Add(0x00); buf.Add(0x10);
            buf.Add(0x00); buf.Add(0x01);
            return buf.ToArray();
        }

        private static void ParseDnsTxtResponse(byte[] resp, List<string> output)
        {
            if (resp == null || resp.Length < 12) return;
            int qdCount = (resp[4] << 8) | resp[5];
            int anCount = (resp[6] << 8) | resp[7];
            int pos = 12;
            for (int q = 0; q < qdCount; q++) { pos = SkipDnsName(resp, pos) + 4; if (pos > resp.Length) return; }
            for (int a = 0; a < anCount; a++)
            {
                pos = SkipDnsName(resp, pos);
                if (pos + 10 > resp.Length) return;
                int rtype = (resp[pos] << 8) | resp[pos + 1];
                int rdlen = (resp[pos + 8] << 8) | resp[pos + 9];
                pos += 10;
                if (pos + rdlen > resp.Length) return;
                if (rtype == 16)
                {
                    int end = pos + rdlen, p = pos;
                    var parts = new List<string>();
                    while (p < end)
                    {
                        int slen = resp[p++];
                        if (p + slen > end) break;
                        parts.Add(Encoding.UTF8.GetString(resp, p, slen));
                        p += slen;
                    }
                    if (parts.Count > 0) output.Add(string.Join(" ", parts.ToArray()));
                }
                pos += rdlen;
            }
        }

        private static int SkipDnsName(byte[] resp, int pos)
        {
            while (pos < resp.Length)
            {
                byte len = resp[pos];
                if (len == 0) return pos + 1;
                if ((len & 0xC0) == 0xC0) return pos + 2;
                pos += 1 + len;
            }
            return resp.Length;
        }

        private static string ExtractTxtTag(List<string> records, string key)
        {
            foreach (string rec in records)
            {
                string t = rec.Trim();
                if (t.StartsWith(key + " ", StringComparison.OrdinalIgnoreCase))
                    return t.Substring(key.Length + 1).Trim();
            }
            return null;
        }

        private static string ExtractGoogleEcs(List<string> records)
        {
            foreach (string rec in records)
            {
                Match m = Regex.Match(rec, @"edns0-client-subnet\s+([0-9\.]+/[0-9]+)", RegexOptions.IgnoreCase);
                if (m.Success) return m.Groups[1].Value;
            }
            return null;
        }

        private static List<FirewallEntry> ReadFirewallEntries()
        {
            var list = new List<FirewallEntry>();
            using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"))
            {
                if (k == null) return list;
                foreach (string vn in k.GetValueNames())
                {
                    string raw = k.GetValue(vn) as string;
                    if (string.IsNullOrEmpty(raw)) continue;
                    var e = new FirewallEntry();
                    foreach (string part in raw.Split('|'))
                    {
                        int eq = part.IndexOf('=');
                        if (eq <= 0) continue;
                        string key = part.Substring(0, eq);
                        string val = part.Substring(eq + 1);
                        if (key == "Action") e.Action = val;
                        else if (key == "Active") e.Active = val;
                        else if (key == "Dir") e.Dir = val;
                        else if (key == "IF") e.InterfaceGuid = val;
                        else if (key == "App") e.App = val;
                        else if (key == "Name") e.Name = val;
                    }
                    list.Add(e);
                }
            }
            return list;
        }

        private static bool HasActiveOutboundBlock(List<FirewallEntry> entries, string appPath, string nicGuid)
        {
            foreach (FirewallEntry e in entries)
            {
                if (string.Equals(e.Action, "Block", StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(e.Active, "TRUE", StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(e.Dir, "Out", StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(e.App, appPath, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(e.InterfaceGuid, nicGuid, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }

        private static string ExtractJsonString(string json, string key)
        {
            Match m = Regex.Match(json, "\"" + Regex.Escape(key) + "\"\\s*:\\s*\"([^\"]*)\"");
            return m.Success ? m.Groups[1].Value : null;
        }

        private static bool? ExtractJsonBool(string json, string key)
        {
            Match m = Regex.Match(json, "\"" + Regex.Escape(key) + "\"\\s*:\\s*(true|false)", RegexOptions.IgnoreCase);
            if (!m.Success) return null;
            return string.Equals(m.Groups[1].Value, "true", StringComparison.OrdinalIgnoreCase);
        }

        private static string GetPrefix24(string ip)
        {
            if (string.IsNullOrEmpty(ip)) return null;
            string[] parts = ip.Split('.');
            return parts.Length == 4 ? (parts[0] + "." + parts[1] + "." + parts[2] + ".") : null;
        }

        private static bool MatchesPrefix(string value, string prefix24)
        {
            return !string.IsNullOrEmpty(value) && !string.IsNullOrEmpty(prefix24) && value.StartsWith(prefix24);
        }

        private static string StripCidr(string value)
        {
            if (string.IsNullOrEmpty(value)) return null;
            int slash = value.IndexOf('/');
            return slash > 0 ? value.Substring(0, slash) : value;
        }

        private static int? ReadDword(RegistryKey root, string path, string name)
        {
            try
            {
                using (RegistryKey k = root.OpenSubKey(path))
                {
                    if (k == null) return null;
                    object v = k.GetValue(name);
                    if (v is int) return (int)v;
                }
            }
            catch { }
            return null;
        }

        private static string ReadString(RegistryKey root, string path, string name)
        {
            try
            {
                using (RegistryKey k = root.OpenSubKey(path))
                {
                    if (k == null) return null;
                    return k.GetValue(name) as string;
                }
            }
            catch { }
            return null;
        }

        internal static string ReadTextSafe(string path)
        {
            try
            {
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (var sr = new StreamReader(fs, Encoding.UTF8))
                    return sr.ReadToEnd();
            }
            catch { return ""; }
        }

        private static string RunHiddenProcess(string exe, string args, int timeoutMs)
        {
            int code;
            return RunHiddenProcessWithExit(exe, args, timeoutMs, out code);
        }

        private static string RunHiddenProcessWithExit(string exe, string args, int timeoutMs, out int exitCode)
        {
            exitCode = -1;
            try
            {
                var psi = new ProcessStartInfo(exe, args)
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                using (Process p = Process.Start(psi))
                {
                    Task<string> tOut = p.StandardOutput.ReadToEndAsync();
                    Task<string> tErr = p.StandardError.ReadToEndAsync();
                    if (!p.WaitForExit(timeoutMs))
                    {
                        try { p.Kill(); } catch { }
                        return "";
                    }
                    Task.WaitAll(new Task[] { tOut, tErr }, 1000);
                    exitCode = p.ExitCode;
                    string stdout = tOut.Status == TaskStatus.RanToCompletion ? tOut.Result : "";
                    string stderr = tErr.Status == TaskStatus.RanToCompletion ? tErr.Result : "";
                    return string.IsNullOrEmpty(stdout) ? stderr : stdout;
                }
            }
            catch { return ""; }
        }
    }
}
