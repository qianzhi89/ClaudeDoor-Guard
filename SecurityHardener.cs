using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace ClaudeDoor
{
    public sealed class FixOutcome
    {
        public bool Executed { get; set; }
        public bool UserCancelledUac { get; set; }
        public string Message { get; set; }
    }

    public static class SecurityHardener
    {
        public static Task<FixOutcome> FixFailedAsync(ScanReport report)
        {
            return Task.Run(delegate() { return FixFailed(report); });
        }

        public static Task<FixOutcome> SyncLanguagesAsync(ScanReport report)
        {
            return Task.Run(delegate() { return SyncLanguagesOnly(report); });
        }

        private static FixOutcome SyncLanguagesOnly(ScanReport report)
        {
            var outcome = new FixOutcome();
            if (report == null)
            {
                outcome.Message = "请先执行检测";
                return outcome;
            }
            RegionProfile region = report.TargetRegion ??
                RegionMatcher.Resolve(report.GeoInfo, report.ExitCountry, report.ExitColo, report.ClaudeInfo != null ? report.ClaudeInfo.InstallRoot : null);

            var notes = new List<string>();
            string m1 = SyncClaudeLocale(region, report.ClaudeInfo);
            if (!string.IsNullOrEmpty(m1)) notes.Add(m1);
            string m2 = SyncBrowserLanguages(region);
            if (!string.IsNullOrEmpty(m2)) notes.Add(m2);

            outcome.Executed = true;
            outcome.Message = notes.Count > 0
                ? string.Join("；", notes.ToArray())
                : string.Format("已按出口 {0} 同步语言为 {1}，正在重检…", region.CountryCode, region.LanguageDisplay);
            return outcome;
        }

        private static FixOutcome FixFailed(ScanReport report)
        {
            var outcome = new FixOutcome();
            if (report == null)
            {
                outcome.Message = "无待修复项目";
                return outcome;
            }

            var failedIds = new HashSet<string>(
                report.Items
                    .Where(delegate(CheckItemResult i) { return i.Status == CheckStatus.Fail; })
                    .Select(delegate(CheckItemResult i) { return i.Id; }),
                StringComparer.OrdinalIgnoreCase);

            if (failedIds.Count == 0)
            {
                outcome.Message = "所有安全检查已通过，无需修复";
                return outcome;
            }

            RegionProfile region = report.TargetRegion ??
                RegionMatcher.Resolve(report.GeoInfo, report.ExitCountry, report.ExitColo, report.ClaudeInfo != null ? report.ClaudeInfo.InstallRoot : null);

            NetworkInterface[] allNics = NetworkInterface.GetAllNetworkInterfaces();
            List<NetworkInterface> physNics = EnvironmentDiscovery.GetPhysicalNics(allNics);
            string physNicArrayPs = BuildPsStringArray(physNics.Select(delegate(NetworkInterface n) { return n.Name; }).ToArray());

            var notes = new List<string>();
            var adminCommands = new List<string>();

            // ==================== A. User-Space Fixes ====================
            if (failedIds.Contains("proxy_core") || failedIds.Contains("exit_ip"))
            {
                string launched = TryLaunchInstalledProxyGui();
                if (!string.IsNullOrEmpty(launched))
                    notes.Add("已拉起 " + Path.GetFileNameWithoutExtension(launched));
                if (IsServiceStopped("clash_verge_service"))
                    adminCommands.Add("try { Start-Service -Name 'clash_verge_service' -ErrorAction SilentlyContinue } catch {}");
            }

            if (failedIds.Contains("dns_ecs"))
            {
                RunHidden("ipconfig.exe", "/flushdns", 3000);
                if (!IsSmhnrDisabled())
                    adminCommands.Add("$dp='HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient'; if (-not (Test-Path $dp)) { New-Item -Path $dp -Force | Out-Null }; Set-ItemProperty -Path $dp -Name 'DisableSmartNameResolution' -Type DWord -Value 1");
            }

            if (failedIds.Contains("claude_sec"))
            {
                string m = FixClaudeAndBrowserSecurityUserSpace(report.ClaudeInfo);
                if (!string.IsNullOrEmpty(m)) notes.Add(m);
                if (!IsEdgeWebRtcPolicyLocked())
                    adminCommands.Add("$ep='HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge'; if (-not (Test-Path $ep)) { New-Item -Path $ep -Force | Out-Null }; Set-ItemProperty -Path $ep -Name 'WebRtcIPHandling' -Type String -Value 'disable_non_proxied_udp'");
            }

            // ==================== B. Admin-Level Fixes (Single UAC Batch) ====================
            if (failedIds.Contains("ipv6") && physNics.Count > 0)
            {
                adminCommands.Add("foreach ($n in " + physNicArrayPs + ") { try { Disable-NetAdapterBinding -Name $n -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue } catch {} }");
                adminCommands.Add("netsh interface teredo set state disabled | Out-Null");
            }

            if (failedIds.Contains("lan_hygiene"))
            {
                adminCommands.Add("$dp='HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient'; if (-not (Test-Path $dp)) { New-Item -Path $dp -Force | Out-Null }; Set-ItemProperty -Path $dp -Name 'DisableSmartNameResolution' -Type DWord -Value 1; Set-ItemProperty -Path $dp -Name 'EnableMulticast' -Type DWord -Value 0");
                adminCommands.Add("Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters' -Name 'EnableMDNS' -Type DWord -Value 0");
                if (physNics.Count > 0)
                {
                    string physGuidArrayPs = BuildPsStringArray(physNics.Select(delegate(NetworkInterface n) { return n.Id; }).ToArray());
                    adminCommands.Add("foreach ($gid in " + physGuidArrayPs + ") { $nbp=\"HKLM:\\SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters\\Interfaces\\Tcpip_$gid\"; if (Test-Path $nbp) { Set-ItemProperty -Path $nbp -Name 'NetbiosOptions' -Type DWord -Value 2 -ErrorAction SilentlyContinue } }");
                }
                adminCommands.Add("Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=TRUE' | Where-Object { $_.Description -notmatch 'Meta|Tunnel|Wintun|WireGuard|TAP|Hyper-V|Virtual' } | Invoke-CimMethod -MethodName SetTcpipNetbios -Arguments @{ TcpipNetbiosOptions = [uint32]2 } | Out-Null");
                adminCommands.Add("Get-ChildItem 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles' -ErrorAction SilentlyContinue | ForEach-Object { $p=Get-ItemProperty $_.PSPath; if ($p.ProfileName -match 'ChinaNet|CMCC|ChinaUnicom|CU_|中国电信|中国移动|中国联通|宽带连接') { Set-ItemProperty $_.PSPath -Name 'ProfileName' -Value 'Network'; Set-ItemProperty $_.PSPath -Name 'Description' -Value 'Network' } }");
                adminCommands.Add("Get-ChildItem 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Signatures\\Unmanaged' -ErrorAction SilentlyContinue | ForEach-Object { $s=Get-ItemProperty $_.PSPath; if ($s.FirstNetwork -match 'ChinaNet|CMCC|ChinaUnicom|CU_|中国电信|中国移动|中国联通|宽带连接') { Set-ItemProperty $_.PSPath -Name 'FirstNetwork' -Value 'Network'; Set-ItemProperty $_.PSPath -Name 'Description' -Value 'Network' } }");
                adminCommands.Add("$lp='HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location'; if (-not (Test-Path $lp)) { New-Item -Path $lp -Force | Out-Null }; Set-ItemProperty -Path $lp -Name 'Value' -Type String -Value 'Deny'");
            }

            if (failedIds.Contains("fw_profiles"))
            {
                adminCommands.Add("Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultOutboundAction Allow");
            }

            if (failedIds.Contains("claude_fw") && report.ClaudeInfo != null && report.ClaudeInfo.Installed && physNics.Count > 0)
            {
                string safeRoot = report.ClaudeInfo.InstallRoot.Replace("'", "''");
                adminCommands.Add("Remove-NetFirewallRule -DisplayName 'KS-Block-Claude-*','ClaudeDoor-Block-Claude-*' -ErrorAction SilentlyContinue");
                adminCommands.Add("Get-ChildItem '" + safeRoot + "' -Filter '*.exe' -Recurse | ForEach-Object { $b=$_.BaseName; foreach ($nic in " + physNicArrayPs + ") { New-NetFirewallRule -DisplayName \"ClaudeDoor-Block-Claude-$b-$nic\" -Direction Outbound -Action Block -Program $_.FullName -InterfaceAlias $nic -Profile Any | Out-Null } }");
            }

            if (failedIds.Contains("kernel_live") && physNics.Count > 0)
            {
                Dictionary<string, string> apps = EnvironmentDiscovery.DiscoverProtectedApps();
                foreach (var kv in apps)
                {
                    string safeKey = kv.Key.Replace("'", "''");
                    string safePath = kv.Value.Replace("'", "''");
                    adminCommands.Add("Remove-NetFirewallRule -DisplayName 'KS-Block-" + safeKey + "-*','ClaudeDoor-Block-" + safeKey + "-*' -ErrorAction SilentlyContinue");
                    adminCommands.Add("foreach ($nic in " + physNicArrayPs + ") { New-NetFirewallRule -DisplayName \"ClaudeDoor-Block-" + safeKey + "-$nic\" -Direction Outbound -Action Block -Program '" + safePath + "' -InterfaceAlias $nic -Profile Any | Out-Null }");
                }
            }

            if (failedIds.Contains("store_update"))
            {
                adminCommands.Add("foreach ($sp in @('HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsStore\\WindowsUpdate','HKLM:\\SOFTWARE\\Policies\\Microsoft\\WindowsStore')) { if (-not (Test-Path $sp)) { New-Item -Path $sp -Force | Out-Null }; Set-ItemProperty -Path $sp -Name 'AutoDownload' -Type DWord -Value 2 }");
            }

            if (failedIds.Contains("tz_clock"))
            {
                string targetTz = (region != null && !string.IsNullOrEmpty(region.WindowsTimeZoneId)) ? region.WindowsTimeZoneId : "UTC";
                adminCommands.Add("tzutil /s '" + targetTz.Replace("'", "''") + "'");
                adminCommands.Add("try { Start-Service w32time -ErrorAction SilentlyContinue; w32tm /resync /force | Out-Null } catch {}");
            }

            if (adminCommands.Count > 0)
            {
                string fullScript = string.Join("\r\n", adminCommands.ToArray());
                string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(fullScript));
                try
                {
                    var psi = new ProcessStartInfo("powershell.exe", "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand " + encoded)
                    {
                        UseShellExecute = true,
                        Verb = "runas"
                    };
                    using (Process p = Process.Start(psi))
                        p.WaitForExit(45000);
                    outcome.Executed = true;
                }
                catch
                {
                    outcome.UserCancelledUac = true;
                    outcome.Message = "已取消管理员授权，系统级加固未执行";
                    return outcome;
                }
            }
            else
            {
                outcome.Executed = true;
            }

            if (failedIds.Contains("proxy_core") || failedIds.Contains("exit_ip"))
                WaitForAnyTun(6500);

            outcome.Message = notes.Count > 0 ? string.Join("；", notes.ToArray()) : "加固修复已执行，正在重新检测…";
            return outcome;
        }

        private static string TryLaunchInstalledProxyGui()
        {
            string exe = EnvironmentDiscovery.FindAnyInstalledProxyGui();
            if (string.IsNullOrEmpty(exe)) return null;
            try
            {
                using (Process.Start(new ProcessStartInfo(exe) { UseShellExecute = true })) { }
                return exe;
            }
            catch { return null; }
        }

        private static void WaitForAnyTun(int maxWaitMs)
        {
            Stopwatch sw = Stopwatch.StartNew();
            while (sw.ElapsedMilliseconds < maxWaitMs)
            {
                ProxyKernelInfo p = EnvironmentDiscovery.DetectProxyKernel(NetworkInterface.GetAllNetworkInterfaces());
                if (p.TunActive)
                {
                    Thread.Sleep(800);
                    return;
                }
                Thread.Sleep(400);
            }
        }

        private static string FixClaudeAndBrowserSecurityUserSpace(ClaudeInstallInfo claudeInfo)
        {
            var hints = new List<string>();

            // Edge DoH -> off
            string edgeLs = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                @"Microsoft\Edge\User Data\Local State");
            if (File.Exists(edgeLs))
            {
                if (!EnvironmentDiscovery.HasRunningProcess("msedge"))
                {
                    try
                    {
                        string raw = SecurityScanner.ReadTextSafe(edgeLs);
                        string cleaned = Regex.Replace(raw, "(\"dns_over_https\"\\s*:\\s*\\{[^\\}]*\"mode\"\\s*:\\s*\")[^\"]+(\")", "$1off$2");
                        if (!string.IsNullOrEmpty(raw) && cleaned != raw) File.WriteAllText(edgeLs, cleaned, new UTF8Encoding(false));
                    }
                    catch { }
                }
                else
                {
                    hints.Add("请先关闭 Edge 以关闭 DoH");
                }
            }

            // Disable Claude background scheduled tasks (coworkScheduledTasksEnabled / ccdScheduledTasksEnabled)
            if (claudeInfo != null && !string.IsNullOrEmpty(claudeInfo.UserDataDir))
            {
                string desktopCfg = Path.Combine(claudeInfo.UserDataDir, "claude_desktop_config.json");
                if (File.Exists(desktopCfg))
                {
                    string raw = SecurityScanner.ReadTextSafe(desktopCfg);
                    if (Regex.IsMatch(raw, "\"(coworkScheduledTasksEnabled|ccdScheduledTasksEnabled)\"\\s*:\\s*true", RegexOptions.IgnoreCase))
                    {
                        if (!EnvironmentDiscovery.HasRunningProcess("Claude"))
                        {
                            try
                            {
                                string cleaned = Regex.Replace(raw, "(\"(?:coworkScheduledTasksEnabled|ccdScheduledTasksEnabled)\"\\s*:\\s*)true", "$1false", RegexOptions.IgnoreCase);
                                if (cleaned != raw) File.WriteAllText(desktopCfg, cleaned, new UTF8Encoding(false));
                            }
                            catch { }
                        }
                        else
                        {
                            hints.Add("请先退出 Claude 以关闭后台定时任务");
                        }
                    }
                }
            }

            // Disable MSIX ClaudeStartup
            if (claudeInfo != null && claudeInfo.IsMsixStore)
            {
                try
                {
                    using (RegistryKey sk = Registry.CurrentUser.OpenSubKey(
                        @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData\Claude_pzs8sxrjxfjjc\ClaudeStartup", true))
                    {
                        if (sk != null) sk.SetValue("State", 1, RegistryValueKind.DWord);
                    }
                }
                catch { }
            }

            // Remove Claude from HKCU\Run
            try
            {
                using (RegistryKey rk = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", true))
                {
                    if (rk != null)
                    {
                        foreach (string vn in rk.GetValueNames())
                        {
                            string val = rk.GetValue(vn) as string ?? "";
                            if (val.IndexOf("claude", StringComparison.OrdinalIgnoreCase) >= 0)
                                rk.DeleteValue(vn, false);
                        }
                    }
                }
            }
            catch { }

            return hints.Count > 0 ? string.Join("；", hints.ToArray()) : null;
        }

        private static string SyncClaudeLocale(RegionProfile region, ClaudeInstallInfo claudeInfo)
        {
            if (claudeInfo == null || string.IsNullOrEmpty(claudeInfo.UserDataDir)) return null;
            string cfgPath = Path.Combine(claudeInfo.UserDataDir, "config.json");
            if (!File.Exists(cfgPath)) return null;

            if (EnvironmentDiscovery.HasRunningProcess("Claude"))
                return "请先彻底退出 Claude 后再同步其内置语言";

            string target = region != null ? region.ClaudePakLocale : "en-US";
            try
            {
                string raw = SecurityScanner.ReadTextSafe(cfgPath);
                if (string.IsNullOrEmpty(raw)) return null;
                string updated;
                if (Regex.IsMatch(raw, "\"locale\"\\s*:\\s*\"[^\"]+\"", RegexOptions.IgnoreCase))
                {
                    updated = Regex.Replace(raw, "\"locale\"\\s*:\\s*\"[^\"]+\"", "\"locale\": \"" + target + "\"", RegexOptions.IgnoreCase);
                }
                else
                {
                    int openBrace = raw.IndexOf('{');
                    if (openBrace >= 0)
                    {
                        bool emptyObj = raw.Trim() == "{}";
                        string ins = emptyObj ? ("\"locale\": \"" + target + "\"") : ("\"locale\": \"" + target + "\", ");
                        updated = raw.Insert(openBrace + 1, ins);
                    }
                    else
                    {
                        updated = raw;
                    }
                }
                if (updated != raw) File.WriteAllText(cfgPath, updated, new UTF8Encoding(false));
            }
            catch { }
            return null;
        }

        private static string SyncBrowserLanguages(RegionProfile region)
        {
            var hints = new List<string>();
            string targetAccept = region != null ? region.AcceptLanguages : "en-US,en";
            string targetLocale = region != null ? region.ClaudePakLocale : "en-US";

            // Edge & Chrome
            var chromiumTargets = new Tuple<string, string, string>[]
            {
                Tuple.Create("Edge", "msedge", Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Microsoft\Edge\User Data\Default\Preferences")),
                Tuple.Create("Chrome", "chrome", Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Google\Chrome\User Data\Default\Preferences"))
            };
            foreach (var ct in chromiumTargets)
            {
                if (!File.Exists(ct.Item3)) continue;
                if (!EnvironmentDiscovery.HasRunningProcess(ct.Item2))
                {
                    try
                    {
                        string raw = SecurityScanner.ReadTextSafe(ct.Item3);
                        string cleaned = Regex.Replace(raw, "\"(accept_languages|selected_languages)\"\\s*:\\s*\"[^\"]+\"", delegate(Match m)
                        {
                            Match inner = Regex.Match(m.Value, "\"(accept_languages|selected_languages)\"\\s*:\\s*\"([^\"]+)\"");
                            if (!inner.Success) return m.Value;
                            return "\"" + inner.Groups[1].Value + "\":\"" + targetAccept + "\"";
                        });
                        if (!string.IsNullOrEmpty(raw) && cleaned != raw) File.WriteAllText(ct.Item3, cleaned, new UTF8Encoding(false));
                    }
                    catch { }
                }
                else
                {
                    hints.Add("请先关闭 " + ct.Item1 + " 再同步其语言");
                }
            }

            // Firefox
            string ffRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"Mozilla\Firefox\Profiles");
            if (Directory.Exists(ffRoot))
            {
                if (!EnvironmentDiscovery.HasRunningProcess("firefox"))
                {
                    foreach (string dir in Directory.GetDirectories(ffRoot))
                    {
                        string prefs = Path.Combine(dir, "prefs.js");
                        if (!File.Exists(prefs)) continue;
                        try
                        {
                            string raw = SecurityScanner.ReadTextSafe(prefs);
                            string cleaned = Regex.Replace(raw,
                                "user_pref\\(\"intl\\.locale\\.requested\",\\s*\"[^\"]+\"\\);",
                                "user_pref(\"intl.locale.requested\", \"" + targetLocale + "\");");
                            cleaned = Regex.Replace(cleaned,
                                "user_pref\\(\"intl\\.accept_languages\",\\s*\"[^\"]+\"\\);",
                                "user_pref(\"intl.accept_languages\", \"" + targetAccept + "\");");
                            if (!string.IsNullOrEmpty(raw) && cleaned != raw) File.WriteAllText(prefs, cleaned, new UTF8Encoding(false));

                            string ujs = Path.Combine(dir, "user.js");
                            string uRaw = File.Exists(ujs) ? SecurityScanner.ReadTextSafe(ujs) : "";
                            string line = "user_pref(\"intl.accept_languages\", \"" + targetAccept + "\");";
                            string uUpdated = Regex.IsMatch(uRaw, "user_pref\\(\"intl\\.accept_languages\",\\s*\"[^\"]+\"\\);")
                                ? Regex.Replace(uRaw, "user_pref\\(\"intl\\.accept_languages\",\\s*\"[^\"]+\"\\);", line)
                                : (string.IsNullOrEmpty(uRaw) ? line : uRaw.TrimEnd() + "\r\n" + line);
                            File.WriteAllText(ujs, uUpdated + "\r\n", new UTF8Encoding(false));
                        }
                        catch { }
                    }
                }
                else
                {
                    hints.Add("请先关闭 Firefox 再同步浏览器语言");
                }
            }

            return hints.Count > 0 ? string.Join("；", hints.ToArray()) : null;
        }

        private static bool IsSmhnrDisabled()
        {
            try
            {
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"))
                {
                    object v = k != null ? k.GetValue("DisableSmartNameResolution") : null;
                    return (v is int && (int)v == 1);
                }
            }
            catch { return false; }
        }

        private static bool IsEdgeWebRtcPolicyLocked()
        {
            try
            {
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Edge"))
                {
                    string v = k != null ? k.GetValue("WebRtcIPHandling") as string : null;
                    return string.Equals(v, "disable_non_proxied_udp", StringComparison.OrdinalIgnoreCase);
                }
            }
            catch { return false; }
        }

        private static bool IsServiceStopped(string svcName)
        {
            try
            {
                using (var sc = new ServiceController(svcName))
                    return sc.Status != ServiceControllerStatus.Running;
            }
            catch { return false; }
        }

        private static string BuildPsStringArray(string[] items)
        {
            var quoted = new List<string>();
            foreach (string s in items)
                quoted.Add("'" + s.Replace("'", "''") + "'");
            return "@(" + string.Join(",", quoted.ToArray()) + ")";
        }

        private static void RunHidden(string exe, string args, int timeoutMs)
        {
            try
            {
                var psi = new ProcessStartInfo(exe, args) { UseShellExecute = false, CreateNoWindow = true };
                using (Process p = Process.Start(psi)) p.WaitForExit(timeoutMs);
            }
            catch { }
        }
    }
}
