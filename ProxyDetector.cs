using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace ClaudeDoor
{
    public sealed class ProxyKernelInfo
    {
        public bool Detected { get; set; }
        public string KernelName { get; set; }
        public string ClientName { get; set; }
        public string ProcessName { get; set; }
        public string ExecutablePath { get; set; }
        public bool TunActive { get; set; }
        public string TunAdapterName { get; set; }
        public string TunAdapterIp { get; set; }
        public string TunDnsServer { get; set; }
        public bool SystemProxyEnabled { get; set; }
        public string SystemProxyServer { get; set; }
        public string ConfigPath { get; set; }
        public List<string> ConfigIssues { get; set; }

        public ProxyKernelInfo()
        {
            ConfigIssues = new List<string>();
        }
    }

    public sealed class ClaudeInstallInfo
    {
        public bool Installed { get; set; }
        public bool IsMsixStore { get; set; }
        public string Version { get; set; }
        public string InstallRoot { get; set; }
        public string UserDataDir { get; set; }
        public string LaunchTarget { get; set; }
        public List<string> Executables { get; set; }

        public ClaudeInstallInfo()
        {
            Executables = new List<string>();
        }
    }

    public static class EnvironmentDiscovery
    {
        private static readonly string[] VirtualKeywords = new string[]
        {
            "mihomo", "meta tunnel", "clash", "flclash", "sing-box", "sing-tun", "hiddify", "nekobox", "nekoray",
            "wintun", "wireguard", "amnezia", "warp", "tailscale", "mullvad", "proton", "nordlynx", "openvpn", "tap-windows",
            "hyper-v", "vethernet", "vmware", "virtualbox", "wsl", "loopback", "teredo", "isatap", "bluetooth", "pseudo",
            "radmin", "zerotier", "hamachi", "npcap", "anyconnect", "fortinet",
            "wi-fi direct", "direct virtual", "wan miniport", "kernel debug", "本地连接*", "local area connection*"
        };

        private static readonly string[] TunKeywords = new string[]
        {
            "mihomo", "meta tunnel", "clash", "flclash", "sing-box", "sing-tun", "hiddify", "nekobox", "nekoray",
            "wintun", "wireguard", "amnezia", "cloudflarewarp", "warp", "tailscale", "mullvad", "proton", "nordlynx", "openvpn", "tap-windows", "utun"
        };

        public static List<NetworkInterface> GetPhysicalNics(NetworkInterface[] allNics)
        {
            var result = new List<NetworkInterface>();
            foreach (NetworkInterface nic in allNics)
            {
                if (nic.NetworkInterfaceType != NetworkInterfaceType.Ethernet &&
                    nic.NetworkInterfaceType != NetworkInterfaceType.Wireless80211 &&
                    nic.NetworkInterfaceType != NetworkInterfaceType.GigabitEthernet)
                {
                    continue;
                }
                string combined = ((nic.Name ?? "") + " " + (nic.Description ?? "")).ToLowerInvariant();
                bool isVirtual = false;
                foreach (string kw in VirtualKeywords)
                {
                    if (combined.IndexOf(kw, StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        isVirtual = true;
                        break;
                    }
                }
                if (!isVirtual)
                    result.Add(nic);
            }
            return result;
        }

        public static NetworkInterface GetActivePhysicalNic(NetworkInterface[] allNics)
        {
            List<NetworkInterface> phys = GetPhysicalNics(allNics);
            foreach (NetworkInterface nic in phys)
            {
                if (nic.OperationalStatus == OperationalStatus.Up && !string.IsNullOrEmpty(GetIpv4(nic)))
                    return nic;
            }
            return phys.FirstOrDefault();
        }

        public static List<string> GetPhysicalDnsServers(NetworkInterface[] allNics)
        {
            var servers = new List<string>();
            foreach (NetworkInterface nic in GetPhysicalNics(allNics))
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                foreach (System.Net.IPAddress dns in nic.GetIPProperties().DnsAddresses)
                {
                    if (dns.AddressFamily != AddressFamily.InterNetwork) continue;
                    string s = dns.ToString();
                    if (s == "127.0.0.1" || s.StartsWith("198.18.")) continue;
                    if (!servers.Contains(s)) servers.Add(s);
                }
            }
            return servers;
        }

        public static ProxyKernelInfo DetectProxyKernel(NetworkInterface[] allNics)
        {
            var info = new ProxyKernelInfo();

            // 1. Check WinINet system proxy
            try
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings"))
                {
                    if (k != null)
                    {
                        object en = k.GetValue("ProxyEnable");
                        info.SystemProxyEnabled = (en is int && (int)en == 1);
                        info.SystemProxyServer = k.GetValue("ProxyServer") as string;
                    }
                }
            }
            catch { }

            // 2. Detect running proxy/VPN kernel processes (ordered from most specific to generic)
            var kernelSpecs = new Tuple<string, string, string>[]
            {
                Tuple.Create("verge-mihomo", "Mihomo", "Clash Verge"),
                Tuple.Create("verge-mihomo-alpha", "Mihomo Alpha", "Clash Verge"),
                Tuple.Create("mihomo-alpha", "Mihomo Alpha", "Mihomo"),
                Tuple.Create("mihomo", "Mihomo", "Mihomo / Party / FlClash"),
                Tuple.Create("FlClashCore", "Mihomo", "FlClash"),
                Tuple.Create("clash-meta", "Mihomo (Clash Meta)", "Clash Meta"),
                Tuple.Create("clash.meta", "Mihomo (Clash Meta)", "Clash Meta"),
                Tuple.Create("sing-box", "sing-box", "sing-box / v2rayN / NekoBox"),
                Tuple.Create("HiddifyCli", "sing-box", "Hiddify"),
                Tuple.Create("nekobox_core", "sing-box", "NekoBox"),
                Tuple.Create("xray", "Xray", "Xray / v2rayN"),
                Tuple.Create("v2ray", "V2Ray", "V2Ray"),
                Tuple.Create("clash-win64", "Clash", "Clash for Windows"),
                Tuple.Create("clash-win32", "Clash", "Clash for Windows"),
                Tuple.Create("clash", "Clash", "Clash"),
                Tuple.Create("hysteria", "Hysteria2", "Hysteria"),
                Tuple.Create("tuic-client", "TUIC", "TUIC"),
                Tuple.Create("sslocal", "Shadowsocks", "Shadowsocks"),
                Tuple.Create("warp-svc", "Cloudflare WARP", "Cloudflare WARP"),
                Tuple.Create("mullvad-daemon", "WireGuard / OpenVPN", "Mullvad VPN"),
                Tuple.Create("wireguard", "WireGuard", "WireGuard"),
                Tuple.Create("amneziawg", "AmneziaWG", "AmneziaWG"),
                Tuple.Create("tailscaled", "Tailscale", "Tailscale"),
                Tuple.Create("openvpn", "OpenVPN", "OpenVPN"),
                Tuple.Create("ProtonVPNService", "WireGuard / OpenVPN", "Proton VPN")
            };

            foreach (var spec in kernelSpecs)
            {
                Process[] ps = null;
                try
                {
                    ps = Process.GetProcessesByName(spec.Item1);
                    if (ps.Length > 0)
                    {
                        info.Detected = true;
                        info.ProcessName = spec.Item1;
                        info.KernelName = spec.Item2;
                        info.ClientName = DetectGuiClientName(spec.Item3);
                        try { info.ExecutablePath = ps[0].MainModule.FileName; } catch { }
                        break;
                    }
                }
                catch { }
                finally
                {
                    DisposeProcesses(ps);
                }
            }

            // 3. Detect active TUN / VPN virtual network interface
            foreach (NetworkInterface nic in allNics)
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                string combined = ((nic.Name ?? "") + " " + (nic.Description ?? "")).ToLowerInvariant();
                bool matchesTun = false;
                foreach (string kw in TunKeywords)
                {
                    if (combined.IndexOf(kw, StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        matchesTun = true;
                        break;
                    }
                }
                if (!matchesTun) continue;

                string ip = GetIpv4(nic);
                if (string.IsNullOrEmpty(ip)) continue;

                info.TunActive = true;
                info.TunAdapterName = nic.Name;
                info.TunAdapterIp = ip;
                foreach (System.Net.IPAddress dns in nic.GetIPProperties().DnsAddresses)
                {
                    if (dns.AddressFamily == AddressFamily.InterNetwork)
                    {
                        info.TunDnsServer = dns.ToString();
                        break;
                    }
                }
                if (!info.Detected)
                {
                    info.Detected = true;
                    info.KernelName = InferKernelFromNic(nic.Name, nic.Description);
                    info.ClientName = nic.Name;
                }
                break;
            }

            // 4. Optional kernel-specific config inspection (Mihomo family & sing-box)
            if (info.KernelName != null && info.KernelName.IndexOf("Mihomo", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                AuditMihomoConfig(info);
            }

            return info;
        }

        private static string DetectGuiClientName(string fallback)
        {
            var guis = new Tuple<string, string>[]
            {
                Tuple.Create("clash-verge", "Clash Verge"),
                Tuple.Create("Clash Verge", "Clash Verge"),
                Tuple.Create("mihomo-party", "Mihomo Party"),
                Tuple.Create("clash-nyanpasu", "Clash Nyanpasu"),
                Tuple.Create("FlClash", "FlClash"),
                Tuple.Create("v2rayN", "v2rayN"),
                Tuple.Create("Hiddify", "Hiddify"),
                Tuple.Create("nekobox", "NekoBox")
            };
            foreach (var g in guis)
            {
                if (HasRunningProcess(g.Item1))
                    return g.Item2;
            }
            return fallback;
        }

        public static bool HasRunningProcess(string processName)
        {
            Process[] ps = null;
            try
            {
                ps = Process.GetProcessesByName(processName);
                return ps.Length > 0;
            }
            catch { return false; }
            finally { DisposeProcesses(ps); }
        }

        private static void DisposeProcesses(Process[] ps)
        {
            if (ps == null) return;
            foreach (Process p in ps)
            {
                try { p.Dispose(); } catch { }
            }
        }

        private static string InferKernelFromNic(string name, string desc)
        {
            string s = ((name ?? "") + " " + (desc ?? "")).ToLowerInvariant();
            if (s.Contains("mihomo") || s.Contains("meta")) return "Mihomo";
            if (s.Contains("sing")) return "sing-box";
            if (s.Contains("wireguard")) return "WireGuard";
            if (s.Contains("warp")) return "Cloudflare WARP";
            if (s.Contains("mullvad")) return "Mullvad VPN";
            if (s.Contains("proton")) return "Proton VPN";
            if (s.Contains("openvpn") || s.Contains("tap")) return "OpenVPN";
            if (s.Contains("wintun")) return "WinTUN VPN";
            return "TUN 虚拟网卡";
        }

        private static void AuditMihomoConfig(ProxyKernelInfo info)
        {
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            string[] candidates = new string[]
            {
                Path.Combine(appData, @"io.github.clash-verge-rev.clash-verge-rev\clash-verge.yaml"),
                Path.Combine(appData, @"clash-verge\clash-verge.yaml"),
                Path.Combine(appData, @"mihomo-party\work\config.yaml"),
                Path.Combine(appData, @"clash-nyanpasu\clash-config.yaml")
            };
            foreach (string path in candidates)
            {
                if (!File.Exists(path)) continue;
                info.ConfigPath = path;
                try
                {
                    string yaml = File.ReadAllText(path, Encoding.UTF8);
                    if (Regex.IsMatch(yaml, @"(?m)^\s*allow-lan\s*:\s*true\b"))
                        info.ConfigIssues.Add("allow-lan 已开启");
                    if (Regex.IsMatch(yaml, @"(?m)^\s*ipv6\s*:\s*true\b"))
                        info.ConfigIssues.Add("内核 IPv6 未关闭");
                    if (info.TunActive && !Regex.IsMatch(yaml, @"(?m)^\s*strict-route\s*:\s*true\b"))
                        info.ConfigIssues.Add("TUN 未开启 strict-route");
                }
                catch { }
                break;
            }
        }

        public static string FindAnyInstalledProxyGui()
        {
            string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string progFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);

            // 1. Check Registry Uninstall entries for common proxy GUIs
            string[] regRoots = new string[]
            {
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
            };
            foreach (RegistryKey hive in new RegistryKey[] { Registry.CurrentUser, Registry.LocalMachine })
            {
                foreach (string root in regRoots)
                {
                    using (RegistryKey k = hive.OpenSubKey(root))
                    {
                        if (k == null) continue;
                        foreach (string sub in k.GetSubKeyNames())
                        {
                            using (RegistryKey sk = k.OpenSubKey(sub))
                            {
                                if (sk == null) continue;
                                string disp = sk.GetValue("DisplayName") as string ?? "";
                                if (!Regex.IsMatch(disp, "Clash Verge|Mihomo Party|FlClash|Clash Nyanpasu|Hiddify|v2rayN|NekoBox", RegexOptions.IgnoreCase))
                                    continue;
                                string icon = sk.GetValue("DisplayIcon") as string ?? "";
                                string loc = sk.GetValue("InstallLocation") as string ?? "";
                                string exe = ExtractExeFromDisplayIcon(icon);
                                if (!string.IsNullOrEmpty(exe) && File.Exists(exe)) return exe;
                                if (!string.IsNullOrEmpty(loc) && Directory.Exists(loc))
                                {
                                    try
                                    {
                                        foreach (string f in Directory.GetFiles(loc, "*.exe", SearchOption.TopDirectoryOnly))
                                        {
                                            if (Regex.IsMatch(Path.GetFileName(f), "clash|mihomo|flclash|hiddify|v2rayN|nekobox", RegexOptions.IgnoreCase))
                                                return f;
                                        }
                                    }
                                    catch { }
                                }
                            }
                        }
                    }
                }
            }

            // 2. Fallback standard locations
            string[] common = new string[]
            {
                Path.Combine(progFiles, @"Clash Verge\clash-verge.exe"),
                Path.Combine(localApp, @"Programs\Clash Verge\clash-verge.exe"),
                Path.Combine(localApp, @"Programs\mihomo-party\Mihomo Party.exe")
            };
            foreach (string c in common)
            {
                if (File.Exists(c)) return c;
            }
            return null;
        }

        private static string ExtractExeFromDisplayIcon(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return null;
            string s = raw.Trim();
            int comma = s.LastIndexOf(',');
            if (comma > 0) s = s.Substring(0, comma);
            s = s.Trim('"', ' ');
            return s.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? s : null;
        }

        // ==================== Universal Claude Discovery (MSIX Store + Non-Store) ====================
        public static ClaudeInstallInfo DiscoverClaude()
        {
            var info = new ClaudeInstallInfo();
            string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);

            // 1. Try MSIX / Microsoft Store package first
            using (RegistryKey k = Registry.CurrentUser.OpenSubKey(@"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages"))
            {
                if (k != null)
                {
                    foreach (string sub in k.GetSubKeyNames())
                    {
                        if (sub.StartsWith("Claude_", StringComparison.OrdinalIgnoreCase) &&
                            sub.EndsWith("_pzs8sxrjxfjjc", StringComparison.OrdinalIgnoreCase))
                        {
                            using (RegistryKey sk = k.OpenSubKey(sub))
                            {
                                string root = sk != null ? sk.GetValue("PackageRootFolder") as string : null;
                                if (!string.IsNullOrEmpty(root) && Directory.Exists(root))
                                {
                                    info.Installed = true;
                                    info.IsMsixStore = true;
                                    info.InstallRoot = root;
                                    Match vm = Regex.Match(sub, @"Claude_([0-9\.]+)_");
                                    info.Version = vm.Success ? vm.Groups[1].Value : "MSIX";
                                    info.UserDataDir = ResolveMsixClaudeDataDir(localApp, appData);

                                    string alias = Path.Combine(localApp, @"Microsoft\WindowsApps\Claude_pzs8sxrjxfjjc\claude-desktop.exe");
                                    string direct = Path.Combine(root, @"app\claude.exe");
                                    info.LaunchTarget = File.Exists(alias) ? alias : direct;
                                    info.Executables.AddRange(SafeFindExes(root));
                                    return info;
                                }
                            }
                        }
                    }
                }
            }

            // 2. Fallback: Non-Store Squirrel / standalone .exe installation (%LOCALAPPDATA%\AnthropicClaude)
            string nonStoreRoot = Path.Combine(localApp, "AnthropicClaude");
            if (Directory.Exists(nonStoreRoot))
            {
                List<string> exes = SafeFindExes(nonStoreRoot);
                string version = "Standalone";
                string mainExe = null;
                try
                {
                    string[] appDirs = Directory.GetDirectories(nonStoreRoot, "app-*");
                    Array.Sort(appDirs, StringComparer.OrdinalIgnoreCase);
                    for (int i = appDirs.Length - 1; i >= 0; i--)
                    {
                        string cand = Path.Combine(appDirs[i], "claude.exe");
                        if (File.Exists(cand))
                        {
                            version = Path.GetFileName(appDirs[i]).Substring(4);
                            mainExe = cand;
                            break;
                        }
                    }
                }
                catch { }
                if (string.IsNullOrEmpty(mainExe))
                {
                    string rootExe = Path.Combine(nonStoreRoot, "claude.exe");
                    mainExe = File.Exists(rootExe) ? rootExe : exes.FirstOrDefault(delegate(string f)
                    {
                        return string.Equals(Path.GetFileName(f), "claude.exe", StringComparison.OrdinalIgnoreCase);
                    });
                }
                if (!string.IsNullOrEmpty(mainExe))
                {
                    info.Installed = true;
                    info.IsMsixStore = false;
                    info.Version = version;
                    info.InstallRoot = nonStoreRoot;
                    info.UserDataDir = Path.Combine(appData, "Claude");
                    info.LaunchTarget = mainExe;
                    info.Executables.AddRange(exes);
                }
            }

            return info;
        }

        private static string ResolveMsixClaudeDataDir(string localApp, string appData)
        {
            string[] candidates = new string[]
            {
                Path.Combine(localApp, @"Claude-Data\claude_pzs8sxrjxfjjc"),
                Path.Combine(localApp, @"Packages\Claude_pzs8sxrjxfjjc\LocalCache\Roaming\Claude"),
                Path.Combine(appData, "Claude")
            };
            foreach (string c in candidates)
            {
                if (Directory.Exists(c) &&
                    (File.Exists(Path.Combine(c, "config.json")) || File.Exists(Path.Combine(c, "claude_desktop_config.json"))))
                    return c;
            }
            foreach (string c in candidates)
            {
                if (Directory.Exists(c)) return c;
            }
            return candidates[0];
        }

        private static List<string> SafeFindExes(string rootDir)
        {
            var list = new List<string>();
            var stack = new Stack<string>();
            stack.Push(rootDir);
            while (stack.Count > 0)
            {
                string dir = stack.Pop();
                try
                {
                    foreach (string f in Directory.GetFiles(dir, "*.exe"))
                        list.Add(f);
                    foreach (string sub in Directory.GetDirectories(dir))
                        stack.Push(sub);
                }
                catch { }
            }
            return list;
        }

        // ==================== Universal Browser & CLI Auto-Discovery ====================
        public static Dictionary<string, string> DiscoverProtectedApps()
        {
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            // Browsers via Registry App Paths + standard locations (never hardcoding custom user folders)
            AddIfExists(map, "Edge", LookupAppPath("msedge.exe") ?? @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe");
            AddIfExists(map, "Firefox", LookupAppPath("firefox.exe") ?? @"C:\Program Files\Mozilla Firefox\firefox.exe");
            AddIfExists(map, "Brave", LookupAppPath("brave.exe"));

            // Terminal & CLI tools dynamically from System32 / PATH / MSIX
            AddIfExists(map, "PowerShell", Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"));
            AddIfExists(map, "CMD", Path.Combine(Environment.SystemDirectory, "cmd.exe"));
            AddIfExists(map, "Curl", Path.Combine(Environment.SystemDirectory, "curl.exe"));
            AddIfExists(map, "SSH", Path.Combine(Environment.SystemDirectory, @"OpenSSH\ssh.exe"));
            AddIfExists(map, "Pwsh", FindInPath("pwsh.exe"));
            AddIfExists(map, "Node", FindInPath("node.exe"));
            AddIfExists(map, "Python", FindInPath("python.exe"));
            AddIfExists(map, "Git", FindInPath("git.exe"));
            AddIfExists(map, "UV", FindInPath("uv.exe"));
            AddIfExists(map, "UVX", FindInPath("uvx.exe"));

            string wtExe = FindWindowsTerminalExe();
            AddIfExists(map, "WindowsTerminal", wtExe);

            return map;
        }

        private static void AddIfExists(Dictionary<string, string> map, string key, string path)
        {
            if (string.IsNullOrEmpty(path)) return;
            if (!File.Exists(path)) return;
            // Skip WindowsApps 0-byte execution alias stubs (e.g. python3.exe Store stub)
            if (path.IndexOf(@"\Microsoft\WindowsApps\", StringComparison.OrdinalIgnoreCase) >= 0) return;
            if (!map.ContainsKey(key)) map[key] = path;
        }

        public static string LookupAppPath(string exeName)
        {
            foreach (RegistryKey hive in new RegistryKey[] { Registry.LocalMachine, Registry.CurrentUser })
            {
                using (RegistryKey k = hive.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\" + exeName))
                {
                    if (k == null) continue;
                    string v = k.GetValue(null) as string;
                    if (!string.IsNullOrEmpty(v))
                    {
                        v = v.Trim('"', ' ');
                        if (File.Exists(v)) return v;
                    }
                }
            }
            return null;
        }

        public static string FindInPath(string exeName)
        {
            string pathEnv = Environment.GetEnvironmentVariable("PATH") ?? "";
            foreach (string dir in pathEnv.Split(';'))
            {
                string d = dir.Trim('"', ' ');
                if (string.IsNullOrEmpty(d)) continue;
                try
                {
                    string full = Path.Combine(d, exeName);
                    if (File.Exists(full) && full.IndexOf(@"\Microsoft\WindowsApps\", StringComparison.OrdinalIgnoreCase) < 0)
                        return full;
                }
                catch { }
            }
            return null;
        }

        private static string FindWindowsTerminalExe()
        {
            using (RegistryKey k = Registry.CurrentUser.OpenSubKey(@"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages"))
            {
                if (k == null) return null;
                foreach (string sub in k.GetSubKeyNames())
                {
                    if (!sub.StartsWith("Microsoft.WindowsTerminal_", StringComparison.OrdinalIgnoreCase)) continue;
                    using (RegistryKey sk = k.OpenSubKey(sub))
                    {
                        string root = sk != null ? sk.GetValue("PackageRootFolder") as string : null;
                        if (!string.IsNullOrEmpty(root))
                        {
                            string exe = Path.Combine(root, "WindowsTerminal.exe");
                            if (File.Exists(exe)) return exe;
                        }
                    }
                }
            }
            return null;
        }

        public static string GetIpv4(NetworkInterface nic)
        {
            if (nic == null) return null;
            foreach (UnicastIPAddressInformation ua in nic.GetIPProperties().UnicastAddresses)
            {
                if (ua.Address.AddressFamily == AddressFamily.InterNetwork)
                    return ua.Address.ToString();
            }
            return null;
        }
    }
}
