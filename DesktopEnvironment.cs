using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;

namespace ClaudeDoor
{
    public static class DesktopApp
    {
        internal static Process StartDirectProtected(ClaudeInstallInfo claudeInfo)
        {
            ClaudeInstallInfo info = claudeInfo ?? EnvironmentDiscovery.DiscoverClaude();
            if (info == null || !info.Installed || string.IsNullOrEmpty(info.LaunchTarget) || !File.Exists(info.LaunchTarget))
                throw new InvalidOperationException("未找到已安装的 Claude 桌面端");

            // Respect user's chosen Claude UI language (no forced --lang override);
            // still harden QUIC and WebRTC IP handling at Chromium runtime level.
            var start = new ProcessStartInfo(info.LaunchTarget,
                "--disable-quic --force-webrtc-ip-handling-policy=disable_non_proxied_udp")
            {
                UseShellExecute = false,
                CreateNoWindow = true
            };
            return Process.Start(start);
        }

        internal static Process FindMainProcess()
        {
            int session;
            using (Process launcher = Process.GetCurrentProcess())
                session = launcher.SessionId;

            Process oldest = null;
            DateTime started = DateTime.MaxValue;
            foreach (Process candidate in Process.GetProcessesByName("Claude"))
            {
                bool keep = false;
                try
                {
                    string executable = candidate.MainModule.FileName;
                    bool isClaudeDesktop = executable.IndexOf("Claude_", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                           executable.IndexOf("AnthropicClaude", StringComparison.OrdinalIgnoreCase) >= 0;
                    if (candidate.SessionId == session && isClaudeDesktop && candidate.StartTime < started)
                    {
                        if (oldest != null)
                            oldest.Dispose();
                        started = candidate.StartTime;
                        oldest = candidate;
                        keep = true;
                    }
                }
                catch (Win32Exception) { }
                catch (InvalidOperationException) { }
                finally
                {
                    if (!keep)
                        candidate.Dispose();
                }
            }

            return oldest;
        }
    }
}
