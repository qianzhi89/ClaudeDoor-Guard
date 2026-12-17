# ClaudeDoor Guard — Claude Desktop 全链路安全防泄露启动器 (Windows & macOS)

> **零外部依赖 · 原生编译 · 17 项深度网络与本地环境自检 · 一键加固修复 · 多平台支持**

**ClaudeDoor Guard** 是一款专为 **Claude Desktop** 打造的原生安全前置启动器。  
采用暗色毛玻璃卡片与珊瑚色动态开门动效设计（Windows 原生 WPF 单文件 `.exe` 约 230 KB；macOS 原生 Swift + AppKit 应用 `ClaudeDoor.app`，支持 Apple Silicon 与 Intel Mac）。

在每次打开 Claude 桌面端之前，它会自动并发执行 **17 项真实协议级防泄露与本地安全检查**（耗时约 3–6 秒，纯只读无需管理员权限）：
- 存在**硬性安全隐患（红灯 Fail）**时，拦截启动并弹出 **「一键修复并重检」**（仅需手动处理的项会明确提示处理方式）；
- 存在**柔和提示项（黄灯 Warn，如机房 IP、规则分流、语言建议）**时，不阻拦进入，并按需提供右上角 **「同步语言」** 按钮；
- 全部硬性安全项通过后，自动解锁并弹出 **「进入 Claude 桌面端」**，同时在启动 Claude 时附加 `--disable-quic` 与 `--force-webrtc-ip-handling-policy=disable_non_proxied_udp` 运行时加固参数。

---

## 产品核心亮点

1. **通用代理内核自动识别（不绑定单一软件）**
   自动检测本机运行中的代理 / VPN 内核与虚拟网卡（TUN / `utun`），支持：
   - **Mihomo / Clash Meta**：Clash Verge、Mihomo Party、FlClash、ClashX Meta、Clash Nyanpasu、Stash
   - **Surge for Mac**（含增强模式 `utun`）
   - **sing-box**：SFM、Hiddify、NekoBox、v2rayN TUN
   - **Xray / V2Ray / Clash / Hysteria2 / TUIC / Shadowsocks**
   - **WireGuard / AmneziaWG / Cloudflare WARP / Tailscale / Mullvad / Proton VPN / OpenVPN**
   - **上游软路由 / 透明代理模式**：本机未运行代理进程但公网出口确实位于海外时自动识别，不误报也不错误封锁本机物理网卡。
2. **精准按需防护，不干扰游戏与校园网**
   - Windows 防火墙默认出站始终保持 `Allow`，**只对 Claude 全家桶、日常浏览器与终端工具**在物理网卡上施加内核级出站阻止，关掉代理即可原生满速打游戏或进行校园网认证。
   - macOS 使用无副作用的 BSD PF 锚点（仅阻断物理网卡非链路本地 IPv6 与公网明文 DNS 53），完整保留局域网/校园网网关、代理服务器与日常应用。
3. **出口城市精确时区 & 智能语言对齐（提醒不强制）**
   - 基于实时 GeoIP 获取出口城市级 IANA 时区（支持美西/美东/亚利桑那无夏令时、澳洲各州、加拿大分区等），严格对齐本机时区与 UTC 时钟。
   - 深度匹配出口国家/细粒度地区语言（如加拿大魁北克 `fr-CA`、瑞士德/法/意语区、比利时法/荷语区），并实地检查本机 Claude 安装包内的 `.pak` / `.lproj` 语言包，缺失时自动回退英语 `en-US`。语言项仅作**柔和提醒（黄灯）**，绝不强制修改或拦截进入。
4. **完全开源透明、零第三方运行库**
   - Windows 版直接用系统自带的 `.NET Framework 4.x (csc.exe)` 单命令编译，无需 Visual Studio 或 .NET SDK；
   - macOS 版直接用 Xcode Command Line Tools (`swiftc`) 单命令编译为原生 `.app`（支持 `--universal` 双架构）。

---

## 17 项安全检查详解与每一项出错的原因

启动器采用 **三态判定**：🟢 **通过（Pass）** · 🟡 **柔和提醒（Warn，不拦进入）** · 🔴 **异常（Fail，拦截进入）**。

### 一、网络防泄露与线路检测（10 项）

| # | 检查项 | 检测原理 | 什么情况下会报错 / 提醒，以及为什么有风险 |
| :-: | :--- | :--- | :--- |
| 1 | **代理内核与接管模式** (`proxy_core`) | 扫描运行中的代理/VPN 进程、TUN/`utun` 虚拟网卡、系统代理设置及 Mihomo YAML 常见风险项 | 🔴 **未检测到活跃代理内核且非海外出口**：当前处于直连状态，打开 Claude 会直接暴露真实 IP。<br>🟡 **内核运行但未开 TUN（仅系统代理）**：部分应用、CLI 与 UDP/DNS 流量容易绕过系统代理直连。<br>🟡 **Mihomo 配置风险**：检测到 `allow-lan: true`、`ipv6: true` 或未开启 `strict-route: true`。 |
| 2 | **Claude 三域名出口与防分流** (`exit_ip`) | 并发请求 `claude.ai`、`api.anthropic.com`、`console.anthropic.com` 的 `/cdn-cgi/trace` 及国内测试接口 | 🔴 **任一域名不可达**：节点故障或网络不通。<br>🔴 **出口位于受限地区**（`CN`/`HK`/`MO`/`RU`/`BY`/`KP`/`IR`/`SY`/`CU`）：Anthropic 不支持地区，极易触发封号。<br>🔴 **三域名出口 IP 不一致**：存在分流规则分裂，Web 与 API 落在不同国家/IP。<br>🟡 **规则分流模式（国内站直连）**：Claude 三域名一致出境但国内站直连，提醒注意规则漏网风险（不阻拦进入）。 |
| 3 | **IP 纯净度、属性与黑名单** (`ip_quality`) | 并发查询 `ip-api.com`、`ipleak.net` 与 `am.i.mullvad.net` 评估机房/代理属性与黑名单 | 🔴 **命中黑名单（`blacklisted=true`）或公共代理（`proxy=true`）**：该出口 IP 已被滥用标记，风控风险极高，必须更换节点。<br>🟡 **数据中心/机房 IP（`hosting=true`）**：普通使用正常但风控权重低于住宅 IP，仅作温和提醒。 |
| 4 | **DNS / ECS 与 UDP+TCP 53 劫持** (`dns_ecs`) | 解析 `example.com` 检查 Fake-IP 与 `AAAA`；动态读取物理网卡 DNS 并发送原生 **UDP 53 + TCP 53** DNS TXT 报文查询 Akamai/Google ECS | 🔴 **DNS 返回 IPv6 `AAAA` 记录**：存在 IPv6 解析泄露风险。<br>🔴 **DNS TXT 探测超时**：DNS 链路异常。<br>🔴 **ECS 或 UDP/TCP 53 泄露受限地区 IP**：物理网卡运营商 DNS 未被代理劫持，向远端权威 DNS 暴露了真实所在地区。 |
| 5 | **国内 DoH (443) 旁路防泄露** (`doh_bypass`) | 主动向国内公共 DoH (`https://223.5.5.5/resolve`) 发送查询 | 🔴 **返回国内真实 IP**：说明应用内硬编码国内 DoH（走 HTTPS 443）会绕过代理直连国内 DNS，建议在代理规则中将 `223.5.5.5` 设为走代理或 `REJECT`。 |
| 6 | **IPv6 全链路防泄露** (`ipv6`) | 检查全部物理网卡 IPv6 绑定/全局 IPv6 地址、Teredo 隧道（Win），并实测直连 `[2606:4700:4700::1111]:443` | 🔴 **物理网卡仍绑定 IPv6 / 存在公网 IPv6 / Teredo 未关闭 / 字面量 IPv6 可直连**：若代理仅接管 IPv4，浏览器或客户端可能通过 IPv6 悄悄直连绕过代理。 |
| 7 | **UDP STUN 与 QUIC (443)** (`stun_quic`) | 原生 UDP Socket 向 Cloudflare、Google 及国内 STUN 服务器发送 RFC 5389 探测，并向 `1.1.1.1:443` 发 RFC 9000 QUIC 触发包 | 🔴 **任一 STUN 返回与当前海外出口不同的 IP**：说明 WebRTC UDP 流量未经过代理（或被分流直连），会直接把真实公网 IP 暴露给网页与 Electron 客户端。 |
| 8 | **HTTP 代理头与 TLS 证书校验** (`http_tls`) | 经 `httpbin.org/headers`（备用 `postman-echo.com/headers`）回显请求头，并用原生 TLS 验证 `claude.ai:443` X.509 证书链 | 🔴 **HTTP 含 `Via` / `X-Forwarded-For` / `Forwarded` 等代理头**：说明出口节点是透明/非匿名 HTTP 代理，向服务端暴露了代理特征或源 IP。<br>🔴 **TLS 证书链异常或签发者含抓包/代理 CA**（如 `Clash`/`Surge`/`Charles`/`Fiddler`/`Mitmproxy`）：存在本地中间人劫持风险。<br>🟡 **代理头回显服务双超时**：TLS 正常但两个回显站均超时，仅作提示。 |
| 9 | **Claude 节点延迟与连通质量** (`latency`) | 统计 `claude.ai` 与 `api.anthropic.com` 首包响应耗时 | 🔴 **两域名均无响应**：节点已断开。<br>🟡 **最佳首包延迟 > 1800 ms**：线路过慢，易出现对话中断或超时。 |
| 10 | **SMHNR、局域网广播与暴露面** (`lan_hygiene`) | **Win**：查 SMHNR、LLMNR、mDNS、物理网卡 NetBIOS、网络名运营商字样、定位权限、监听 `0.0.0.0` 代理端口<br>**Mac**：查 `0.0.0.0`/`::` 监听代理端口、Bonjour 多播、系统定位、运营商网络服务名 | 🔴 **SMHNR 未关（Win）**：Windows 多网卡并发 DNS 会同时向物理网卡发解析造成 DNS 泄露。<br>🔴 **LLMNR / mDNS / NetBIOS 未关（Win）**：在共享局域网/校园网广播主机名并面临欺骗风险。<br>🔴 **网络名含国内运营商标识**（如 `ChinaNet`/`CMCC`/`中国电信`）：可能被本地进程读取。<br>🔴 **系统定位权限未关闭（Win）**或**代理端口暴露于 `0.0.0.0`**：局域网其他主机可蹭代理甚至探测你的流量。 |

---

### 二、设备与本地 Claude 专项检测（7 项）

| # | 检查项 | 检测原理 | 什么情况下会报错 / 提醒，以及为什么有风险 |
| :-: | :--- | :--- | :--- |
| 11 | **系统防火墙状态** (`fw_profiles`) | **Win**：查 Domain / Private / Public 三套防火墙开启状态<br>**Mac**：查 Application Firewall 与隐身模式 (`socketfilterfw`) | 🔴 **任一配置文件未开启**：Windows 下若防火墙关闭，下方针对 Claude 的内核级防直连规则将彻底失效；macOS 下关闭防火墙与隐身模式会扩大局域网暴露面。 |
| 12 | **Claude 安装与防直连覆盖** (`claude_fw` / `claude_route`) | **Win**：兼容商店 MSIX 版与独立 `.exe` 版，枚举当前版本目录下**全部 `.exe`** 校验所有物理网卡出站 `Block` 规则<br>**Mac**：验证 `Claude.app` 安装与 `netstat -rn` 的 `utun` 全量路由接管 | 🔴 **未检测到 Claude 桌面端**：请先安装 Claude Desktop。<br>🔴 **有 `.exe` 未覆盖全部物理网卡（Win）**：一旦代理闪退或切换有线/Wi-Fi，未锁定的主程序或子进程（如 `cowork-svc.exe`）会瞬间回退直连暴露真实 IP（商店版升级版本号也会导致旧路径规则失效）。<br>🟡/🔴 **macOS 路由表未指向 `utun`**：流量未走 TUN 透明接管。 |
| 13 | **物理网卡内核拦截实测** (`kernel_live`) | **Win**：校验本机浏览器/终端规则，并用 `curl.exe --interface <物理网卡IP>` 实地发直连请求验证内核秒拒<br>**Mac**：校验 `/etc/pf.anchors/com.claudedoor.guard` 是否已部署并载入 `/etc/pf.conf` | 🔴 **有浏览器/终端漏锁物理网卡，或实测 `curl` 绑定物理网卡竟能直连 `1.1.1.1`（Win）**：说明防火墙拦截未真正生效，代理断开时会立刻直连泄露。<br>🔴 **PF 锚点未部署（Mac）**：物理网卡缺少内核级 IPv6 与公网 DNS 53 兜底阻断。 |
| 14 | **自动更新与后台自启防破坏** (`store_update` / `auto_update`) | **Win**：商店版检查 `WindowsUpdate\AutoDownload` 与 `Policies\WindowsStore\AutoDownload` 双路径是否为 `2`（独立版自动通过）<br>**Mac**：查 `SUEnableAutomaticChecks` 与 `~/Library/LaunchAgents` | 🔴 **商店自动更新未双保险锁定（Win）**：Windows 11 家庭版后台自动升级 MSIX 版 Claude 后会改变版本文件夹路径，直接废掉原有的防火墙精确路径规则。<br>🔴 **自动更新或后台 LaunchAgent 活跃（Mac）**：可能在代理未连时静默后台唤醒联网。 |
| 15 | **出口城市精确时区与时钟同步** (`tz_clock`) | 比对本机系统时区与出口 IP 所在城市的精确时区，并比对本机 UTC 时间与 Cloudflare `Date` 响应头误差 | 🔴 **系统时区与出口城市不符**（如挂东京/洛杉矶 IP 却仍是 `Asia/Shanghai` / `China Standard Time`）：浏览器与 Electron 的 `Intl.DateTimeFormat().resolvedOptions().timeZone` 会直接暴露与 IP 地理位置矛盾的时区。<br>🔴 **UTC 时钟偏差超过 60 秒**：容易引发 TLS/签名校验异常与风控标记。 |
| 16 | **Claude 安全策略与 WebRTC** (`claude_sec`) | 检查浏览器 `WebRtcIPHandling` 策略、DoH 开关、`claude_desktop_config.json` 定时任务开关及开机自启项 | 🔴 **浏览器 WebRTC 策略未锁 `disable_non_proxied_udp`**：网页可能通过 WebRTC 探测内网/直连公网 IP。<br>🔴 **浏览器开启内置 DoH**：会绕过系统 DNS 劫持。<br>🔴 **Claude 后台定时任务或开机自启开启**：会在你刚开机未开代理时悄悄发网络请求。 |
| 17 | **语言与出口国家一致性（仅提醒）** (`lang_match`) | 读取 Claude `config.json`、Sentry、Edge / Chrome / Firefox 语言配置，对比出口国家/地区推荐语言（核验本地 `.pak`/`.lproj` 语言包） | 🟡 **语言含 `zh-CN` 或与出口国家不一致**：**仅显示琥珀黄提醒，绝不阻拦点击「进入」**；如追求极致指纹一致，可点击右上角 **「同步语言」** 按需一键对齐。 |

---

## 「一键修复并重检」的完整每一步流程

为了保证完全透明，点击 **「一键修复并重检」** 后，程序严格按照以下顺序**只修复当前亮红灯（`Fail`）的项**，不触碰无关配置：

### 步骤 1：判定可自动修复项
- 如果当前所有失败项都属于**需手动处理**（例如：节点 IP 进了黑名单需要换节点、未安装 Claude 桌面端、节点自带代理头/STUN 泄露），按钮会直接显示 **「有 N 项需手动处理 · 点击重新检测」**，不会做无意义的空跑。
- 否则进入修复流程，并锁定界面按钮防止重复触发。

### 步骤 2：执行用户态修复（无需管理员权限）
1. **代理未运行 (`proxy_core` / `exit_ip`)**：
   - 自动扫描本机已安装的代理/VPN 客户端（Clash Verge、Mihomo Party、FlClash、Surge、Hiddify、v2rayN、NekoBox、WARP、WireGuard 等）并直接拉起启动。
2. **DNS 缓存刷新 (`dns_ecs`)**：
   - Windows 执行 `ipconfig /flushdns`。
3. **Claude 与浏览器安全策略 (`claude_sec` / `auto_update`)**：
   - 关闭 Edge / Chrome 内置 DoH（若浏览器正在运行，会安全跳过并在状态栏提示先关闭浏览器）；
   - 将 `claude_desktop_config.json` 中的 `coworkScheduledTasksEnabled` / `ccdScheduledTasksEnabled` 改为 `false`（Claude 运行中时提示先退出）；
   - 关闭 Claude 开机自启（Windows 禁用 MSIX `ClaudeStartup` 并清理 `HKCU\Run`；macOS 关闭 `SUEnableAutomaticChecks` 并卸载 Claude `LaunchAgents`）；
   - macOS 直接通过 `defaults write` 锁定 Edge / Chrome 的 `WebRtcIPHandling = disable_non_proxied_udp`。

### 步骤 3：合并单次管理员提权执行系统级加固（仅在需要时弹出一次）
所有需要管理员权限的修复项会被合并成**单个批处理脚本**，只弹出 **1 次**系统原生授权窗（Windows UAC / macOS Touch ID 与密码弹窗；若用户点取消，立即中止并提示，不修改任何系统设置）：

- **Windows 管理员批处理包含（按失败项按需拼接）**：
  1. `proxy_core`：若 `clash_verge_service` 停止则执行 `Start-Service`。
  2. `dns_ecs` / `lan_hygiene`：写入 `DisableSmartNameResolution = 1`（关 SMHNR）、`EnableMulticast = 0`（关 LLMNR）、`EnableMDNS = 0`（关 mDNS）；对**全部物理网卡**（含当前未连接网卡）写入 `NetBT\...\Tcpip_{GUID}\NetbiosOptions = 2` 并调用 CIM 立即禁用 NetBIOS；将注册表网络列表中的国内运营商名脱敏为 `Network`；系统定位权限设为 `Deny`。
  3. `ipv6`：对全部物理网卡执行 `Disable-NetAdapterBinding -ComponentID ms_tcpip6`，并禁用 Teredo。
  4. `fw_profiles`：开启 Domain / Private / Public 三套防火墙，同时**保持默认出站 `Allow`**（不挡游戏与校园网）。
  5. `claude_fw`：清理旧规则，遍历当前 Claude 安装目录下**全部 `.exe`**，在全部物理网卡上写入 `ClaudeDoor-Block-Claude-*` 出站阻止规则。
  6. `kernel_live`：对自动发现的浏览器（Edge / Firefox / Brave）和终端工具（PowerShell / CMD / Curl / SSH / Node / Python / Git / UV / WindowsTerminal）在全部物理网卡上写入 `ClaudeDoor-Block-*` 出站阻止规则。
  7. `store_update`：向 `WindowsStore\WindowsUpdate` 与 `Policies\Microsoft\WindowsStore` 双路径写入 `AutoDownload = 2`。
  8. `tz_clock`：执行 `tzutil /s "<出口城市精确Windows时区>"` 并调用 `w32tm /resync /force` 对齐时钟。
  9. `claude_sec`：写入 `HKLM\SOFTWARE\Policies\Microsoft\Edge\WebRtcIPHandling = disable_non_proxied_udp`。

- **macOS 管理员批处理包含（按失败项按需拼接）**：
  1. `dns_ecs`：`dscacheutil -flushcache` 并重载 `mDNSResponder`。
  2. `ipv6`：对全部物理硬件端口执行 `networksetup -setv6off`。
  3. `lan_hygiene`：写入 `com.apple.mDNSResponder.plist NoMulticastAdvertisements = YES`。
  4. `fw_profiles`：`socketfilterfw --setglobalstate on --setstealthmode on`。
  5. `kernel_live`：生成 `/etc/pf.anchors/com.claudedoor.guard`（拦截物理网卡非链路本地 IPv6 与公网明文 DNS 53，放行局域网/校园网/Fake-IP），备份 `/etc/pf.conf` 并安全加载 `pfctl`。
  6. `tz_clock`：`systemsetup -settimezone "<出口城市IANA时区>"` 并通过 `sntp -sS time.apple.com` 对齐时钟。

### 步骤 4：等待 TUN 就绪与自动全量重检
- 若修复了代理项，自动轮询最多 **6.5 秒**等待 TUN / `utun` 虚拟网卡上线并稳定路由；
- 随即自动触发新一轮 17 项并发复检，全部硬性项通过后立即亮起 **「进入 Claude 桌面端」** 按钮。

### 附：右上角「同步语言」按钮的单独流程（完全可选，无需管理员权限）
仅当语言项出现黄灯提醒且你主动点击右上角 **「同步 xx」** 时执行：
1. 若 Claude / Edge / Chrome / Firefox 正在运行，安全跳过对应程序并提示你先关闭；
2. 已退出时，将 Claude `config.json`（及 macOS `AppleLanguages`）与已安装浏览器的 `Accept-Language` 对齐到当前出口国家/地区语言（缺失 `.pak`/`.lproj` 自动回退 `en-US`）；
3. 自动重检并更新语言项状态。

---

## 构建方法（零额外依赖）

### Windows 10 / 11
仅需系统自带 `.NET Framework 4.x`，在项目根目录打开 PowerShell 运行：

```powershell
powershell -ExecutionPolicy Bypass -File .\Build-ClaudeDoor.ps1
```

默认生成 `ClaudeDoor.exe`（也可用 `-OutputPath .\MyLauncher.exe` 自定义输出路径）。

### macOS 12+（Apple Silicon / Intel）
仅需 Xcode Command Line Tools（未安装可执行 `xcode-select --install`），详见 [mac版本/README.md](mac版本/README.md)：

```bash
cd mac版本
chmod +x build.sh
./build.sh            # 编译本机架构 ClaudeDoor.app
./build.sh --universal # 编译 Apple Silicon + Intel 双架构通用版
```

---

## 关于作者

你好，感谢你点开这个项目！

这是我做的**第二个由 AI 深度合作而成的开源项目**。整个项目从最初只是为了解决自己日常使用 Claude Desktop 时的网络防泄露、DNS/IPv6/WebRTC 隐患、防火墙误伤游戏与校园网认证等真实痛点，到一步步把零散的排查脚本打磨成一套覆盖 **Windows + macOS 双平台**、开箱即用、零外部依赖的原生安全启动器，背后凝聚了很多次反复踩坑、实测与重构。

非常感谢大家的支持、Star 与使用！项目完全开源免费，如果你在使用过程中遇到任何 Bug、有新的代理内核适配需求、或者有更好的防泄露思路，欢迎提 Issue / PR，也可以直接联系我交流：

- **Telegram**：[@qianzhi89](https://t.me/qianzhi89)

---

## License
[MIT License](LICENSE)
