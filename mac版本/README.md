# ClaudeDoor Guard (macOS 原生版)

与 Windows 版同设计语言（暗色毛玻璃卡片 + 珊瑚色动态开门动效）的 **macOS 原生 Swift + AppKit 启动器**，零外部依赖、单命令编译为原生 `ClaudeDoor.app`，支持 **Apple Silicon (M1–M4)** 与 **Intel Mac**（macOS 12+）。

---

## 核心特性

### 1. 自动识别 macOS 代理内核与增强模式
自动识别运行中的代理/VPN 内核、系统代理 (`scutil --proxy`) 与 `utun*` 虚拟网卡路由接管，支持：
- **Mihomo / Clash Meta**（Clash Verge、Mihomo Party、FlClash、ClashX Meta、Clash Nyanpasu、Stash）
- **Surge for Mac**（含增强模式 `utun`）
- **sing-box**（SFM、Hiddify、NekoBox、v2rayN）
- **Xray / V2Ray / Hysteria2 / TUIC / Shadowsocks**
- **WireGuard / Cloudflare WARP / Tailscale / Mullvad / Proton VPN / OpenVPN**
- **上游软路由 / 透明代理模式**（本机无代理进程但出口在海外时自动识别）

### 2. 17 项 macOS 专属安全检测与一键加固

#### 网络防泄露与线路检测（10 项）
1. **代理内核与接管模式**：自动识别内核、`utun` 路由与 Mihomo YAML 常见风险项（`allow-lan`、`ipv6`、`strict-route`）。
2. **Claude 三域名出口与防分流**：并发探测 `claude.ai`、`api.anthropic.com`、`console.anthropic.com` 与国内站点（全局全绿、规则分流柔和提醒、受限区拦截）。
3. **IP 纯净度、属性与黑名单**：GeoIP 机房/住宅属性 + Mullvad 黑名单检测。
4. **DNS / ECS 与 UDP+TCP 53 劫持**：原生 POSIX Socket 构造 DNS TXT 报文，读取 `scutil --dns` 并同时探测 UDP 53 与 TCP 53 强制劫持与 ECS 归属。
5. **国内 DoH (443) 旁路防泄露**：验证访问 `https://223.5.5.5/resolve` 时是否绕过代理暴露国内 IP。
6. **IPv6 全链路防泄露**：检查物理硬件端口 IPv6 状态、公网 IPv6 地址与字面量 `[2606:4700:4700::1111]:443` 不可达；一键修复执行 `networksetup -setv6off`。
7. **UDP STUN 与 QUIC (443)**：原生 UDP 发送 RFC 5389 STUN 与 RFC 9000 QUIC 探测包验证无真实 IP 泄露。
8. **HTTP 代理头与 TLS 证书校验**：`httpbin.org` / `postman-echo.com` 双源检查无代理头，并通过 macOS `SecTrust` 校验 `claude.ai:443` 证书链排除本地 MITM 劫持。
9. **Claude 节点延迟与连通质量**：实测 `claude.ai` 与 `api.anthropic.com` 首包响应延迟。
10. **局域网广播、定位与暴露面**：检查 `0.0.0.0` / `::` 监听的代理端口、`Bonjour` 多播广播 (`NoMulticastAdvertisements`)、系统定位服务与运营商网络服务名。

#### 设备与本地 Claude 检测（7 项）
11. **macOS 防火墙与隐身模式**：检查并可一键开启 macOS Application Firewall 与 Stealth Mode (`socketfilterfw`)。
12. **Claude 桌面端与 TUN 路由接管**：自动发现 `/Applications/Claude.app` 或 `~/Applications/Claude.app`，校验 `netstat -rn -f inet` 内核路由表是否由 `utun*` 接管；启动 Claude 时自动注入 `--disable-quic` 与 `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`。
13. **PF 物理网卡防泄露与实测**：部署无副作用的 BSD PF 锚点 `/etc/pf.anchors/com.claudedoor.guard`，在物理网卡 (`en*`) 内核层阻断非链路本地 IPv6 与公网明文 DNS 53 泄露（完整保留局域网/校园网网关、代理服务器与游戏直连）。
14. **后台自启与自动更新保护**：关闭 `com.anthropic.claudefordesktop` 自动检查更新 (`SUEnableAutomaticChecks = false`) 并禁用 Claude 后台 `LaunchAgents`。
15. **出口城市精确时区与时钟同步**：直接读取 `/etc/localtime` 实时 IANA 时区，严格匹配出口城市（如 `Asia/Tokyo`、`America/Los_Angeles`、`America/Phoenix`）与 UTC 时钟偏差；一键修复执行 `systemsetup -settimezone` + `sntp`。
16. **Claude 安全策略与 WebRTC**：检查已安装的 Edge / Chrome `WebRtcIPHandling = disable_non_proxied_udp`、DoH 关闭以及 `claude_desktop_config.json` 后台定时任务关闭。
17. **语言与出口国家一致性（仅柔和提醒，不阻拦进入）**：按出口国家/细粒度地区（如加东魁北克 `fr-CA`、瑞士德/法/意语区）并实地校验 `Claude.app` 内置 `.lproj`/`.pak` 语言包（无语言包自动回退 `en-US`）；仅显示琥珀黄提醒，可在右上角按需点 **「同步语言」** 一键对齐。

---

## 构建方法（零额外依赖）

仅需 macOS 自带的 Xcode Command Line Tools（未安装可执行 `xcode-select --install`）：

```bash
cd mac版本
chmod +x build.sh
./build.sh
```

如需构建同时支持 Apple Silicon 与 Intel Mac 的通用应用（Universal Binary）：

```bash
./build.sh --universal
```

编译完成后双击生成的 `ClaudeDoor.app` 即可运行（也可直接拖入 `/Applications`）。

> **说明**：所有检测均为纯只读，无需管理员权限；仅在点击 **「一键修复」** 且包含系统级加固项（IPv6、防火墙、PF 锚点、时区同步）时，会通过 macOS 原生管理员验证弹窗（支持 Touch ID / 密码）合并请求一次授权。

## 卸载 PF 防泄露锚点（如需还原）

如需还原一键修复写入的 `/etc/pf.anchors/com.claudedoor.guard`，在终端执行：

```bash
sudo rm -f /etc/pf.anchors/com.claudedoor.guard
sudo cp /etc/pf.conf.claudedoor.bak /etc/pf.conf
sudo pfctl -f /etc/pf.conf
```
