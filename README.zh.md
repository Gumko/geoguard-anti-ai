# <img src="public/logo.svg" width="32" height="32" align="absmiddle" alt="GeoGuard Anti-AI" /> GeoGuard Anti-AI

[English](README.md) | [Русский](README.ru.md) | **简体中文**

[![Release](https://img.shields.io/github/v/release/Gumko/geoguard-anti-ai?style=flat-square&color=38bdf8)](https://github.com/Gumko/geoguard-anti-ai/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/Gumko/geoguard-anti-ai/total?style=flat-square&color=0ea5e9)](https://github.com/Gumko/geoguard-anti-ai/releases)
[![Build](https://img.shields.io/github/actions/workflow/status/Gumko/geoguard-anti-ai/release.yml?branch=main&style=flat-square)](https://github.com/Gumko/geoguard-anti-ai/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-34d399?style=flat-square)](LICENSE)
[![Platform](https://img.shields.io/badge/Windows-10%20%7C%2011-0078d4?style=flat-square)](README.zh.md)
[![VirusTotal](https://img.shields.io/badge/VirusTotal-0%2F67%20Clean-22c55e?style=flat-square)](https://www.virustotal.com/gui/file/8276d780ca33180b6090c640a0e188b62754b1333bc10f299c6055fa43994474)

<p>
  <a href="#-%E5%BF%AB%E9%80%9F%E5%BC%80%E5%A7%8B30-%E7%A7%92%E4%B8%8A%E6%89%8B">快速开始</a> •
  <a href="#-%E6%A0%B8%E5%BF%83%E5%8A%9F%E8%83%BD">核心功能</a> •
  <a href="#%EF%B8%8F-%E4%B8%BA%E4%BB%80%E4%B9%88%E9%80%89%E6%8B%A9-geoguard-anti-ai">对比优势</a> •
  <a href="#%EF%B8%8F-%E5%B7%A5%E4%BD%9C%E5%8E%9F%E7%90%86">工作原理</a> •
  <a href="#%EF%B8%8F-%E5%AE%89%E5%85%A8%E4%B8%8E%E6%9D%80%E6%AF%92%E6%A3%80%E6%B5%8B%E6%8A%A5%E5%91%8A">安全报告</a> •
  <a href="#%EF%B8%8F-%E5%BC%80%E5%8F%91%E8%B7%AF%E7%BA%BF%E5%9B%BE-roadmap">路线图</a> •
  <a href="llms.txt">llms.txt</a>
</p>

**零依赖本地 Windows 10 / 11 隐私与地理定位泄露审计工具** — 基于纯 **Node.js + PowerShell** 构建。

GeoGuard Anti-AI 将 51 项 Windows 隐私加固规则、系统侧信道检测、AI 客户端安全审计与实时 IP / DNS / WebRTC 诊断整合到同一本地面板中，支持自动备份与一键回滚。

![GeoGuard Anti-AI Dashboard](docs/screenshot-dashboard.png)

---

## 🚀 快速开始（30 秒上手）

### 方式一：一行 PowerShell 命令（便携版 `.exe`）
直接从 GitHub Releases 下载最新版本并运行（无需安装 Node.js）：
```powershell
irm https://github.com/Gumko/geoguard-anti-ai/releases/latest/download/GeoGuard-Anti-AI.exe -OutFile GeoGuard-Anti-AI.exe; .\GeoGuard-Anti-AI.exe
```
也可前往 [**Releases**](https://github.com/Gumko/geoguard-anti-ai/releases/latest) 手动下载并校验 `Get-FileHash .\GeoGuard-Anti-AI.exe -Algorithm SHA256`。

<details>
<summary><b>方式二：从源码运行或自行打包 <code>.exe</code>（Node.js 20+）</b></summary>

```bash
git clone https://github.com/Gumko/geoguard-anti-ai.git
cd geoguard-anti-ai
node server.js   # 或右键以管理员身份运行 GeoGuard-Admin.bat
```
随后访问 `http://127.0.0.1:3847`。自行打包 `.exe`：
```bash
npm run build:exe
```

</details>

---

## ✨ 核心功能

- **51 项隐私与防泄露规则**（涵盖 **系统与应用**、**浏览器**、**网络与泄露**）：
  - Windows 定位服务 (`lfsvc`)、传感器、`ConsentStore`、`LfSvc\Cache` 缓存清理、自动时区、查找我的设备
  - Windows Recall、Copilot、小组件 / 资讯和兴趣（Win 11 使用 `TaskbarDa`，Win 10 使用 `EnableFeeds`）、云剪贴板同步
  - 遥测服务 (`DiagTrack`、`dmwappushservice`、`AllowTelemetry`)、ETW 自动日志、AppCompat/CEIP、计划任务与 `hosts` 屏蔽
  - 浏览器策略（Chrome、Edge、Brave、Firefox — 自动隐藏未安装浏览器的规则）：地理定位、WebRTC UDP、Privacy Sandbox、QUIC/HTTP3
  - 网络加固：SMHNR (`DisableSmartNameResolution`)、DoH、Teredo (`DisabledComponents` 位掩码)、IPv6、mDNS/LLMNR、WPAD、NCSI、Wi-Fi Sense、`WlanSvc`（仅限有线网，带二次确认）、防火墙拦截出站 UDP 123 (NTP)
- **系统侧信道指纹与 AI 代理审计：**
  - 检测 `LocaleName`、Windows 国家与货币符号一致性、`Device setup region`、键盘布局、代理环境变量与 `MachineGuid`
  - 识别本机安装/运行的 AI 与桌面应用（Claude、ChatGPT/Codex、Google Antigravity/Gemini CLI、Grok Desktop、Cursor / Grok Build、Windsurf、Perplexity、Copilot、Ollama）并进行 AI 安全审计
- **IP 与路由检测（只读）：**
  - 31 项服务分流与连通性测试（AI API、社交平台、Cloudflare 节点）
  - 3 轮外部 DNS 解析器泄露检测 (`whoami.akamai.net`)、IPv4/IPv6 双栈检测、WebRTC Multi-STUN UDP 检测、浏览器语言与出口 IP 国家比对
  - 深度 IP 检查器：多源定位对比、12 个 DNSBL 黑名单、RIPE Stat BGP/RPKI、RDAP/WHOIS、端口扫描与地图定位

![Deep IP Inspector & Routes Check](docs/screenshot-ip-check.png)

- **照片 EXIF GPS 扫描器：**
  - 零依赖 JPEG EXIF GPS 扫描，支持点击「浏览」选文件或输入目录/文件路径
- **安全与导出：**
  - 首次修改前自动备份至 `backups/original-state.json`，支持一键 **全部回滚**
  - 支持复选框批量应用与导出独立 `.ps1` 脚本
  - 内置 **English / Русский / 中文** 三语界面及首次启动语言选择弹窗
  - 「关于」面板支持导出脱敏调试报告（自动剔除用户名、电脑名、IP、MAC 与 GUID）

---

## ⚖️ 为什么选择 GeoGuard Anti-AI？

| 核心能力 | GeoGuard Anti-AI | 手动 `.ps1` 脚本 | 在线 IP 检测网站 |
| :--- | :---: | :---: | :---: |
| **可视化审计与副作用提醒** | ✅ | ❌ | ❌ |
| **自动快照与一键完整回滚** | ✅ | ⚠️ 部分支持 | ❌ |
| **系统侧信道指纹 (`Locale`、`GeoID`、`MachineGuid`)** | ✅ | ❌ | ❌ |
| **31 项分流测试 + DNS / WebRTC / RIPE** | ✅ | ❌ | ⚠️ 分散在多个网站 |
| **不破坏视频会议的预设 (Zoom / Meet / Telemost)** | ✅ | ⚠️ 常误伤 WebRTC | ❌ |
| **零外部依赖 + 便携版 `.exe`** | ✅ | ⚠️ 仅脚本 | 🌐 仅云端网页 |

---

## 🗺️ 开发路线图 (Roadmap)

- [x] 51 项 Windows 10/11 隐私规则与自动快照 `backups/original-state.json` 及一键回滚
- [x] 深度 IP 检查器（12 个 DNSBL、RIPE BGP/RPKI、RDAP/WHOIS、地图）与 31 项分流检测
- [x] 不破坏视频会议的安全预设（Zoom、Google Meet、Yandex Telemost、Discord）
- [x] GitHub Actions 全自动构建 `.exe` 并附带 SHA-256、VirusTotal 与 Hybrid Analysis 报告
- [ ] 支持 Opera 与 Vivaldi 浏览器隐私策略 ([#1](https://github.com/Gumko/geoguard-anti-ai/issues/1))
- [ ] 新增日语 (`ja`) 与德语 (`de`) 界面本地化 ([#2](https://github.com/Gumko/geoguard-anti-ai/issues/2))
- [ ] 扩展 AI 桌面/CLI 客户端审计：Zed、Cline、Roo Code、LM Studio、Jan ([#3](https://github.com/Gumko/geoguard-anti-ai/issues/3))

---

## 🙏 参考来源与致谢

<details>
<summary><b>GeoGuard Anti-AI 参考的开源项目与安全研究</b></summary>

- [Raphire/Win11Debloat](https://github.com/Raphire/Win11Debloat) · [ChrisTitusTech/winutil](https://github.com/ChrisTitusTech/winutil) · [farag2/Sophia-Script-for-Windows](https://github.com/farag2/Sophia-Script-for-Windows)
- [undergroundwires/privacy.sexy](https://github.com/undergroundwires/privacy.sexy) · [hellzerg/optimizer](https://github.com/hellzerg/optimizer) · [builtbybel/Bloatynosy](https://github.com/builtbybel/Bloatynosy)
- [hagezi/dns-blocklists](https://github.com/hagezi/dns-blocklists) · [crazy-max/WindowsSpyBlocker](https://github.com/crazy-max/WindowsSpyBlocker) · [Net.Coffee (ip.net.coffee)](https://ip.net.coffee/)

</details>

---

## ⚙️ 工作原理

GeoGuard Anti-AI 严格运行在本地 `127.0.0.1`（端口 `3847`–`3867`）——无后台驻留服务、无内核驱动、无任何遥测回传。

```mermaid
flowchart LR
  UI["本地 Web 面板 (127.0.0.1)"] --> API["本地 Node.js 服务"]
  API -->|"只读审计"| PS["powershell.exe / 注册表 / WMI"]
  API -->|"按需网络检测"| Net["31 项服务 / DNS / WebRTC / RIPE"]
  API -->|"1. 修改前自动快照"| Bkp["backups/original-state.json"]
  Bkp -->|"2. 应用或一键回滚"| PS
```

1. **只读系统审计（扫描 Windows）：** 查询注册表策略、系统服务（`lfsvc`、`DiagTrack`）、计划任务、浏览器策略、`ConsentStore` 及系统侧信道指纹（`LocaleName`、`GeoID`、`MachineGuid`），不会修改系统。
2. **按需网络与 IP 检测（全面扫描 / IP 与路由检测）：** 仅在点击检测后，从本机直接探测 31 项服务、3 轮 Akamai DNS 解析器、WebRTC STUN 与 RIPE/RDAP/DNSBL。
3. **安全切换与预设：** 任何修改前都会自动备份至 `backups/original-state.json`，支持一键 **全部回滚**；自动预设默认排除浏览器 WebRTC 策略，以免影响 Zoom、Google Meet、Yandex Telemost、Discord 等视频会议。
4. **导出 `.ps1`：** 支持将所选规则导出为独立可读的 PowerShell 脚本。

---

## 🛡️ 安全与杀毒检测报告

> 完整报告请参阅：**[SECURITY.md](SECURITY.md)**

| 审计项目 | 状态 | 详情 |
| :--- | :--- | :--- |
| **Microsoft Defender (`MpCmdRun.exe`)** | ✅ **未发现威胁 (0)** | 对 `dist/GeoGuard-Anti-AI.exe` 执行全量扫描 |
| **VirusTotal (67 款杀毒引擎)** | ✅ **[0 / 67 安全无毒](https://www.virustotal.com/gui/file/8276d780ca33180b6090c640a0e188b62754b1333bc10f299c6055fa43994474)** | 全部 67 款杀毒引擎均未报毒 |
| **Hybrid Analysis 沙箱** | 🔍 **[查看沙箱报告](https://hybrid-analysis.com/sample/8276d780ca33180b6090c640a0e188b62754b1333bc10f299c6055fa43994474)** | 自动化行为沙箱检测样本 |
| **第三方运行时依赖** | ✅ **零依赖 (`{}`)** | 仅使用 Node.js 内置模块与 Windows 原生 `powershell.exe` |
| **源代码透明度** | ✅ **100% 开源可读** | 无混淆、无加壳、无隐蔽自启动行为 |
| **SHA-256 (`GeoGuard-Anti-AI.exe`)** | 已校验 | `8276D780CA33180B6090C640A0E188B62754B1333BC10F299C6055FA43994474` |

*说明：* 由于便携版 `.exe` 基于 Node.js SEA 打包且未购买商业 EV 代码签名证书，同时工具会读写注册表与 `hosts` 文件，Windows SmartScreen 首次运行时可能会提示未知发布者。您可核对上方 SHA-256 校验值，或直接通过源码运行与构建（`node server.js` / `npm run build:exe`）。

---

## ⭐ Star History

[![Star History Chart](https://api.star-history.com/svg?repos=Gumko/geoguard-anti-ai&type=Date)](https://www.star-history.com/#Gumko/geoguard-anti-ai&Date)

---

## 🤝 参与贡献

欢迎提交新的隐私规则、功能建议或 Bug 反馈：
- 贡献指南：[CONTRIBUTING.md](CONTRIBUTING.md) 与 [行为准则](CODE_OF_CONDUCT.md)
- 提交 [Bug 报告](https://github.com/Gumko/geoguard-anti-ai/issues/new?template=bug_report.yml) 或 [功能建议](https://github.com/Gumko/geoguard-anti-ai/issues/new?template=feature_request.yml)

### 🐞 遇到报错？请附上脱敏调试报告
1. 点击 GeoGuard Anti-AI 窗口右上角的 **ℹ️ 关于 (About)** 按钮。
2. 点击 **🐞 导出调试报告（不含隐私数据）**，浏览器会将 `geoguard-debug-YYYY-MM-DD.json` 保存到您的 **下载 (`Downloads`)** 文件夹。
3. 在提交 [Bug 报告](https://github.com/Gumko/geoguard-anti-ai/issues/new?template=bug_report.yml) 时附上该 JSON 文件（保存前会自动剔除 IPv4/IPv6、用户名、电脑名、MAC 与 `MachineGuid`）。

> 如果 **GeoGuard Anti-AI** 帮您保护了隐私或排查出 VPN 泄露，欢迎点亮右上角 ⭐ 支持一下！

---

## ☕ 支持作者

GeoGuard Anti-AI 100% 免费开源。如果它帮助您保护了隐私或排查了 VPN 泄露，欢迎自愿赞助支持项目持续开发：

| 币种 / 网络 | 钱包地址 |
| :--- | :--- |
| **USDT (TRC-20)** | `TATdZicvZd18KQ3L8MqtNuw2t9cLL4WmKu` |
| **TON / GRAM** | `UQApB3sRWs_IygkQLdPznIDHQcECTC6AC2oW_wUp1YZPibsx` |
| **Bitcoin (BTC)** | `bc1qa9p2t2fckj7u2ld22yk6xye5du0pg9r80c6n43` |
| **Ethereum (ETH)** | `0xCF6d5504aBb02763bc150011015baDCcfd70FBbd` |

---

## 📄 开源协议

MIT — 详见 [LICENSE](LICENSE)。
