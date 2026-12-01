# <img src="public/logo.svg" width="32" height="32" align="absmiddle" alt="GeoGuard Anti-AI" /> GeoGuard Anti-AI

[English](README.md) | [Русский](README.ru.md) | **简体中文**

**零依赖本地 Windows 10 / 11 隐私与地理定位泄露审计工具** — 基于纯 **Node.js + PowerShell** 构建。

GeoGuard Anti-AI 将社区验证的 Windows 隐私加固规则整合到一个直观的面板中，提供风险等级、清晰说明、副作用提示、自动备份、一键回滚以及实时 IP / DNS / WebRTC 诊断。

![GeoGuard Anti-AI Dashboard](docs/screenshot-dashboard.png)

![Deep IP Inspector & Routes Check](docs/screenshot-ip-check.png)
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
- **照片 EXIF GPS 扫描器：**
  - 零依赖 JPEG EXIF GPS 扫描，支持点击「浏览」选文件或输入目录/文件路径
- **安全与导出：**
  - 首次修改前自动备份至 `backups/original-state.json`，支持一键 **全部回滚**
  - 支持复选框批量应用与导出独立 `.ps1` 脚本
  - 内置 **English / Русский / 中文** 三语界面及首次启动语言选择弹窗
  - 「关于」面板支持导出脱敏调试报告（自动剔除用户名、电脑名、IP、MAC 与 GUID）

---

## 🚀 快速开始

### 方式一：便携版 `.exe`（推荐）
1. 在 [**Releases**](https://github.com/RadaGum/geoguard-anti-ai/releases/latest) 页面下载 `GeoGuard-Anti-AI.exe`。
2. 双击运行（建议允许管理员 UAC 权限以修改系统与网络策略）。
3. 无需安装 Node.js！

### 方式二：从源码运行
需要 Windows 10 / 11 及 **Node.js 20+**（已在 `v24.22.1` 测试通过）：

```bat
GeoGuard-Admin.bat
```
或手动运行：
```bash
node server.js
```
然后访问 `http://127.0.0.1:3847`。

### 自行打包 `.exe`
```bash
npm run build:exe
```
使用 Node.js SEA + `resedit-cli` + `postject` 生成 `dist/GeoGuard-Anti-AI.exe`。

---

## 🙏 参考来源与致谢

本项目规则与检测思路参考了以下优秀开源项目与社区研究：

- [Raphire/Win11Debloat](https://github.com/Raphire/Win11Debloat)
- [ChrisTitusTech/winutil](https://github.com/ChrisTitusTech/winutil)
- [farag2/Sophia-Script-for-Windows](https://github.com/farag2/Sophia-Script-for-Windows)
- [undergroundwires/privacy.sexy](https://github.com/undergroundwires/privacy.sexy)
- [hellzerg/optimizer](https://github.com/hellzerg/optimizer)
- [builtbybel/Bloatynosy](https://github.com/builtbybel/Bloatynosy)
- [hagezi/dns-blocklists](https://github.com/hagezi/dns-blocklists)
- [crazy-max/WindowsSpyBlocker](https://github.com/crazy-max/WindowsSpyBlocker)
- [Net.Coffee (ip.net.coffee)](https://ip.net.coffee/)

---

## 📄 开源协议

MIT — 详见 [LICENSE](LICENSE)。
