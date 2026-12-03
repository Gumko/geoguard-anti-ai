# <img src="public/logo.svg" width="32" height="32" align="absmiddle" alt="GeoGuard Anti-AI" /> GeoGuard Anti-AI

**English** | [Русский](README.ru.md) | [简体中文](README.zh.md)

[![Release](https://img.shields.io/github/v/release/Gumko/geoguard-anti-ai?style=flat-square&color=38bdf8)](https://github.com/Gumko/geoguard-anti-ai/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/Gumko/geoguard-anti-ai/total?style=flat-square&color=0ea5e9)](https://github.com/Gumko/geoguard-anti-ai/releases)
[![Build](https://img.shields.io/github/actions/workflow/status/Gumko/geoguard-anti-ai/release.yml?style=flat-square)](https://github.com/Gumko/geoguard-anti-ai/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-34d399?style=flat-square)](LICENSE)
[![Platform](https://img.shields.io/badge/Windows-10%20%7C%2011-0078d4?style=flat-square)](README.md)
[![VirusTotal](https://img.shields.io/badge/VirusTotal-0%2F67%20Clean-22c55e?style=flat-square)](https://github.com/Gumko/geoguard-anti-ai/releases/latest)

<p>
  <a href="#quick-start">Quick Start</a> •
  <a href="#features">Features</a> •
  <a href="#comparison">Why GeoGuard</a> •
  <a href="#how-it-works">How It Works</a> •
  <a href="#security">Security</a> •
  <a href="#roadmap">Roadmap</a> •
  <a href="llms.txt">llms.txt</a>
</p>

**Zero-dependency local Windows 10 / 11 privacy, telemetry & geolocation leak auditor** — built with pure **Node.js + PowerShell**.

GeoGuard Anti-AI brings together 55 Windows privacy & telemetry rules (207 checks), OS side-channel checks, AI-agent audits, and live IP/DNS/WebRTC diagnostics into one local dashboard with automatic backups and one-click rollback.

![GeoGuard Anti-AI Dashboard](docs/screenshot-dashboard.png)

---

<a id="quick-start"></a>
## 🚀 Quick Start (Under 30 Seconds)

### Option 1: One-Line PowerShell (Portable `.exe`)
Download the latest release directly from GitHub and launch it (no Node.js required):
```powershell
irm https://github.com/Gumko/geoguard-anti-ai/releases/latest/download/GeoGuard-Anti-AI.exe -OutFile GeoGuard-Anti-AI.exe; .\GeoGuard-Anti-AI.exe
```
Or download manually from [**Releases**](https://github.com/Gumko/geoguard-anti-ai/releases/latest) and verify `SHA256SUMS.txt` (`Get-FileHash .\GeoGuard-Anti-AI.exe -Algorithm SHA256`).

<details>
<summary><b>Option 2: Run from Source or Build <code>.exe</code> Yourself (Node.js 20+)</b></summary>

```bash
git clone https://github.com/Gumko/geoguard-anti-ai.git
cd geoguard-anti-ai
node server.js   # or run GeoGuard-Admin.bat as Administrator
```
Open `http://127.0.0.1:3847`. To build `dist/GeoGuard-Anti-AI.exe`:
```bash
npm run build:exe
```

</details>

---

<a id="features"></a>
## ✨ Features

- **55 Privacy & Telemetry Rules (207 Checks)** across **System & Apps**, **Browsers**, and **Network & Leaks**:
  - Windows Location Service (`lfsvc`), Sensors, `ConsentStore`, `LfSvc\Cache` cleaner, Auto Timezone, Find My Device
  - Windows 11 AI Privacy: Recall (`DisableAIDataAnalysis` + `AllowRecallEnablement`), Copilot (`TurnOffWindowsCopilot` + `RemoveMicrosoftCopilotApp`), Click To Do, Paint/Notepad AI & `textAndImageGeneration`, Widgets, Clipboard Cloud Sync
  - Deep Telemetry: `DiagTrack`, `dmwappushservice`, `AllowTelemetry`, `OneSettings`, `AllowDeviceNameInTelemetry`, `CloudContent`, `EnableCdp`, ETW AutoLoggers, AppCompat/CEIP, 13 Scheduled Tasks (including `DeviceCensus`, `KernelCeipTask`, `UsbCeip`, `RefreshCache`), NVIDIA / Intel / Adobe / Office telemetry, and `hosts` blocking (Microsoft, Mozilla & AI analytics)
  - AI CLI & SDK Opt-Outs: sets official opt-out env vars (`DO_NOT_TRACK`, `OTEL_SDK_DISABLED`, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`, `GEMINI_TELEMETRY_ENABLED`, `GOOSE_DISABLE_TELEMETRY`, `CONTINUE_CLI_ENABLE_TELEMETRY`, `GH_TELEMETRY`, `HF_HUB_DISABLE_TELEMETRY`, `LANGSMITH_TRACING`, `LITELLM_TELEMETRY_DISABLED`, `CHROMA_ANONYMIZED_TELEMETRY`, `POSTHOG_DISABLED`, `SENTRY_ENABLED`, etc.)
  - Browser Policies (Chrome, Edge, Brave, Firefox — auto-filtered to installed browsers): Geolocation, WebRTC UDP, Built-In Browser AI & Telemetry (Chrome GenAI/Gemini Nano, Edge Copilot Sidebar/Shopping/SiteInfo, Brave Leo/P3A/Stats, Firefox AI/Pocket/Studies), Privacy Sandbox, QUIC/HTTP3, and Background DNS Prefetching
  - Network Hardening: SMHNR (`DisableSmartNameResolution`), DoH, Teredo (`DisabledComponents` bitmask), IPv6, mDNS/LLMNR, WPAD, NCSI, Wi-Fi Sense, `WlanSvc` (Ethernet-only with confirmation), Firewall outbound UDP 123 (NTP)
- **OS Side-Channel Fingerprint, Browsers & AI Audit:**
  - Instant red-pulse alerts with fix advice for Windows Country/Currency/Timezone mismatches, `LocaleName`, `Device setup region`, Keyboard Layouts, Proxy visibility, and `MachineGuid`
  - Instant browser language vs region mismatch alerts directly on the **Browsers** tab
  - Detects installed/running AI & Desktop apps (Claude, ChatGPT/Codex, Google Antigravity/Gemini CLI, Grok Desktop, Cursor / Grok Build, Windsurf, Perplexity, Copilot, Ollama) and runs AI-agent hygiene checks
- **IP & Routes Check (Read-Only):**
  - 31-service split-tunneling & availability check (AI APIs, Social, Cloudflare edge nodes)
  - 3-round live DNS resolver leak check (`whoami.akamai.net`), IPv4/IPv6 dual-stack check, WebRTC Multi-STUN UDP check
  - Deep IP Inspector: multi-source geo comparison, 12 DNSBL blacklists, RIPE Stat BGP/RPKI (with clear `VALID` / `NO ROA` / `INVALID` tooltips), RDAP/WHOIS, open port scan, and regional map

![Deep IP Inspector & Routes Check](docs/screenshot-ip-check.png)

- **Photo EXIF GPS Scanner:**
  - Zero-dependency JPEG EXIF GPS scanner supporting file browse (`📂 Browse...`) and folder/file paths
- **Safety, Updates & Export:**
  - Automatic backup to `backups/original-state.json` before any change + one-click **Restore All**
  - Built-in **Check for Updates** in **About** with a pulsing highlight when a newer release is available
  - Batch selection checkboxes + floating action bar + standalone `.ps1` export
  - Multilanguage UI (**English**, **Русский**, **中文**) with instant live re-translation and first-launch language picker
  - Anonymized Debug Report export in **About** (strips usernames, PC name, IPs, MACs, and GUIDs)

---

<a id="comparison"></a>
## ⚖️ Why GeoGuard Anti-AI?

| Capability | GeoGuard Anti-AI | Manual `.ps1` Tweakers | Online IP Checkers |
| :--- | :---: | :---: | :---: |
| **Visual Audit + Side-Effect Warnings** | ✅ | ❌ | ❌ |
| **Automatic Snapshot & 1-Click Rollback** | ✅ | ⚠️ Partial | ❌ |
| **OS Side-Channels (`Locale`, `GeoID`, `Timezone`, `MachineGuid`)** | ✅ | ❌ | ❌ |
| **31-Service Split-Tunneling + DNS/WebRTC/RIPE** | ✅ | ❌ | ⚠️ Separate sites |
| **Video-Call Safe Presets (Zoom / Meet / Telemost)** | ✅ | ⚠️ Often breaks WebRTC | ❌ |
| **Zero External Dependencies + Portable `.exe`** | ✅ | ⚠️ Script-only | 🌐 Cloud-only |

---

<a id="roadmap"></a>
## 🗺️ Roadmap

- [x] 55 Windows 10/11 privacy & telemetry rules with automatic `backups/original-state.json` & 1-click rollback
- [x] Deep IP Inspector (12 DNSBLs, RIPE BGP/RPKI, RDAP/WHOIS, map) & 31-service split-tunneling check
- [x] Video-call safe presets (Zoom, Google Meet, Yandex Telemost, Discord)
- [x] Automated Windows SEA release pipeline with SHA-256, VirusTotal & Hybrid Analysis
- [ ] Browser policy support for Opera & Vivaldi ([#1](https://github.com/Gumko/geoguard-anti-ai/issues/1))
- [ ] Japanese (`ja`) & German (`de`) UI localizations ([#2](https://github.com/Gumko/geoguard-anti-ai/issues/2))
- [ ] Expanded AI Desktop/CLI client audit: Zed, Cline, Roo Code, LM Studio, Jan ([#3](https://github.com/Gumko/geoguard-anti-ai/issues/3))

---

## 💡 Common Use Cases & FAQ

<details>
<summary><b>Click to expand common use cases & troubleshooting</b></summary>

- **Preventing AI Desktop/CLI apps (Claude Code, ChatGPT, Codex, Antigravity, Cursor / Grok Build) from detecting your real region:** audits OS side-channels (`LocaleName`, Country/Currency/Timezone, `Device setup region`, proxy env vars, `MachineGuid`) and disables Windows location/sensor APIs, `SMHNR`, and telemetry.
- **Fixing DNS, IPv6, Teredo, and WebRTC UDP leaks behind a VPN:** disables `Smart Multi-Homed Name Resolution`, `Teredo`, `QUIC/HTTP3`, background DNS prefetching, and verifies 31 services + 3-round Akamai DNS resolver + WebRTC STUN + Cloudflare edge nodes.
- **Safe rollback & portability:** every modified key/service/task is snapshotted to `backups/original-state.json` before changes, and you can export an anonymized debug report or standalone `.ps1` script.
- **For AI Agents & Crawlers:** see [llms.txt](llms.txt) and [AGENTS.md](AGENTS.md).

</details>

---

<a id="how-it-works"></a>
## ⚙️ How It Works

GeoGuard Anti-AI runs strictly locally on `127.0.0.1` (`3847`–`3867`) — no background services, no kernel drivers, and no telemetry.

```mermaid
flowchart LR
  UI["Web Dashboard (127.0.0.1)"] --> API["Local Node.js Server"]
  API -->|"Read-Only Audit"| PS["powershell.exe / Registry / WMI"]
  API -->|"On-Demand Checks"| Net["31 Services / DNS / WebRTC / RIPE"]
  API -->|"1. Snapshot Before Edit"| Bkp["backups/original-state.json"]
  Bkp -->|"2. Apply or 1-Click Rollback"| PS
```

1. **Read-Only Audit (`Scan Windows`):** Queries Windows Registry policies, services (`lfsvc`, `DiagTrack`), scheduled tasks, installed browsers, `ConsentStore`, and OS side-channels (`LocaleName`, `GeoID`, `Timezone`, `MachineGuid`) without changing anything.
2. **On-Demand Network & IP Checks (`Scan Everything` / `IP & Routes Check`):** Only when you click scan, probes 31 endpoints, 3-round Akamai DNS resolver, WebRTC STUN, and RIPE/RDAP/DNSBL directly from your machine.
3. **Safe Toggles & Presets:** Snapshots original values to `backups/original-state.json` before any edit, supports one-click **Restore All**, and skips browser WebRTC policies in auto-presets so video calls (Zoom, Google Meet, Yandex Telemost, Discord) keep working.
4. **Standalone `.ps1` Export:** Exports any selected rules into a clean PowerShell script you can review or run offline.

---

<a id="security"></a>
## 🛡️ Security & Virus Scan Report

> Full verification details: **[SECURITY.md](SECURITY.md)** — every GitHub Release automatically publishes its exact `SHA256SUMS.txt`, VirusTotal scan link, and Hybrid Analysis link on [**Releases**](https://github.com/Gumko/geoguard-anti-ai/releases/latest).

| Audit Criterion | Status | Details |
| :--- | :--- | :--- |
| **Microsoft Defender (`MpCmdRun.exe`)** | ✅ **0 threats found** | Clean scan on `dist/GeoGuard-Anti-AI.exe` |
| **VirusTotal (67 AV engines)** | ✅ **[0 / 67 Clean (Baseline)](https://www.virustotal.com/gui/file/8276d780ca33180b6090c640a0e188b62754b1333bc10f299c6055fa43994474)** | Every release is auto-submitted to VirusTotal (link in each Release page) |
| **Hybrid Analysis** | 🔍 **[Latest Release Reports](https://github.com/Gumko/geoguard-anti-ai/releases/latest)** | Automated sandbox sample analysis attached to each Release |
| **SHA-256 (`GeoGuard-Anti-AI.exe`)** | ✅ **Auto-Verified** | Published in `SHA256SUMS.txt` on every [**Release**](https://github.com/Gumko/geoguard-anti-ai/releases/latest) |
| **Runtime Dependencies** | ✅ **Zero (`{}`)** | Pure Node.js built-ins + native Windows `powershell.exe` |
| **Source Code** | ✅ **100% Open & Readable** | No obfuscation, no packed scripts, no background autorun |

*Note:* Because the portable `.exe` is an unsigned Node.js Single Executable Application (SEA) that audits Registry keys and the `hosts` file, Windows SmartScreen may show an unknown publisher prompt. You can verify `SHA256SUMS.txt` from the release page or run/build directly from source (`node server.js` / `npm run build:exe`).

---

## ⭐ Star History

[![Star History Chart](https://api.star-history.com/svg?repos=Gumko/geoguard-anti-ai&type=Date)](https://www.star-history.com/#Gumko/geoguard-anti-ai&Date)

---

## 🤝 Contributing

Contributions, new privacy rules, and bug reports are welcome!
- Read [CONTRIBUTING.md](CONTRIBUTING.md) and our [Code of Conduct](CODE_OF_CONDUCT.md)
- Open a [Bug Report](https://github.com/Gumko/geoguard-anti-ai/issues/new?template=bug_report.yml) or [Feature Request](https://github.com/Gumko/geoguard-anti-ai/issues/new?template=feature_request.yml)

### 🐞 Found a Bug? Attach an Anonymized Debug Report
1. Click **ℹ️ About** in the top-right corner of the GeoGuard Anti-AI window.
2. Click **🐞 Download Debug Report (No Private Data)** — your browser saves `geoguard-debug-YYYY-MM-DD.json` to your **Downloads** folder.
3. Click **🐛 Report a Bug** right next to it (or open a [Bug Report](https://github.com/Gumko/geoguard-anti-ai/issues/new?template=bug_report.yml)) and attach that JSON file. All personal data (IPv4/IPv6, username, PC name, MAC, and `MachineGuid`) is stripped automatically before saving.

> If **GeoGuard Anti-AI** helped protect your privacy or fix a VPN leak, consider giving the repository a ⭐ — it helps others discover the project!

---

## 🙏 Credits & Analyzed Open-Source Sources

<details>
<summary><b>Community projects & research behind GeoGuard Anti-AI</b></summary>

- [Raphire/Win11Debloat](https://github.com/Raphire/Win11Debloat) · [ChrisTitusTech/winutil](https://github.com/ChrisTitusTech/winutil) · [farag2/Sophia-Script-for-Windows](https://github.com/farag2/Sophia-Script-for-Windows)
- [undergroundwires/privacy.sexy](https://github.com/undergroundwires/privacy.sexy) · [hellzerg/optimizer](https://github.com/hellzerg/optimizer) · [builtbybel/Bloatynosy](https://github.com/builtbybel/Bloatynosy)
- [hagezi/dns-blocklists](https://github.com/hagezi/dns-blocklists) · [crazy-max/WindowsSpyBlocker](https://github.com/crazy-max/WindowsSpyBlocker) · [Net.Coffee (ip.net.coffee)](https://ip.net.coffee/)

</details>

---

## ☕ Support the Project

GeoGuard Anti-AI is 100% free and open-source. If it helped protect your privacy or fix a VPN leak, voluntary donations are greatly appreciated:

| Coin / Network | Address |
| :--- | :--- |
| **USDT (TRC-20)** | `TATdZicvZd18KQ3L8MqtNuw2t9cLL4WmKu` |
| **TON / GRAM** | `UQApB3sRWs_IygkQLdPznIDHQcECTC6AC2oW_wUp1YZPibsx` |
| **Bitcoin (BTC)** | `bc1qa9p2t2fckj7u2ld22yk6xye5du0pg9r80c6n43` |
| **Ethereum (ETH)** | `0xCF6d5504aBb02763bc150011015baDCcfd70FBbd` |

---

## 📄 License

MIT — see [LICENSE](LICENSE).
