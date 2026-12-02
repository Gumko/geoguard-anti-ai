# Security Policy & Malware Audit Report

## 1. Malware & Antivirus Verification Report

**GeoGuard Anti-AI** is 100% open-source, contains **zero external runtime dependencies** (`dependencies: {}` in `package.json`), and performs no obfuscated, hidden, or background network activity.

| Check | Result | Details |
| :--- | :--- | :--- |
| **Microsoft Defender (`MpCmdRun.exe`)** | ✅ **0 threats found** | Scanned `dist/GeoGuard-Anti-AI.exe` (`ScanType 3`) |
| **VirusTotal (67 AV engines)** | ✅ **[0 / 67 Clean](https://www.virustotal.com/gui/file/8276d780ca33180b6090c640a0e188b62754b1333bc10f299c6055fa43994474)** | No security vendors flagged this file as malicious |
| **Hybrid Analysis Sandbox** | 🔍 **[View Sample Report](https://hybrid-analysis.com/sample/8276d780ca33180b6090c640a0e188b62754b1333bc10f299c6055fa43994474)** | Submitted sample for behavioral sandbox analysis |
| **Runtime Dependencies (`package.json`)** | ✅ **0 external packages** | Pure Node.js built-in modules + `powershell.exe` |
| **Source Code Transparency** | ✅ **6 readable `.js` files** | No minification, no obfuscation, no packed payloads |
| **Telemetry / Analytics** | ✅ **None** | Localhost HTTP server bound strictly to `127.0.0.1` |
| **Executable Format** | **Node.js SEA** | Single Executable Application (`build-exe.js`) |

### Latest Portable `.exe` Checksum
- **File:** `dist/GeoGuard-Anti-AI.exe` (`90.1 MB`)
- **SHA-256:** `8276D780CA33180B6090C640A0E188B62754B1333BC10F299C6055FA43994474`

Verify on Windows PowerShell before running:
```powershell
Get-FileHash .\GeoGuard-Anti-AI.exe -Algorithm SHA256
```

---

## 2. Why Unsigned Node.js SEA Binaries May Trigger SmartScreen / Heuristic Warnings

1. **No paid EV Code Signing certificate:** Open-source portable `.exe` builds without a commercial Authenticode signature trigger Windows Defender SmartScreen ("Windows protected your PC") on first download.
2. **Legitimate system-audit actions:** GeoGuard reads and modifies Windows Registry policies (`HKLM`/`HKCU`), services (`lfsvc`, `DiagTrack`), Windows Firewall rules, and the `hosts` file — actions that generic heuristics watch closely.

### Verify or Build Yourself
If you prefer not to run prebuilt binaries, inspect the 6 source files (`rules.js`, `engine.js`, `scanners.js`, `server.js`, `public/app.js`, `public/i18n.js`) and run directly from source or build your own `.exe`:
```bash
node server.js
# or build locally:
npm run build:exe
```

---

## 3. Reporting a Vulnerability

If you discover a security issue or privacy bug, please open an issue or report it privately to the repository maintainer via GitHub.
