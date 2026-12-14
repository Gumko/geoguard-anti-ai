# AGENTS.md — GeoGuard Anti-AI

Instructions and architecture overview for AI coding agents working with this repository.

## Project Overview
- **Stack**: Zero-dependency Node.js (`v20+` / `v24+`) backend + PowerShell (`powershell.exe`) + vanilla HTML/CSS/JS frontend.
- **Target OS**: Windows 10 and Windows 11 (`os.release()` build `< 22000` triggers Windows 10 rule adaptations).
- **Constraint**: Keep zero external runtime `dependencies` in `package.json`.

## File Map
- `rules.js` — Declarative definitions of all 56 rules (`RULES`), `CATEGORIES`, and `GITHUB_SOURCES`.
- `engine.js` — `scanSystem()`, `toggleRule()`, `applyBatch()`, `applyPreset()`, `restoreAll()`, `clearLocationCache()`, `generateExportScript()`. Automatically filters checks by installed browsers and Windows 10 vs 11, and stores original state in `backups/original-state.json`.
- `scanners.js` — Read-only diagnostics: `scanAiAppsAndHistory()`, `scanInstalledBrowsers()`, `scanNetworkDeep()`, `runLiveIpLeakTest()`, `runServicesCheckSuite()`, `checkSingleService()`, `inspectIpDeep()`, `scanExifGpsFolder()`, `scanExifGpsBuffers()`.
- `ai-hygiene.js` — Zero-dependency multi-provider AI Hygiene engine (Claude, OpenAI/Codex, Cursor, Gemini CLI): read-only trace scanners, backup-first cleanup & 1-click backup restore, browser `ant-did` Site Data detector, WSL2/VS Code checks, plaintext AI transcript secret scanner & redactor, local L7 telemetry filter reverse proxy (`api.anthropic.com`), and isolated Claude profile generator.
- `server.js` — Local HTTP server on `127.0.0.1` (`3847`, fallback `3847–3867`). Supports both normal Node execution and Node.js SEA (`node:sea`) portable `.exe` execution with UAC elevation and client heartbeat shutdown.
- `build-exe.js` — Builds `dist/GeoGuard-Anti-AI.exe` using Node.js SEA, `resedit-cli` (multi-size icon + metadata), `postject`, and flips the PE Subsystem to Windows GUI (`2`).
- `public/i18n.js` — IIFE-wrapped `window.GeoI18n` supporting `en`, `ru`, `zh`.
- `public/app.js` — Frontend state, dashboard, rule cards, batch selection, diagnostics, EXIF upload, and anonymized debug report export.

## Verification Commands
```bash
node --check rules.js
node --check engine.js
node --check scanners.js
node --check ai-hygiene.js
node --check server.js
node --check build-exe.js
node --check public/i18n.js
node --check public/app.js
```

## Build Portable Executable
```bash
npm run build:exe
```
