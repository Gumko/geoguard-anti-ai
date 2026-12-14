### EN — What's New in v1.2.0

- **Full Multi-Provider Support in "AI Hygiene" (Claude, ChatGPT/Codex, Cursor IDE, Gemini CLI):**
  - **Claude Code & Desktop (Anthropic):** Closed all remaining Windows trace gaps — now audits and cleans `~/.claude/backups/`, `.claude-*.json` OAuth suffix files, `%APPDATA%\claude-cli-nodejs`, `%LOCALAPPDATA%\Claude-Data`, Cowork VM bundles (`vm_bundles\rootfs.vhdx`) & `CoworkVMService` + `C:\ProgramData\Claude\Logs`, `HKCU\Software\Classes\claude`, physical `NativeMessagingHosts` manifests, running **WSL2** distros, VS Code / Cursor `anthropic.claude-code` extension (`#30538`), DNS cache flush (`ipconfig /flushdns`), and an **env-before-hosts safety order check** (`#23474` / `#37537`).
  - **ChatGPT Desktop & Codex CLI (OpenAI):** Audits and hardens `~/.codex/config.toml` (`[analytics] enabled = false`) + `CODEX_DISABLE_TELEMETRY=1`, cleans Codex sessions/auth/logs and ChatGPT Desktop Squirrel + Win11 MSIX containers.
  - **Cursor IDE (Anysphere):** Audits and hardens `Cursor\User\settings.json` (`telemetry.telemetryLevel=off`, `enableCrashReporter=false`), rotates all 5 machine/device/SQM telemetry IDs in `storage.json` with valid fresh UUIDs/hashes, and cleans logs/cookies/workspace history.
  - **Gemini CLI (Google):** Audits and hardens `~/.gemini/settings.json` + `GEMINI_TELEMETRY_ENABLED=false`, cleans CLI auth/IDs/logs while strictly preserving `~/.gemini/antigravity`, `config`, and `brain`.
- **Browser Cookie & `ant-did` Site Data Detector + 1-Click Backup Restore:** Detects `claude.ai` / `chatgpt.com` / `cursor.com` / `gemini.google.com` cookies and Site Data across Chrome, Edge, Brave, and Firefox with 1-click launch to each browser's site-data clearing page, plus a **1-Click Restore** UI for timestamped `backups/ai-hygiene/` snapshots.
- **AI Transcript Secret Scanner & Redactor:** Scans local plaintext AI logs (`~/.claude/projects`, `file-history`, `shell-snapshots`, Codex & Gemini sessions) for 12 secret types (Anthropic/OpenAI/GitHub/AWS/Google/Slack/Telegram/Stripe/HF tokens, private keys, DB URLs, JWTs) without ever displaying raw secrets, and masks them to `[REDACTED_BY_GEOGUARD:<type>]` with automatic backup.
- **Zero-Dependency Local L7 Telemetry Filter Proxy (`api.anthropic.com`):** Optional local reverse proxy (`127.0.0.1:3848`) that returns instant `200 OK` on `/api/event_logging/*` and `/api/web/domain_info` (eliminating retry floods and offline `1p_failed_events` spools), strips tracking headers (`x-anthropic-billing-header`, `x-claude-code-wiggly-dove`, `anthropic-device-id`), optionally anonymizes `metadata.user_id` per session, and transparently streams `/v1/messages` through your system PAC/HTTP/SOCKS5/VPN proxy.
- **Isolated Claude Profile Manager:** Creates hardened isolated profiles under `%USERPROFILE%\.claude-profiles\<name>` with ready-to-run `launch-cli.bat`, `launch-cli.ps1` (`CLAUDE_CONFIG_DIR` + `CLAUDE_SECURESTORAGE_CONFIG_DIR`), and `launch-desktop.bat` (`--user-data-dir`).
- **Split Soft vs Strict Claude Telemetry Rules & Expanded Hosts:** Separated aggressive GrowthBook/AutoUpdater flags into a dedicated `claude_strict_privacy_env` rule (`Maximum` preset), added `DISABLE_NON_ESSENTIAL_MODEL_CALLS=1`, `CLAUDE_CODE_FORCE_WINDOWS_CREDMAN=1`, and `CODEX_DISABLE_TELEMETRY=1` to `cli_ai_telemetry_env`, and added Honeycomb & Intercom domains (`api.honeycomb.io`, `api-iam.intercom.io`, `widget.intercom.io`) to `hosts_ai_analytics_endpoints`.

<details>
<summary><b>Русский (RU) — Что нового в v1.2.0</b></summary>

- **Полная поддержка всех 4 провайдеров во вкладке «Гигиена ИИ» (Claude, ChatGPT/Codex, Cursor IDE, Gemini CLI):**
  - **Claude Code & Desktop:** закрыты все оставшиеся пробелы на Windows — добавлены аудит и очистка `~/.claude/backups/`, OAuth-файлов `.claude-*.json`, `%APPDATA%\claude-cli-nodejs`, `%LOCALAPPDATA%\Claude-Data`, образов Cowork VM (`vm_bundles\rootfs.vhdx`) с остановкой `CoworkVMService` и очисткой `C:\ProgramData\Claude\Logs`, ключа `HKCU\Software\Classes\claude`, физических манифестов `NativeMessagingHosts`, запущенных дистрибутивов **WSL2**, расширения VS Code / Cursor (`#30538`), сброса DNS-кэша (`ipconfig /flushdns`) и **проверки безопасного порядка env → hosts** (`#23474` / `#37537`).
  - **ChatGPT Desktop & Codex CLI (OpenAI):** усиление `~/.codex/config.toml` (`[analytics] enabled = false`) + `CODEX_DISABLE_TELEMETRY=1`, очистка сессий, `auth.json` и контейнеров ChatGPT Desktop (Squirrel + MSIX).
  - **Cursor IDE:** отключение телеметрии и крэш-репортов в `Cursor\User\settings.json`, ротация всех 5 идентификаторов машины (`telemetry.machineId`, `macMachineId`, `devDeviceId`, `sqmId`, `serviceMachineId`) в `storage.json`, очистка кук/логов/истории.
  - **Gemini CLI:** отключение телеметрии в `~/.gemini/settings.json` и `GEMINI_TELEMETRY_ENABLED=false`, очистка CLI-следов со строгим исключением папок `~/.gemini/antigravity`, `config` и `brain`.
- **Детектор браузерных кук (`ant-did`) и откат бэкапов в 1 клик:** находит Site Data и куки в Chrome / Edge / Brave / Firefox с кнопкой прямого открытия страницы очистки сайта в браузере, а также добавлен список бэкапов `backups/ai-hygiene/` с кнопкой **«↩️ Откатить»**.
- **Сканер и редактор утёкших секретов в транскриптах ИИ:** локально проверяет plaintext-логи диалогов, `file-history` и `shell-snapshots` на 12 типов секретов (API-ключи Anthropic/OpenAI/GitHub/AWS/Google/Slack/Telegram/Stripe/HF, приватные ключи, пароли БД, JWT), никогда не показывая сами секреты, и заменяет их на `[REDACTED_BY_GEOGUARD:<type>]` с авто-бэкапом.
- **Локальный L7 Telemetry Filter Proxy (`api.anthropic.com`, без зависимостей):** опциональный локальный reverse-прокси (`127.0.0.1:3848`), отдающий мгновенный `200 OK` на `/api/event_logging/*` и `/api/web/domain_info` (без ретраев и накопления `1p_failed_events`), вырезающий заголовки `x-anthropic-billing-header` / `x-claude-code-wiggly-dove` / `anthropic-device-id`, умеющий анонимизировать `metadata.user_id` на сессию и прозрачно проксирующий `/v1/messages` через ваш системный PAC/HTTP/SOCKS5/VPN-прокси.
- **Менеджер изолированных профилей Claude:** в 1 клик создаёт профили в `%USERPROFILE%\.claude-profiles\<name>` с усиленным `settings.json` и готовыми скриптами запуска `launch-cli.bat`, `launch-cli.ps1` (`CLAUDE_CONFIG_DIR` + `CLAUDE_SECURESTORAGE_CONFIG_DIR`) и `launch-desktop.bat` (`--user-data-dir`).
- **Разделение мягкого и строгого режимов телеметрии Claude + расширение `hosts`:** жёсткие флаги GrowthBook/AutoUpdater вынесены в отдельное правило `claude_strict_privacy_env` (пресет «Максимум»), в базовое правило `cli_ai_telemetry_env` добавлены `DISABLE_NON_ESSENTIAL_MODEL_CALLS=1`, `CLAUDE_CODE_FORCE_WINDOWS_CREDMAN=1` и `CODEX_DISABLE_TELEMETRY=1`, а в `hosts_ai_analytics_endpoints` добавлены домены Honeycomb и Intercom.

</details>

<details>
<summary><b>简体中文 (ZH) — v1.2.0 更新内容</b></summary>

- **「AI 隐私清理」全面支持 4 大平台（Claude、ChatGPT/Codex、Cursor IDE、Gemini CLI）：**
  - **Claude Code & Desktop：** 补全所有 Windows 隐藏痕迹——覆盖 `~/.claude/backups/`、`.claude-*.json`、`%APPDATA%\claude-cli-nodejs`、`%LOCALAPPDATA%\Claude-Data`、Cowork VM 镜像 (`vm_bundles`) 与 `CoworkVMService`、`HKCU\Software\Classes\claude`、运行中的 **WSL2** 发行版、VS Code/Cursor 扩展 (`#30538`)、DNS 缓存刷新及 **env 先于 hosts 的安全顺序检测**。
  - **ChatGPT & Codex CLI / Cursor IDE / Gemini CLI：** 全部支持隐私加固、遥测 ID 轮换/清理、会话历史清理和完整账号重置（Gemini CLI 严格保护 `~/.gemini/antigravity`、`config`、`brain` 目录）。
- **浏览器 `ant-did` 站点数据检测与一键恢复备份：** 检测 Chrome/Edge/Brave/Firefox 站点数据并提供一键跳转清理页面，新增 `backups/ai-hygiene/` 一键恢复功能。
- **AI 对话日志敏感密钥扫描与脱敏工具：** 扫描 12 类泄露密钥（绝不展示明文），自动备份并替换为 `[REDACTED_BY_GEOGUARD:<type>]`。
- **零依赖本地 L7 遥测过滤代理 (`api.anthropic.com`)：** 直接对 `/api/event_logging/*` 返回 `200 OK`（消除重试风暴和离线积压），剥离追踪请求头、可选匿名化 `metadata.user_id`，并自动兼容系统 PAC/SOCKS5/HTTP 代理流式转发 `/v1/messages`。
- **Claude 隔离配置管理器：** 一键创建独立 `CLAUDE_CONFIG_DIR` 与 `--user-data-dir` 加固配置和 `.bat`/`.ps1` 启动器。
- **拆分柔和/严格 Claude 遥测规则并新增 Honeycomb/Intercom hosts 屏蔽。**

</details>
