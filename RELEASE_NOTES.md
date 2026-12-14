### EN — What's New in v1.1.0

- **New Extensible "AI Hygiene" Tab (Claude Code & Desktop):** Added a dedicated tab designed to audit and clean local AI provider telemetry, device identifiers, and account traces on Windows — starting with **Claude Code CLI & Claude Desktop** (with upcoming slots for ChatGPT/Codex CLI, Cursor IDE, and Gemini CLI):
  - **Read-Only Trace Audit:** Inspects `~/.claude.json` identity & experiment keys (key names only, zero secrets exposed), `~/.claude/settings.json` hardening flags, offline telemetry spools (`~/.claude/telemetry/`), transcripts & snapshots, `%TEMP%\claude*`, Squirrel & hidden Windows 11 **MSIX** Electron containers (`LocalCache\Roaming\Claude` & `claude-cli-nodejs`), `CoworkVMService`, Windows Credential Manager entries, `NativeMessagingHosts`, and autostart keys.
  - **4 Backup-First Actions:** `Harden settings.json` (11 privacy flags + `skipWebFetchPreflight` + empty `attribution`), `Reset Telemetry & Device IDs` (rotates `userID`/`machineID`/GrowthBook caches & clears spools while preserving login), `Wipe Session History`, and `Full Account & Trace Reset` (gracefully closes Claude processes, wipes Electron/MSIX cookies & `Local State`, clears Windows Credential Manager & registry hooks, and reminds you to clear `claude.ai` browser cookies). Every modifying action automatically saves a timestamped backup under `backups/ai-hygiene/`.
- **Expanded Claude Code Telemetry Rules:**
  - `cli_ai_telemetry_env` now sets 8 additional Claude Code privacy flags (`CLAUDE_CODE_DISABLE_1P_EVENT_LOGGING=1`, `DISABLE_BUG_COMMAND=1`, `CLAUDE_CODE_ATTRIBUTION_HEADER=0`, `CLAUDE_CODE_HIDE_ACCOUNT_INFO=1`, `CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL=1`, `CLAUDE_CODE_DISABLE_CLOUD_MDM=1`, `DISABLE_INSTALLATION_CHECKS=1`, `CLAUDE_CODE_GB_DISK_CACHE_WHEN_TELEMETRY_OFF=1`).
  - `hosts_ai_analytics_endpoints` adds real Claude telemetry endpoints (`http-intake.logs.us5.datadoghq.com`, `browser-intake-us5-datadoghq.com`, `o1158394.ingest.us.sentry.io`, `statsig.anthropic.com`, `cdn.segment.com`) while keeping `api.anthropic.com` untouched.
- **Refreshed Brand Icon & Portable `.exe` Metadata:** Updated the GeoGuard Anti-AI shield emblem (`logo.svg`, multi-size `logo.ico`, and `.exe` icon).

<details>
<summary><b>Русский (RU) — Что нового в v1.1.0</b></summary>

- **Новая расширяемая вкладка «Гигиена ИИ» (Claude Code & Desktop):** добавлен отдельный раздел для аудита и безопасной очистки телеметрии, идентификаторов устройства и следов старых сессий ИИ-клиентов в Windows — первым реализован провайдер **Claude Code CLI и Claude Desktop** (архитектура готова для ChatGPT/Codex CLI, Cursor IDE и Gemini CLI):
  - **Read-only аудит следов:** проверяет ключи идентификации и экспериментов в `~/.claude.json` (только имена ключей, без чтения токенов), защищённость `~/.claude/settings.json`, офлайн-очередь телеметрии (`~/.claude/telemetry/`), транскрипты и снапшоты, `%TEMP%\claude*`, Squirrel и скрытые контейнеры Windows 11 **MSIX** (`LocalCache\Roaming\Claude` и `claude-cli-nodejs`), службу `CoworkVMService`, Диспетчер учётных данных Windows (включая локализованный вывод `cmdkey`), ключи `NativeMessagingHosts` и автозапуск.
  - **4 действия с автоматическим бэкапом:** «Усилить settings.json» (11 env-флагов + `skipWebFetchPreflight` + пустой `attribution`), «Сбросить телеметрию и ID устройства» (удаляет `userID`/`machineID`/GrowthBook-кэш и спулы без выхода из аккаунта), «Очистить историю сессий» и «Полный сброс аккаунта и следов» (закрывает процессы Claude, очищает Electron/MSIX cookies и `Local State`, удаляет записи Credential Manager и ключи реестра, напоминает очистить cookies `claude.ai` в браузере). Перед изменением создаётся резервная копия в `backups/ai-hygiene/`.
- **Расширенные правила защиты от телеметрии Claude Code:**
  - В правило `cli_ai_telemetry_env` добавлены 8 новых флагов (`CLAUDE_CODE_DISABLE_1P_EVENT_LOGGING=1`, `DISABLE_BUG_COMMAND=1`, `CLAUDE_CODE_ATTRIBUTION_HEADER=0`, `CLAUDE_CODE_HIDE_ACCOUNT_INFO=1`, `CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL=1`, `CLAUDE_CODE_DISABLE_CLOUD_MDM=1`, `DISABLE_INSTALLATION_CHECKS=1`, `CLAUDE_CODE_GB_DISK_CACHE_WHEN_TELEMETRY_OFF=1`).
  - В правило `hosts_ai_analytics_endpoints` добавлены реальные домены телеметрии Claude (`http-intake.logs.us5.datadoghq.com`, `browser-intake-us5-datadoghq.com`, `o1158394.ingest.us.sentry.io`, `statsig.anthropic.com`, `cdn.segment.com`) без блокировки рабочего `api.anthropic.com`.
- **Обновлённый логотип и иконка `.exe`:** новая эмблема-щит GeoGuard Anti-AI в веб-интерфейсе и портативном `.exe`.

</details>

<details>
<summary><b>简体中文 (ZH) — v1.1.0 更新内容</b></summary>

- **新增可扩展的「AI 隐私清理」标签页（支持 Claude Code 与 Desktop）：** 专为 Windows 下审计和清理 AI 客户端遥测队列、设备标识及历史会话痕迹设计，首发支持 **Claude Code CLI 与 Claude Desktop**（已预留 ChatGPT/Codex CLI、Cursor IDE、Gemini CLI 扩展槽位）：
  - **只读痕迹审计：** 检查 `~/.claude.json` 中的设备与实验字段名（绝不泄露密钥）、`~/.claude/settings.json` 加固状态、离线遥测队列 (`~/.claude/telemetry/`)、对话记录与快照、`%TEMP%\claude*`、Squirrel 及 Windows 11 **MSIX** 虚拟化 Electron 容器、`CoworkVMService` 服务、Windows 凭据管理器、`NativeMessagingHosts` 与自启动项。
  - **4 项自动备份清理操作：** 「加固 settings.json」、「重置遥测与设备 ID」（保留登录状态）、「清除会话历史」以及「完整账号与痕迹重置」（关闭 Claude 进程、清理 Electron/MSIX Cookies 与 `Local State`、清除凭据管理器和注册表项，并提醒清理浏览器 `claude.ai` Cookies）。所有修改前均自动备份至 `backups/ai-hygiene/`。
- **扩展 Claude Code 遥测屏蔽规则：**
  - `cli_ai_telemetry_env` 新增 8 个 Claude Code 隐私环境变量，并同步在 `hosts_ai_analytics_endpoints` 中加入 Datadog US5、Sentry、Statsig 与 Segment 遥测域名（不阻断 `api.anthropic.com`）。
- **全新品牌盾牌图标：** 更新界面 Logo 及便携版 `.exe` 多分辨率图标。

</details>
