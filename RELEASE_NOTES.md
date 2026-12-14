### EN — What's New in v1.2.2

- **L7 Proxy Cloud Settings Sync Blocker:** Added an opt-in checkbox to intercept `/api/claude_code/settings` and `/api/claude_code/user_settings` (`cloud_settings_sync`) directly in the local L7 Telemetry Filter Proxy.
- **Full WSL2 Wipe During Claude Full Account Reset:** `Full Account & Trace Reset` now automatically backs up and cleans Claude auth, transcripts, and caches inside currently running WSL2 distros alongside Windows traces.
- **Per-Repository Secret Scanning (`.claude/settings.local.json` & `.mcp.json`):** The AI Transcript Secret Scanner now automatically inspects `<repo>/.claude/settings.local.json` and `<repo>/.mcp.json` across projects registered in `~/.claude.json` (zero full-disk crawling).
- **Extended Security Audit & Localization Sync:** Card 7 now also detects `apiKeyHelper`, `CLAUDE_CODE_EXTRA_METADATA`, and displays the Windows `COMPUTERNAME` sent during OAuth device registration; EN & ZH rule descriptions in `i18n.js` are fully synced with the latest `v1.2.1+` telemetry flags and LaunchDarkly/Statsig/Intercom domains.

<details>
<summary><b>Русский (RU) — Что нового в v1.2.2</b></summary>

- **Опция блокировки облачной синхронизации настроек в L7-прокси:** добавлен отдельный чекбокс для перехвата `/api/claude_code/settings` и `/api/claude_code/user_settings` (`cloud_settings_sync`).
- **Автоматическая полная очистка запущенных WSL2 при «Полном сбросе» Claude:** `Full Account & Trace Reset` теперь с авто-бэкапом чистит `.claude.json`, `.credentials.json`, транскрипты и кэши и внутри запущенных дистрибутивов WSL2.
- **Авто-проверка проектных `.claude/settings.local.json` и `.mcp.json` в сканере секретов:** сканер автоматически берёт пути открытых проектов из `~/.claude.json` и проверяет их локальные настройки/MCP-конфиги без обхода всего диска.
- **Расширенный аудит карточки 7 и синхронизация переводов:** добавлены проверки `apiKeyHelper`, `CLAUDE_CODE_EXTRA_METADATA` и отображение `COMPUTERNAME` (передаётся при OAuth-регистрации устройства); синхронизированы EN/ZH описания правил телеметрии и доменов LaunchDarkly/Statsig/Intercom.

</details>

<details>
<summary><b>简体中文 (ZH) — v1.2.2 更新内容</b></summary>

- **L7 代理新增云端配置同步拦截开关：** 可选拦截 `/api/claude_code/settings` 与 `/api/claude_code/user_settings`。
- **Claude 彻底重置同步清理运行中的 WSL2：** 自动备份并清理运行中 WSL2 发行版内的 `.claude.json`、`.credentials.json` 与会话日志。
- **密钥扫描器扩展至项目级配置：** 根据 `~/.claude.json` 中的项目路径自动检查各仓库下的 `.claude/settings.local.json` 与 `.mcp.json`（无需全盘扫描）。
- **增强第 7 项安全审计与多语言同步：** 检测 `apiKeyHelper`、`CLAUDE_CODE_EXTRA_METADATA` 并展示 OAuth 注册设备名 (`COMPUTERNAME`)，同步更新 EN/ZH 规则说明。

</details>
