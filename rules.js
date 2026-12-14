/**
 * GeoGuard Win11 v2.0 (AI-Era Edition)
 * База правил проверки утечек геолокации, браузеров, сети и ИИ-телеметрии Windows 11.
 */

const CATEGORIES = [
  {
    id: 'core_location',
    tab: 'system',
    name: 'Службы геолокации и датчики',
    icon: '📍',
    description: 'Прямые системные механизмы определения координат по GPS, Wi-Fi и IP'
  },
  {
    id: 'ai_privacy',
    tab: 'system',
    name: 'ИИ-функции Windows (Recall / Copilot)',
    icon: '🤖',
    description: 'Отключение Windows Recall (снимков экрана), Copilot и анализа активности ИИ'
  },
  {
    id: 'system_metadata',
    tab: 'system',
    name: 'Часовой пояс, регион и устройство',
    icon: '🕒',
    description: 'Авто-часовой пояс, «Поиск устройства», языковые заголовки и поиск Bing'
  },
  {
    id: 'telemetry_tasks',
    tab: 'system',
    name: 'Телеметрия, службы и планировщик',
    icon: '📊',
    description: 'Службы сбора диагностики Microsoft (DiagTrack), карты и фоновые задачи'
  },
  {
    id: 'browsers',
    tab: 'browsers',
    name: 'Политики браузеров',
    icon: '🌐',
    description: 'Запрет геолокации, утечек WebRTC и телеметрии в Chrome, Edge, Firefox и Brave'
  },
  {
    id: 'wifi_network',
    tab: 'network',
    name: 'Wi-Fi, сеть и утечки IP/BSSID',
    icon: '📡',
    description: 'Wi-Fi Sense, NCSI, P2P, LLMNR, mDNS, IPv6 Teredo'
  },
  {
    id: 'network_blocking',
    tab: 'network',
    name: 'Блокировка доменов геолокации (Hosts)',
    icon: '🛡️',
    description: 'Блокировка серверов геолокации и телеметрии Microsoft на уровне файла hosts'
  }
];

const RULES = [
  // ===================== 1. CORE LOCATION (SYSTEM TAB) =====================
  {
    id: 'lfsvc_service',
    category: 'core_location',
    tab: 'system',
    title: 'Служба геолокации Windows (lfsvc)',
    risk: 'critical',
    riskWeight: 14,
    requiresAdmin: true,
    preset: ['minimal', 'balanced', 'paranoid'],
    description: 'Основная фоновая служба Windows (Geolocation Service), которая отслеживает физическое положение ПК по Wi-Fi сетям (BSSID), IP-адресу и датчикам. Может определять реальный город даже при включённом VPN и передавать его Desktop-приложениям.',
    sideEffects: 'Приложения Windows (Карты, Погода, Поиск устройства) не смогут определять ваше местоположение. Автоматическая смена часового пояса перестанет работать.',
    sources: ['ChrisTitusTech/winutil', 'Raphire/Win11Debloat', 'farag2/Sophia-Script-for-Windows', 'privacy.sexy'],
    checks: [
      { type: 'service', name: 'lfsvc', protectedStartType: 'Disabled', defaultStartType: 'Manual' },
      { type: 'registry', path: 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\lfsvc\\Service\\Configuration', name: 'Status', valueType: 'DWord', protectedValue: 0, defaultValue: 1 }
    ]
  },
  {
    id: 'policy_disable_location',
    category: 'core_location',
    tab: 'system',
    title: 'Глобальный запрет геолокации и датчиков (Политика Windows)',
    risk: 'critical',
    riskWeight: 13,
    requiresAdmin: true,
    preset: ['minimal', 'balanced', 'paranoid'],
    description: 'Включает системные групповые политики DisableLocation, DisableWindowsLocationProvider и DisableLocationScripting. Блокирует работу провайдера геолокации Microsoft и скриптов определения координат для всех пользователей и программ.',
    sideEffects: 'В параметрах Windows в разделе «Местоположение» появится надпись «Некоторыми параметрами управляет ваша организация», а переключатель будет заблокирован до отключения этой защиты.',
    sources: ['ChrisTitusTech/winutil', 'privacy.sexy', 'builtbybel/Bloatynosy', 'hellzerg/optimizer'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\LocationAndSensors', name: 'DisableLocation', valueType: 'DWord', protectedValue: 1, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\LocationAndSensors', name: 'DisableWindowsLocationProvider', valueType: 'DWord', protectedValue: 1, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\LocationAndSensors', name: 'DisableLocationScripting', valueType: 'DWord', protectedValue: 1, defaultValue: null }
    ]
  },
  {
    id: 'sensor_permission_override',
    category: 'core_location',
    tab: 'system',
    title: 'Отключение датчика местоположения (Sensor Overrides)',
    risk: 'critical',
    riskWeight: 9,
    requiresAdmin: true,
    preset: ['minimal', 'balanced', 'paranoid'],
    description: 'Запрещает на низком уровне доступ к системному сенсору геолокации ({BFA794E4-F964-4FDB-90F6-51056BFE4B44}), который используется драйверами и системными службами для получения координат.',
    sideEffects: 'Физические GPS/GNSS модули (если есть в ноутбуке) и виртуальный сенсор локации будут отключены.',
    sources: ['Raphire/Win11Debloat', 'sevsec/windows-11-privacy', 'LeDragoX/Win-Debloat-Tools'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Sensor\\Overrides\\{BFA794E4-F964-4FDB-90F6-51056BFE4B44}', name: 'SensorPermissionState', valueType: 'DWord', protectedValue: 0, defaultValue: 1 }
    ]
  },
  {
    id: 'sensor_services_all',
    category: 'core_location',
    tab: 'system',
    title: 'Службы аппаратных датчиков (SensorService, SensorDataService, SensrSvc)',
    risk: 'high',
    riskWeight: 7,
    requiresAdmin: true,
    preset: ['balanced', 'paranoid'],
    description: 'Отключает дополнительные службы датчиков Windows (SensorService, SensorDataService, SensrSvc), которые помимо lfsvc обслуживают сенсоры устройства (ориентация, движение, освещённость) и могут использоваться для фингерпринтинга.',
    sideEffects: 'На ноутбуках-трансформерах и планшетах перестанет работать автоповорот экрана и автояркость.',
    sources: ['privacy.sexy', 'hellzerg/optimizer', 'ChrisTitusTech/winutil'],
    checks: [
      { type: 'service', name: 'SensorService', protectedStartType: 'Disabled', defaultStartType: 'Manual' },
      { type: 'service', name: 'SensorDataService', protectedStartType: 'Disabled', defaultStartType: 'Manual' },
      { type: 'service', name: 'SensrSvc', protectedStartType: 'Disabled', defaultStartType: 'Manual' }
    ]
  },
  {
    id: 'consent_store_machine',
    category: 'core_location',
    tab: 'system',
    title: 'Запрет доступа к геолокации для всех приложений (HKLM)',
    risk: 'critical',
    riskWeight: 9,
    requiresAdmin: true,
    preset: ['minimal', 'balanced', 'paranoid'],
    description: 'Устанавливает глобальный запрет («Deny») в CapabilityAccessManager (ConsentStore) для всех пользователей устройства. Блокирует запросы координат через Windows Location API.',
    sideEffects: 'Ни одно приложение из Microsoft Store и системные утилиты не смогут запросить координаты устройства.',
    sources: ['ChrisTitusTech/winutil', 'farag2/Sophia-Script-for-Windows', 'privacy.sexy'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location', name: 'Value', valueType: 'String', protectedValue: 'Deny', defaultValue: 'Allow' }
    ]
  },
  {
    id: 'consent_store_user',
    category: 'core_location',
    tab: 'system',
    title: 'Запрет геолокации для Desktop/Electron-программ (Claude, ChatGPT, Win32)',
    risk: 'critical',
    riskWeight: 9,
    requiresAdmin: false,
    preset: ['minimal', 'balanced', 'paranoid'],
    description: 'Отключает разрешение на доступ к местоположению в профиле текущего пользователя, включая раздел NonPackaged — именно через него Desktop-приложения на Electron/Win32 (Claude Desktop, ChatGPT, Cursor, браузеры, мессенджеры) запрашивают координаты у Windows.',
    sideEffects: 'Настольные программы (Win32/Electron) больше не смогут получать координаты через Windows API.',
    sources: ['farag2/Sophia-Script-for-Windows', 'Raphire/Win11Debloat', 'privacy.sexy'],
    checks: [
      { type: 'registry', path: 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location', name: 'Value', valueType: 'String', protectedValue: 'Deny', defaultValue: 'Allow' },
      { type: 'registry', path: 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location\\NonPackaged', name: 'Value', valueType: 'String', protectedValue: 'Deny', defaultValue: 'Allow' }
    ]
  },

  {
    id: 'consent_store_radios_diag',
    category: 'core_location',
    tab: 'system',
    title: 'Запрет доступа программ к радиомодулям (Bluetooth/Wi-Fi) и списку приложений',
    risk: 'high',
    riskWeight: 7,
    requiresAdmin: false,
    preset: ['balanced', 'paranoid'],
    description: 'Запрещает программам считывать состояние радиомодулей (Bluetooth/Wi-Fi) и диагностические данные о других запущенных приложениях (например, определять, что у вас запущен VPN-клиент).',
    sideEffects: 'Приложения из Microsoft Store не смогут управлять Bluetooth-переключателем и читать диагностику других программ.',
    sources: ['farag2/Sophia-Script-for-Windows', 'privacy.sexy', 'Windows 11 ConsentStore'],
    checks: [
      { type: 'registry', path: 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\radios', name: 'Value', valueType: 'String', protectedValue: 'Deny', defaultValue: 'Allow' },
      { type: 'registry', path: 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\appDiagnostics', name: 'Value', valueType: 'String', protectedValue: 'Deny', defaultValue: 'Allow' }
    ]
  },
  {
    id: 'cli_ai_telemetry_env',
    category: 'ai_privacy',
    tab: 'system',
    title: 'Отключение телеметрии CLI и ИИ-инструментов (Claude Code, Codex, Gemini, Goose, OpenTelemetry, .NET)',
    risk: 'high',
    riskWeight: 7,
    requiresAdmin: false,
    preset: ['minimal', 'balanced', 'paranoid'],
    description: 'Задаёт пользовательские переменные окружения (DO_NOT_TRACK=1, DISABLE_TELEMETRY=1, DISABLE_ERROR_REPORTING=1, CLAUDE_CODE_DISABLE_1P_EVENT_LOGGING=1, CLAUDE_CODE_ATTRIBUTION_HEADER=0, CLAUDE_CODE_HIDE_ACCOUNT_INFO=1, CLAUDE_CODE_FORCE_WINDOWS_CREDMAN=1, DISABLE_NON_ESSENTIAL_MODEL_CALLS=1, DISABLE_AUTO_MIGRATE_TO_NATIVE=1, CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS=1, CLAUDE_CODE_GB_DISK_CACHE_WHEN_TELEMETRY_OFF=1, DISABLE_BUG_COMMAND=1, CODEX_DISABLE_TELEMETRY=1, OTEL_SDK_DISABLED=true, GEMINI_TELEMETRY_ENABLED=false, GOOSE_DISABLE_TELEMETRY=1, GH_TELEMETRY=false, WRANGLER_SEND_METRICS=false, NEXT/ASTRO/VERCEL_TELEMETRY_DISABLED=1 и др.), отключающие фоновую телеметрию, крэш-репорты и незашифрованные токены CLI.',
    sideEffects: 'Новые терминалы, ИИ-агенты и SDK перестанут отправлять статистику и крэш-репорты, а Claude Code перенесёт OAuth-токены в Windows Credential Manager (в MSYS/Git Bash возможны сбои #29049). Внимание: DISABLE_TELEMETRY=1 / DO_NOT_TRACK=1 в Claude Code также отключают удалённые фича-флаги GrowthBook — могут скрываться новые модели в /model (#108726), Remote Control (#29580), keybindings.json (#31852) и снижаться TTL кэша промптов с 1 ч до 5 мин (#45381). Для точечной фильтрации 1P-логов без потери GrowthBook используйте L7 Telemetry Filter Proxy во вкладке «Гигиена ИИ».',
    sources: ['consoledonottrack.com', 'anthropics/claude-code', 'google-gemini/gemini-cli', 'block/goose', 'BerriAI/litellm'],
    checks: [
      { type: 'registry', path: 'HKCU:\\Environment', name: 'DO_NOT_TRACK', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'DISABLE_TELEMETRY', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'DISABLE_ERROR_REPORTING', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'OTEL_SDK_DISABLED', valueType: 'String', protectedValue: 'true', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'CLAUDE_CODE_DISABLE_1P_EVENT_LOGGING', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'DISABLE_FEEDBACK_COMMAND', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'DISABLE_BUG_COMMAND', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'DISABLE_NON_ESSENTIAL_MODEL_CALLS', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'DISABLE_AUTO_MIGRATE_TO_NATIVE', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'CLAUDE_CODE_ATTRIBUTION_HEADER', valueType: 'String', protectedValue: '0', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'CLAUDE_CODE_HIDE_ACCOUNT_INFO', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'CLAUDE_CODE_FORCE_WINDOWS_CREDMAN', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'CLAUDE_CODE_DISABLE_CLOUD_MDM', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'DISABLE_INSTALLATION_CHECKS', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'CLAUDE_CODE_GB_DISK_CACHE_WHEN_TELEMETRY_OFF', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'CODEX_DISABLE_TELEMETRY', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'GEMINI_TELEMETRY_ENABLED', valueType: 'String', protectedValue: 'false', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'GEMINI_TELEMETRY_TRACES_ENABLED', valueType: 'String', protectedValue: 'false', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'GOOSE_DISABLE_TELEMETRY', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'CONTINUE_CLI_ENABLE_TELEMETRY', valueType: 'String', protectedValue: '0', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'GH_TELEMETRY', valueType: 'String', protectedValue: 'false', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'WRANGLER_SEND_METRICS', valueType: 'String', protectedValue: 'false', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'T3CODE_TELEMETRY_ENABLED', valueType: 'String', protectedValue: '0', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'COZE_CLI_NO_SKILL_NOTIFIER', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'HF_HUB_DISABLE_TELEMETRY', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'LANGSMITH_TRACING', valueType: 'String', protectedValue: 'false', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'LANGGRAPH_CLI_NO_ANALYTICS', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'LITELLM_TELEMETRY_DISABLED', valueType: 'String', protectedValue: 'true', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'CHROMA_ANONYMIZED_TELEMETRY', valueType: 'String', protectedValue: 'False', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'POSTHOG_DISABLED', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'SENTRY_ENABLED', valueType: 'String', protectedValue: 'false', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'NEXT_TELEMETRY_DISABLED', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'ASTRO_TELEMETRY_DISABLED', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'VERCEL_TELEMETRY_DISABLED', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'CHECKPOINT_DISABLE', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'VSCODE_TELEMETRY_DISABLED', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'POWERSHELL_TELEMETRY_OPTOUT', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'DOTNET_CLI_TELEMETRY_OPTOUT', valueType: 'String', protectedValue: '1', defaultValue: null }
    ]
  },
  {
    id: 'claude_strict_privacy_env',
    category: 'ai_privacy',
    tab: 'system',
    title: 'Строгий режим Claude Code (отключение GrowthBook, Non-Essential Traffic, AutoUpdater и Auto-Memory)',
    risk: 'medium',
    riskWeight: 4,
    requiresAdmin: false,
    preset: ['paranoid'],
    description: 'Включает жёсткий мастер-рубильник CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1, полностью останавливает поллинг GrowthBook (CLAUDE_CODE_DISABLE_GROWTHBOOK=1, DISABLE_GROWTHBOOK=1 — также устраняет утечку памяти #32692), отключает фоновые проверки обновлений (DISABLE_AUTOUPDATER=1, DISABLE_UPDATES=1) и автопамять (CLAUDE_CODE_DISABLE_AUTO_MEMORY=1).',
    sideEffects: 'Максимальная тишина в сети, но отключаются автообновления безопасности (обновлять нужно вручную через claude update), удалённые фича-флаги GrowthBook (могут скрываться новые модели в /model, /usage и Remote Control) и автопамять между сессиями. Для точечного вырезания 1P-логов без потери GrowthBook используйте L7 Telemetry Filter Proxy во вкладке «Гигиена ИИ».',
    sources: ['anthropics/claude-code', 'wtfwhs/tengu-decoded'],
    checks: [
      { type: 'registry', path: 'HKCU:\\Environment', name: 'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'CLAUDE_CODE_DISABLE_GROWTHBOOK', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'DISABLE_GROWTHBOOK', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'DISABLE_AUTOUPDATER', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'DISABLE_UPDATES', valueType: 'String', protectedValue: '1', defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Environment', name: 'CLAUDE_CODE_DISABLE_AUTO_MEMORY', valueType: 'String', protectedValue: '1', defaultValue: null }
    ]
  },

  // ===================== 2. AI PRIVACY (SYSTEM TAB) =====================
  {
    id: 'windows_ai_recall',
    category: 'ai_privacy',
    tab: 'system',
    title: 'Отключение Windows Recall (ИИ-снимки экрана и анализ данных)',
    risk: 'critical',
    riskWeight: 10,
    requiresAdmin: true,
    preset: ['minimal', 'balanced', 'paranoid'],
    description: 'Запрещает функции Windows Recall (DisableAIDataAnalysis = 1) делать периодические скриншоты экрана и индексировать всю вашу активность, включая открытые карты, адреса и личные переписки.',
    sideEffects: 'Функция поиска по истории снимков экрана (Windows Recall на ПК Copilot+) будет полностью отключена.',
    sources: ['Raphire/Win11Debloat', 'ChrisTitusTech/winutil', 'privacy.sexy'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsAI', name: 'DisableAIDataAnalysis', valueType: 'DWord', protectedValue: 1, defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Software\\Policies\\Microsoft\\Windows\\WindowsAI', name: 'DisableAIDataAnalysis', valueType: 'DWord', protectedValue: 1, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsAI', name: 'AllowRecallEnablement', valueType: 'DWord', protectedValue: 0, defaultValue: null }
    ]
  },
  {
    id: 'windows_ai_clicktodo_apps',
    category: 'ai_privacy',
    tab: 'system',
    title: 'Отключение Click To Do, ИИ в Paint/Блокноте и генеративного ИИ Windows 11',
    risk: 'high',
    riskWeight: 7,
    requiresAdmin: true,
    preset: ['balanced', 'paranoid'],
    description: 'Отключает ИИ-анализ экрана Click To Do (Windows 11 24H2/25H2), запрещает приложениям доступ к локальному генеративному ИИ (ConsentStore\\textAndImageGeneration = Deny) и убирает облачные ИИ-функции в Paint и Блокноте.',
    sideEffects: 'Отключает встроенные ИИ-подсказки Click To Do и ИИ-генерацию в Paint/Блокноте; базовые функции приложений работают как обычно.',
    sources: ['zoicware/RemoveWindowsAI', 'marcostolosa/removewindowsai', 'Raphire/Win11Debloat'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsAI', name: 'DisableClickToDo', valueType: 'DWord', protectedValue: 1, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\textAndImageGeneration', name: 'Value', valueType: 'String', protectedValue: 'Deny', defaultValue: 'Allow' },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Paint', name: 'DisableImageCreator', valueType: 'DWord', protectedValue: 1, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Paint', name: 'DisableCocreator', valueType: 'DWord', protectedValue: 1, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Paint', name: 'DisableGenerativeFill', valueType: 'DWord', protectedValue: 1, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\WindowsNotepad', name: 'DisableAIFeatures', valueType: 'DWord', protectedValue: 1, defaultValue: null }
    ]
  },
  {
    id: 'windows_copilot_disable',
    category: 'ai_privacy',
    tab: 'system',
    title: 'Отключение встроенного Windows Copilot',
    risk: 'high',
    riskWeight: 6,
    requiresAdmin: true,
    preset: ['balanced', 'paranoid'],
    description: 'Отключает системную интеграцию Microsoft Copilot через групповую политику (TurnOffWindowsCopilot = 1), предотвращая отправку контекста системы и региональных данных в облачный ИИ Microsoft.',
    sideEffects: 'Встроенная боковая панель Windows Copilot будет отключена (веб-версия в браузере останется доступной при желании).',
    sources: ['Raphire/Win11Debloat', 'ChrisTitusTech/winutil', 'builtbybel/Bloatynosy'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsCopilot', name: 'TurnOffWindowsCopilot', valueType: 'DWord', protectedValue: 1, defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Software\\Policies\\Microsoft\\Windows\\WindowsCopilot', name: 'TurnOffWindowsCopilot', valueType: 'DWord', protectedValue: 1, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsAI', name: 'RemoveMicrosoftCopilotApp', valueType: 'DWord', protectedValue: 1, defaultValue: null }
    ]
  },
  {
    id: 'clipboard_cloud_sync',
    category: 'ai_privacy',
    tab: 'system',
    title: 'Отключение облачной синхронизации буфера обмена',
    risk: 'medium',
    riskWeight: 5,
    requiresAdmin: true,
    preset: ['balanced', 'paranoid'],
    description: 'Запрещает Windows отправлять скопированный текст (адреса, ссылки, промпты, токены) в облако Microsoft (AllowCrossDeviceClipboard = 0).',
    sideEffects: 'Буфер обмена перестанет синхронизироваться между несколькими устройствами Microsoft; локальное копирование Ctrl+C/V работает как обычно.',
    sources: ['farag2/Sophia-Script-for-Windows', 'privacy.sexy'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\System', name: 'AllowCrossDeviceClipboard', valueType: 'DWord', protectedValue: 0, defaultValue: null }
    ]
  },

  // ===================== 3. SYSTEM METADATA (SYSTEM TAB) =====================
  {
    id: 'find_my_device',
    category: 'system_metadata',
    tab: 'system',
    title: 'Функция «Поиск устройства» (Find My Device)',
    risk: 'critical',
    riskWeight: 10,
    requiresAdmin: true,
    preset: ['minimal', 'balanced', 'paranoid'],
    description: 'Отключает периодическую отправку географических координат вашего ноутбука/ПК в облачный аккаунт Microsoft для функции «Найти устройство».',
    sideEffects: 'В случае кражи или потери ноутбука вы не сможете увидеть его последнее местоположение в личном кабинете account.microsoft.com.',
    sources: ['privacy.sexy', 'farag2/Sophia-Script-for-Windows', 'builtbybel/Privatezilla', 'hellzerg/optimizer'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\FindMyDevice', name: 'AllowFindMyDevice', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Microsoft\\Settings\\FindMyDevice', name: 'LocationSyncEnabled', valueType: 'DWord', protectedValue: 0, defaultValue: 1 }
    ]
  },
  {
    id: 'auto_timezone',
    category: 'system_metadata',
    tab: 'system',
    title: 'Автоматическое определение часового пояса (tzautoupdate)',
    risk: 'high',
    riskWeight: 7,
    requiresAdmin: true,
    preset: ['minimal', 'balanced', 'paranoid'],
    description: 'Отключает службу автоматического обновления часового пояса. Windows использует Wi-Fi/IP геолокацию, чтобы менять часовой пояс — при расхождении с VPN это сразу выдаёт ваш реальный регион сайтам и ИИ-сервисам через JS Date/Intl.',
    sideEffects: 'При перелётах в другой часовой пояс время нужно будет переключать вручную в настройках Windows.',
    sources: ['privacy.sexy', 'farag2/Sophia-Script-for-Windows', 'Raphire/Win11Debloat'],
    checks: [
      { type: 'service', name: 'tzautoupdate', protectedStartType: 'Disabled', defaultStartType: 'Manual' }
    ]
  },
  {
    id: 'search_bing_location',
    category: 'system_metadata',
    tab: 'system',
    title: 'Геолокация в поиске Windows, Bing и Cortana',
    risk: 'high',
    riskWeight: 7,
    requiresAdmin: true,
    preset: ['minimal', 'balanced', 'paranoid'],
    description: 'Запрещает поиску Windows отправлять ваши поисковые запросы и геоданные в Bing/Cortana для локальной выдачи результатов.',
    sideEffects: 'Меню «Пуск» будет искать только по локальным файлам и программам на ПК (обычно работает даже быстрее).',
    sources: ['Raphire/Win11Debloat', 'ChrisTitusTech/winutil', 'farag2/Sophia-Script-for-Windows'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search', name: 'AllowSearchToUseLocation', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search', name: 'DisableWebSearch', valueType: 'DWord', protectedValue: 1, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search', name: 'ConnectedSearchUseWeb', valueType: 'DWord', protectedValue: 0, defaultValue: null }
    ]
  },
  {
    id: 'widgets_weather_feed',
    category: 'system_metadata',
    tab: 'system',
    title: 'Виджеты Windows 11 (Погода и Новости MSN)',
    risk: 'medium',
    riskWeight: 4,
    requiresAdmin: false,
    preset: ['balanced', 'paranoid'],
    description: 'Отключает панель виджетов на панели задач (TaskbarDa = 0) и ленту новостей MSN, которые в фоне постоянно запрашивают местную погоду и региональные новости с серверов Microsoft.',
    sideEffects: 'Кнопка погоды/виджетов на панели задач исчезнет.',
    sources: ['Raphire/Win11Debloat', 'ChrisTitusTech/winutil', 'builtbybel/Bloatynosy'],
    checks: [
      { type: 'registry', path: 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced', name: 'TaskbarDa', valueType: 'DWord', protectedValue: 0, defaultValue: 1 }
    ]
  },
  {
    id: 'ms_account_setting_sync',
    category: 'system_metadata',
    tab: 'system',
    title: 'Синхронизация настроек аккаунта Microsoft (SettingSync)',
    risk: 'medium',
    riskWeight: 5,
    requiresAdmin: true,
    preset: ['balanced', 'paranoid'],
    description: 'Запрещает Windows 11 синхронизировать языковые предпочтения, темы, пароли и системные настройки через облако Microsoft Account (DisableSettingSync = 2).',
    sideEffects: 'Настройки Windows не будут автоматически переноситься на другие ПК с вашим аккаунтом Microsoft.',
    sources: ['O&O ShutUp10++', 'farag2/Sophia-Script-for-Windows', 'privacy.sexy'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\SettingSync', name: 'DisableSettingSync', valueType: 'DWord', protectedValue: 2, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\SettingSync', name: 'DisableSettingSyncUserOverride', valueType: 'DWord', protectedValue: 1, defaultValue: null }
    ]
  },
  {
    id: 'http_accept_language',
    category: 'system_metadata',
    tab: 'system',
    title: 'Доступ веб-сайтов к списку языков Windows',
    risk: 'medium',
    riskWeight: 4,
    requiresAdmin: false,
    preset: ['balanced', 'paranoid'],
    description: 'Запрещает веб-сайтам и приложениям считывать системный список языков Windows (HttpAcceptLanguageOptOut = 1), который используется для фингерпринтинга и определения вашей страны.',
    sideEffects: 'Некоторые сайты и приложения Store могут открываться на английском языке вместо русского.',
    sources: ['farag2/Sophia-Script-for-Windows', 'Raphire/Win11Debloat', 'privacy.sexy'],
    checks: [
      { type: 'registry', path: 'HKCU:\\Control Panel\\International\\User Profile', name: 'HttpAcceptLanguageOptOut', valueType: 'DWord', protectedValue: 1, defaultValue: 0 }
    ]
  },

  // ===================== 4. TELEMETRY & TASKS (SYSTEM TAB) =====================
  {
    id: 'diagtrack_telemetry_service',
    category: 'telemetry_tasks',
    tab: 'system',
    title: 'Службы телеметрии Microsoft (DiagTrack и dmwappushservice)',
    risk: 'high',
    riskWeight: 9,
    requiresAdmin: true,
    preset: ['balanced', 'paranoid'],
    description: 'Останавливает и отключает ключевые службы сбора телеметрии: Connected User Experiences and Telemetry (DiagTrack) и службу маршрутизации WAP-push сообщений (dmwappushservice).',
    sideEffects: 'Отключает отправку диагностических данных и участие в программе Windows Insider.',
    sources: ['ChrisTitusTech/winutil', 'Raphire/Win11Debloat', 'EXLOUD/Windows-Telemetry-Disabler', 'N0tHorizon/WindowsTelemetryBlocker'],
    checks: [
      { type: 'service', name: 'DiagTrack', protectedStartType: 'Disabled', defaultStartType: 'Automatic' },
      { type: 'service', name: 'dmwappushservice', protectedStartType: 'Disabled', defaultStartType: 'Manual' }
    ]
  },
  {
    id: 'telemetry_policy_allow',
    category: 'telemetry_tasks',
    tab: 'system',
    title: 'Минимальный уровень сбора телеметрии (AllowTelemetry = 0)',
    risk: 'high',
    riskWeight: 7,
    requiresAdmin: true,
    preset: ['balanced', 'paranoid'],
    description: 'Устанавливает политику AllowTelemetry = 0 (Security) и отключает запросы отзывов и персонализированные советы на основе диагностических данных.',
    sideEffects: 'В Windows 11 Home минимальный уровень ограничен базовым (1), в Pro/Enterprise действует полный уровень 0.',
    sources: ['ChrisTitusTech/winutil', 'Raphire/Win11Debloat', 'farag2/Sophia-Script-for-Windows', 'starshas/Windows11-Telemetry-Remover'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection', name: 'AllowTelemetry', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\DataCollection', name: 'AllowTelemetry', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection', name: 'DoNotShowFeedbackNotifications', valueType: 'DWord', protectedValue: 1, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection', name: 'DisableOneSettingsDownloads', valueType: 'DWord', protectedValue: 1, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection', name: 'AllowDeviceNameInTelemetry', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Software\\Microsoft\\Siuf\\Rules', name: 'NumberOfSIUFInPeriod', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent', name: 'DisableWindowsConsumerFeatures', valueType: 'DWord', protectedValue: 1, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent', name: 'DisableSoftLanding', valueType: 'DWord', protectedValue: 1, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\System', name: 'EnableCdp', valueType: 'DWord', protectedValue: 0, defaultValue: null }
    ]
  },
  {
    id: 'maps_broker_service',
    category: 'telemetry_tasks',
    tab: 'system',
    title: 'Диспетчер загруженных карт (MapsBroker)',
    risk: 'medium',
    riskWeight: 4,
    requiresAdmin: true,
    preset: ['balanced', 'paranoid'],
    description: 'Отключает фоновую службу MapsBroker, которая автоматически обновляет региональные офлайн-карты и взаимодействует с кэшем геолокации Windows.',
    sideEffects: 'Встроенное приложение «Карты Windows» не сможет загружать офлайн-карты в фоне.',
    sources: ['ChrisTitusTech/winutil', 'privacy.sexy', 'LeDragoX/Win-Debloat-Tools'],
    checks: [
      { type: 'service', name: 'MapsBroker', protectedStartType: 'Disabled', defaultStartType: 'Manual' }
    ]
  },
  {
    id: 'activity_history_sync',
    category: 'telemetry_tasks',
    tab: 'system',
    title: 'Журнал действий и синхронизация активности в облако',
    risk: 'medium',
    riskWeight: 5,
    requiresAdmin: true,
    preset: ['balanced', 'paranoid'],
    description: 'Запрещает Windows собирать и отправлять в облако Microsoft историю запущенных программ, открытых файлов и веб-страниц.',
    sideEffects: 'Синхронизация «Хроники» (Timeline) между устройствами Microsoft работать не будет.',
    sources: ['ChrisTitusTech/winutil', 'Raphire/Win11Debloat', 'sevsec/windows-11-privacy'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\System', name: 'EnableActivityFeed', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\System', name: 'PublishUserActivities', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\System', name: 'UploadUserActivities', valueType: 'DWord', protectedValue: 0, defaultValue: null }
    ]
  },
  {
    id: 'advertising_tailored_id',
    category: 'telemetry_tasks',
    tab: 'system',
    title: 'Рекламный идентификатор и персонализация (Advertising ID)',
    risk: 'low',
    riskWeight: 3,
    requiresAdmin: false,
    preset: ['balanced', 'paranoid'],
    description: 'Отключает уникальный рекламный идентификатор Windows и персонализированные рекомендации, связывающие вашу активность между приложениями.',
    sideEffects: 'Никаких побочных эффектов для работы системы.',
    sources: ['Raphire/Win11Debloat', 'farag2/Sophia-Script-for-Windows', 'N0tHorizon/WindowsTelemetryBlocker'],
    checks: [
      { type: 'registry', path: 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\AdvertisingInfo', name: 'Enabled', valueType: 'DWord', protectedValue: 0, defaultValue: 1 },
      { type: 'registry', path: 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Privacy', name: 'TailoredExperiencesWithDiagnosticDataEnabled', valueType: 'DWord', protectedValue: 0, defaultValue: 1 }
    ]
  },
  {
    id: 'windows_error_reporting',
    category: 'telemetry_tasks',
    tab: 'system',
    title: 'Отчёты об ошибках Windows (Windows Error Reporting / WerSvc)',
    risk: 'high',
    riskWeight: 7,
    requiresAdmin: true,
    preset: ['balanced', 'paranoid'],
    description: 'Отключает службу WerSvc и политику отправки отчётов об ошибках. При сбое любой программы (браузера, VPN, ИИ-приложения) Windows не будет отправлять в Microsoft дамп с вашим IP, часовым поясом, локалью и списком модулей.',
    sideEffects: 'Windows перестанет автоматически отправлять отчёты о сбоях программ в Microsoft (локальные журналы событий продолжат работать).',
    sources: ['O&O ShutUp10++', 'ChrisTitusTech/winutil', 'hellzerg/optimizer', 'farag2/Sophia-Script-for-Windows', 'privacy.sexy'],
    checks: [
      { type: 'service', name: 'WerSvc', protectedStartType: 'Disabled', defaultStartType: 'Manual' },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Error Reporting', name: 'Disabled', valueType: 'DWord', protectedValue: 1, defaultValue: null }
    ]
  },
  {
    id: 'input_speech_inking_telemetry',
    category: 'telemetry_tasks',
    tab: 'system',
    title: 'Онлайн-распознавание речи, рукописного ввода и сбор словаря',
    risk: 'high',
    riskWeight: 6,
    requiresAdmin: false,
    preset: ['balanced', 'paranoid'],
    description: 'Отключает отправку в облако Microsoft вводимого текста, словаря и голосовых данных для «персонализации ввода» (AllowInputPersonalization = 0, RestrictImplicitTextCollection = 1, RestrictImplicitInkCollection = 1).',
    sideEffects: 'Онлайн-диктовка Windows (Win+H) и облачное обучение словаря рукописного ввода не будут работать.',
    sources: ['O&O ShutUp10++', 'farag2/Sophia-Script-for-Windows', 'privacy.sexy'],
    checks: [
      { type: 'registry', path: 'HKCU:\\Software\\Microsoft\\InputPersonalization', name: 'RestrictImplicitTextCollection', valueType: 'DWord', protectedValue: 1, defaultValue: 0 },
      { type: 'registry', path: 'HKCU:\\Software\\Microsoft\\InputPersonalization', name: 'RestrictImplicitInkCollection', valueType: 'DWord', protectedValue: 1, defaultValue: 0 },
      { type: 'registry', path: 'HKCU:\\Software\\Microsoft\\InputPersonalization\\TrainedDataStore', name: 'HarvestContacts', valueType: 'DWord', protectedValue: 0, defaultValue: 1 },
      { type: 'registry', path: 'HKCU:\\Software\\Microsoft\\Personalization\\Settings', name: 'AcceptedPrivacyPolicy', valueType: 'DWord', protectedValue: 0, defaultValue: 1 }
    ]
  },
  {
    id: 'spotlight_track_progs',
    category: 'system_metadata',
    tab: 'system',
    title: 'Windows Spotlight (экран блокировки MSN) и трекинг запусков программ',
    risk: 'medium',
    riskWeight: 5,
    requiresAdmin: false,
    preset: ['balanced', 'paranoid'],
    description: 'Отключает Windows Spotlight (который в фоне скачивает региональные новости, погоду и фоны экрана блокировки по вашему IP) и запрещает Windows отслеживать запуски программ (Start_TrackProgs = 0).',
    sideEffects: 'На экране блокировки будет показываться статичное изображение вместо меняющихся картинок MSN; список «Часто используемых» в Пуске перестанет обновляться.',
    sources: ['O&O ShutUp10++', 'Raphire/Win11Debloat', 'farag2/Sophia-Script-for-Windows'],
    checks: [
      { type: 'registry', path: 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced', name: 'Start_TrackProgs', valueType: 'DWord', protectedValue: 0, defaultValue: 1 },
      { type: 'registry', path: 'HKCU:\\Software\\Policies\\Microsoft\\Windows\\CloudContent', name: 'DisableWindowsSpotlightFeatures', valueType: 'DWord', protectedValue: 1, defaultValue: null }
    ]
  },
  {
    id: 'device_metadata_network',
    category: 'telemetry_tasks',
    tab: 'system',
    title: 'Запрет загрузки метаданных оборудования из Интернета',
    risk: 'medium',
    riskWeight: 4,
    requiresAdmin: true,
    preset: ['balanced', 'paranoid'],
    description: 'Отключает автоматическую отправку идентификаторов вашего оборудования (HWID) на серверы Microsoft для скачивания иконок и метаданных устройств (PreventDeviceMetadataFromNetwork = 1).',
    sideEffects: 'В «Устройствах и принтерах» будут отображаться стандартные иконки Windows вместо фирменных картинок производителей.',
    sources: ['O&O ShutUp10++', 'privacy.sexy'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Device Metadata', name: 'PreventDeviceMetadataFromNetwork', valueType: 'DWord', protectedValue: 1, defaultValue: 0 }
    ]
  },
  {
    id: 'third_party_nvidia_office_telemetry',
    category: 'telemetry_tasks',
    tab: 'system',
    title: 'Телеметрия NVIDIA, Intel, Adobe и Microsoft Office',
    risk: 'medium',
    riskWeight: 5,
    requiresAdmin: true,
    preset: ['balanced', 'paranoid'],
    description: 'Отключает фоновые службы телеметрии драйверов и ПО (NVIDIA NvTelemetryContainer, Intel DSAService, Adobe AGSService — если установлены) и сбор диагностических данных Microsoft Office.',
    sideEffects: 'Не влияет на производительность видеокарты и работу Word/Excel/PowerPoint.',
    sources: ['hellzerg/optimizer', 'privacy.sexy', 'O&O ShutUp10++'],
    checks: [
      { type: 'service', name: 'NvTelemetryContainer', protectedStartType: 'Disabled', defaultStartType: 'Automatic' },
      { type: 'service', name: 'DSAService', protectedStartType: 'Disabled', defaultStartType: 'Automatic' },
      { type: 'service', name: 'AGSService', protectedStartType: 'Disabled', defaultStartType: 'Automatic' },
      { type: 'registry', path: 'HKCU:\\Software\\Policies\\Microsoft\\Office\\16.0\\osm', name: 'enablelogging', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Software\\Policies\\Microsoft\\Office\\16.0\\osm', name: 'enableupload', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKCU:\\Software\\Microsoft\\Office\\16.0\\Common\\ClientTelemetry', name: 'DisableTelemetry', valueType: 'DWord', protectedValue: 1, defaultValue: null }
    ]
  },
  {
    id: 'etw_autologger_diagtrack',
    category: 'telemetry_tasks',
    tab: 'system',
    title: 'ETW-логгеры ядра телеметрии (AutoLogger-Diagtrack и SQMLogger)',
    risk: 'high',
    riskWeight: 7,
    requiresAdmin: true,
    preset: ['balanced', 'paranoid'],
    description: 'Отключает запись трассировок телеметрии на уровне ядра Windows ETW (AutoLogger-Diagtrack-Listener и SQMLogger), которые продолжают писать диагностические логи в ProgramData\\Microsoft\\Diagnosis\\ETLLogs даже при остановленной службе DiagTrack.',
    sideEffects: 'Нет негативных последствий для обычной работы системы (потребуется перезагрузка для полной остановки сессии ETW).',
    sources: ['starshas/Windows11-Telemetry-Remover', 'privacy.sexy', 'N0tHorizon/WindowsTelemetryBlocker'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\WMI\\Autologger\\AutoLogger-Diagtrack-Listener', name: 'Start', valueType: 'DWord', protectedValue: 0, defaultValue: 1 },
      { type: 'registry', path: 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\WMI\\Autologger\\SQMLogger', name: 'Start', valueType: 'DWord', protectedValue: 0, defaultValue: 1 }
    ]
  },
  {
    id: 'appcompat_inventory_ceip',
    category: 'telemetry_tasks',
    tab: 'system',
    title: 'Инвентаризация программ (AppCompat) и программа CEIP',
    risk: 'medium',
    riskWeight: 5,
    requiresAdmin: true,
    preset: ['balanced', 'paranoid'],
    description: 'Отключает сбор списка установленных программ (включая VPN и ИИ-приложения) через Application Impact Telemetry (AITEnable = 0), Inventory Collector (DisableInventory = 1) и CEIP (CEIPEnable = 0).',
    sideEffects: 'Не влияет на запуск программ; Windows просто не отправляет список установленного ПО в Microsoft.',
    sources: ['farag2/Sophia-Script-for-Windows', 'privacy.sexy', 'starshas/Windows11-Telemetry-Remover'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppCompat', name: 'AITEnable', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppCompat', name: 'DisableInventory', valueType: 'DWord', protectedValue: 1, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\SQMClient\\Windows', name: 'CEIPEnable', valueType: 'DWord', protectedValue: 0, defaultValue: null }
    ]
  },
  {
    id: 'defender_cloud_spynet',
    category: 'telemetry_tasks',
    tab: 'system',
    title: 'Облачная телеметрия Windows Defender (SpyNet и отправка образцов)',
    risk: 'medium',
    riskWeight: 5,
    requiresAdmin: true,
    preset: ['paranoid'],
    description: 'Отключает отправку метаданных файлов, хешей и автоматическую загрузку подозрительных образцов в облако Microsoft Defender (SpynetReporting = 0, SubmitSamplesConsent = 2).',
    sideEffects: 'Локальный антивирус Windows Defender в реальном времени продолжает работать, но облачная проверка новых угроз будет отключена.',
    sources: ['O&O ShutUp10++', 'hellzerg/optimizer', 'privacy.sexy', 'starshas/Windows11-Telemetry-Remover'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Spynet', name: 'SpynetReporting', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Spynet', name: 'SubmitSamplesConsent', valueType: 'DWord', protectedValue: 2, defaultValue: null }
    ]
  },
  {
    id: 'scheduled_tasks_location_telemetry',
    category: 'telemetry_tasks',
    tab: 'system',
    title: 'Задачи планировщика: геолокация, карты и CEIP',
    risk: 'medium',
    riskWeight: 5,
    requiresAdmin: true,
    preset: ['balanced', 'paranoid'],
    description: 'Отключает фоновые задания Планировщика задач Windows: уведомления геолокации (Location\\Notifications), обновление карт (MapsUpdateTask) и телеметрию (Consolidator, Microsoft Compatibility Appraiser).',
    sideEffects: 'Офлайн-карты и отчёты совместимости Windows не будут запускаться по расписанию.',
    sources: ['ChrisTitusTech/winutil', 'farag2/Sophia-Script-for-Windows', 'privacy.sexy', 'starshas/Windows11-Telemetry-Remover'],
    checks: [
      { type: 'task', taskPath: '\\Microsoft\\Windows\\Location\\', taskName: 'Notifications' },
      { type: 'task', taskPath: '\\Microsoft\\Windows\\Location\\', taskName: 'WindowsActionDialog' },
      { type: 'task', taskPath: '\\Microsoft\\Windows\\Maps\\', taskName: 'MapsToastTask' },
      { type: 'task', taskPath: '\\Microsoft\\Windows\\Maps\\', taskName: 'MapsUpdateTask' },
      { type: 'task', taskPath: '\\Microsoft\\Windows\\Application Experience\\', taskName: 'Microsoft Compatibility Appraiser' },
      { type: 'task', taskPath: '\\Microsoft\\Windows\\Application Experience\\', taskName: 'ProgramDataUpdater' },
      { type: 'task', taskPath: '\\Microsoft\\Windows\\Application Experience\\', taskName: 'StartupAppTask' },
      { type: 'task', taskPath: '\\Microsoft\\Windows\\Device Information\\', taskName: 'Device' },
      { type: 'task', taskPath: '\\Microsoft\\Windows\\Customer Experience Improvement Program\\', taskName: 'Consolidator' },
      { type: 'task', taskPath: '\\Microsoft\\Windows\\Customer Experience Improvement Program\\', taskName: 'KernelCeipTask' },
      { type: 'task', taskPath: '\\Microsoft\\Windows\\Customer Experience Improvement Program\\', taskName: 'UsbCeip' },
      { type: 'task', taskPath: '\\Microsoft\\Windows\\Autochk\\', taskName: 'Proxy' },
      { type: 'task', taskPath: '\\Microsoft\\Windows\\Flighting\\OneSettings\\', taskName: 'RefreshCache' }
    ]
  },

  // ===================== 5. BROWSERS TAB =====================
  {
    id: 'chrome_geo_webrtc',
    category: 'browsers',
    tab: 'browsers',
    browserKey: 'chrome',
    title: 'Google Chrome: запрет геолокации, утечки WebRTC и телеметрии',
    risk: 'critical',
    riskWeight: 10,
    requiresAdmin: true,
    preset: [],
    description: 'Через официальные корпоративные политики Chrome запрещает любым сайтам (включая веб-версии ChatGPT, Claude, Google) запрашивать геолокацию, блокирует утечку реального IP через WebRTC UDP и отключает отправку телеметрии и предзагрузку DNS.',
    sideEffects: 'В Google Chrome сайты карт не смогут автоматически определять позицию; видеозвонки в браузере (Jitsi Meet, Discord Web и др.) могут не подключаться без прокси с поддержкой UDP/TURN. Перезапустите Chrome после переключения.',
    sources: ['privacy.sexy', 'Chrome Enterprise Policy', 'hagezi/dns-blocklists'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Google\\Chrome', name: 'DefaultGeolocationSetting', valueType: 'DWord', protectedValue: 2, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Google\\Chrome', name: 'WebRtcIPHandling', valueType: 'String', protectedValue: 'disable_non_proxied_udp', defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Google\\Chrome', name: 'MetricsReportingEnabled', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Google\\Chrome', name: 'UrlKeyedAnonymizedDataCollectionEnabled', valueType: 'DWord', protectedValue: 0, defaultValue: null }
    ]
  },
  {
    id: 'chrome_privacy_sandbox',
    category: 'browsers',
    tab: 'browsers',
    browserKey: 'chrome',
    title: 'Google Chrome: отключение Privacy Sandbox (Topics API и рекламный трекинг)',
    risk: 'medium',
    riskWeight: 5,
    requiresAdmin: true,
    preset: ['balanced', 'paranoid'],
    description: 'Отключает встроенную систему рекламного профилирования Google Privacy Sandbox (Topics API, Site-Suggested Ads и Ad Measurement) на уровне политик Chrome.',
    sideEffects: 'Нет негативных последствий — сайты перестанут получать рекламные темы интересов от браузера Chrome.',
    sources: ['Chrome Enterprise Policy', 'privacy.sexy'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Google\\Chrome', name: 'PrivacySandboxPromptEnabled', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Google\\Chrome', name: 'PrivacySandboxSiteEnabledAdsEnabled', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Google\\Chrome', name: 'PrivacySandboxAdMeasurementEnabled', valueType: 'DWord', protectedValue: 0, defaultValue: null }
    ]
  },
  {
    id: 'edge_geolocation_webrtc',
    category: 'browsers',
    tab: 'browsers',
    browserKey: 'edge',
    title: 'Microsoft Edge: запрет геолокации, утечки WebRTC и диагностики',
    risk: 'high',
    riskWeight: 8,
    requiresAdmin: true,
    preset: [],
    description: 'Запрещает сайтам в Microsoft Edge запрашивать геолокацию (DefaultGeolocationSetting = 2), отключает диагностику Edge и ограничивает WebRTC (предотвращает утечку реального IP через UDP в обход VPN).',
    sideEffects: 'В Microsoft Edge сайты с картами не смогут определять позицию; видеозвонки WebRTC (Jitsi Meet, Discord Web и др.) могут не работать без прокси с поддержкой UDP/TURN.',
    sources: ['privacy.sexy', 'Raphire/Win11Debloat', 'farag2/Sophia-Script-for-Windows'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge', name: 'DefaultGeolocationSetting', valueType: 'DWord', protectedValue: 2, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge', name: 'DiagnosticData', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge', name: 'WebRtcIPHandling', valueType: 'String', protectedValue: 'disable_non_proxied_udp', defaultValue: null }
    ]
  },
  {
    id: 'brave_geo_webrtc',
    category: 'browsers',
    tab: 'browsers',
    browserKey: 'brave',
    title: 'Brave Browser: запрет геолокации и утечки WebRTC',
    risk: 'high',
    riskWeight: 6,
    requiresAdmin: true,
    preset: [],
    description: 'Принудительно отключает Geolocation API и утечку локального/реального IP через WebRTC UDP на уровне политик Brave.',
    sideEffects: 'Сайты в Brave не смогут запрашивать геолокацию; видеозвонки WebRTC (Jitsi Meet и др.) могут не подключаться без прокси с поддержкой UDP/TURN. Перезапустите Brave после переключения.',
    sources: ['Brave Enterprise Policy', 'privacy.sexy'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\BraveSoftware\\Brave', name: 'DefaultGeolocationSetting', valueType: 'DWord', protectedValue: 2, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\BraveSoftware\\Brave', name: 'WebRtcIPHandling', valueType: 'String', protectedValue: 'disable_non_proxied_udp', defaultValue: null }
    ]
  },
  {
    id: 'edge_background_startup_boost',
    category: 'browsers',
    tab: 'browsers',
    browserKey: 'edge',
    title: 'Microsoft Edge / WebView2: запрет фоновой работы и автоускорения',
    risk: 'medium',
    riskWeight: 5,
    requiresAdmin: true,
    preset: ['balanced', 'paranoid'],
    description: 'Отключает Startup Boost и фоновый режим Microsoft Edge (StartupBoostEnabled = 0, BackgroundModeEnabled = 0), чтобы Edge не держал скрытые процессы и сетевые соединения после закрытия окон.',
    sideEffects: 'Edge будет запускаться на долю секунды медленнее, зато не висит в фоне и не шлёт фоновые запросы.',
    sources: ['Raphire/Win11Debloat', 'privacy.sexy', 'Microsoft Edge Policy'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge', name: 'StartupBoostEnabled', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge', name: 'BackgroundModeEnabled', valueType: 'DWord', protectedValue: 0, defaultValue: null }
    ]
  },
  {
    id: 'browsers_disable_quic',
    category: 'browsers',
    tab: 'browsers',
    title: 'Отключение QUIC / HTTP3 (UDP 443) в Chrome, Edge и Brave',
    risk: 'high',
    riskWeight: 7,
    requiresAdmin: true,
    preset: ['balanced', 'paranoid'],
    description: 'Запрещает протокол QUIC (HTTP/3 поверх UDP 443) в Chromium-браузерах (QuicAllowed = 0). UDP-трафик часто обходит TCP-прокси и раскрывает реальный IP или вызывает сбои маршрутизации в Claude/ChatGPT.',
    sideEffects: 'Браузер будет использовать стандартный HTTPS поверх TCP (разница в скорости незаметна, зато стабильнее через прокси/VPN).',
    sources: ['ip.net.coffee/news', 'Chrome / Edge Enterprise Policy', 'privacy.sexy'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Google\\Chrome', name: 'QuicAllowed', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge', name: 'QuicAllowed', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\BraveSoftware\\Brave', name: 'QuicAllowed', valueType: 'DWord', protectedValue: 0, defaultValue: null }
    ]
  },
  {
    id: 'browsers_ai_telemetry',
    category: 'browsers',
    tab: 'browsers',
    title: 'Отключение встроенного ИИ и телеметрии в Chrome, Edge и Brave',
    risk: 'high',
    riskWeight: 6,
    requiresAdmin: true,
    preset: ['balanced', 'paranoid'],
    description: 'Через официальные политики отключает встроенный ИИ-анализ вкладок и телеметрию: Chrome GenAI (GenAiDefaultSettings = 2, HistorySearchSettings = 2), Edge Copilot Sidebar (HubsSidebarEnabled = 0, CopilotCDPPageContext = 0) и Brave Leo AI / Stats Ping.',
    sideEffects: 'Встроенные боковые ИИ-помощники браузеров будут скрыты; веб-сайты Claude/ChatGPT/Gemini работают без ограничений.',
    sources: ['Chrome / Edge Enterprise Policy', 'MulesGaming/DebloatBraveBrowser', 'zoicware/RemoveWindowsAI'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Google\\Chrome', name: 'GenAiDefaultSettings', valueType: 'DWord', protectedValue: 2, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Google\\Chrome', name: 'HistorySearchSettings', valueType: 'DWord', protectedValue: 2, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Google\\Chrome', name: 'TabCompareSettings', valueType: 'DWord', protectedValue: 2, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Google\\Chrome', name: 'OptimizationGuideOnDeviceModelEnabled', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Google\\Chrome', name: 'SafeBrowsingExtendedReportingEnabled', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Google\\Chrome', name: 'EnableMediaRouter', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Google\\Chrome', name: 'SpellCheckServiceEnabled', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Google\\Chrome', name: 'FeedbackAllowed', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge', name: 'HubsSidebarEnabled', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge', name: 'CopilotCDPPageContext', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge', name: 'ComposeInlineEnabled', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge', name: 'SendSiteInfoToMicrosoft', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge', name: 'ShowRecommendationsEnabled', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge', name: 'SpotlightExperiencesEnabled', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge', name: 'EdgeShoppingAssistantEnabled', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge', name: 'EnableMediaRouter', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge', name: 'SpellCheckServiceEnabled', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge', name: 'FeedbackAllowed', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\BraveSoftware\\Brave', name: 'BraveAIChatEnabled', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\BraveSoftware\\Brave', name: 'BraveP3AEnabled', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\BraveSoftware\\Brave', name: 'BraveStatsPingEnabled', valueType: 'DWord', protectedValue: 0, defaultValue: null }
    ]
  },
  {
    id: 'browsers_dns_prefetch',
    category: 'browsers',
    tab: 'browsers',
    title: 'Запрет фонового DNS-префетчинга в Chrome, Edge и Brave',
    risk: 'medium',
    riskWeight: 4,
    requiresAdmin: true,
    preset: ['balanced', 'paranoid'],
    description: 'Отключает предварительный DNS-резолвинг ссылок на страницах (NetworkPredictionOptions = 2), предотвращая лишние фоновые DNS-запросы к доменам, на которые вы не переходили.',
    sideEffects: 'Нет заметных побочных эффектов; страницы загружаются штатно без фоновых DNS-пингов.',
    sources: ['arkenfox/user.js', 'Chrome / Edge Enterprise Policy', 'privacy.sexy'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Google\\Chrome', name: 'NetworkPredictionOptions', valueType: 'DWord', protectedValue: 2, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge', name: 'NetworkPredictionOptions', valueType: 'DWord', protectedValue: 2, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\BraveSoftware\\Brave', name: 'NetworkPredictionOptions', valueType: 'DWord', protectedValue: 2, defaultValue: null }
    ]
  },
  {
    id: 'firefox_geo_telemetry',
    category: 'browsers',
    tab: 'browsers',
    browserKey: 'firefox',
    title: 'Mozilla Firefox: блокировка запросов геолокации и телеметрии',
    risk: 'high',
    riskWeight: 6,
    requiresAdmin: true,
    preset: ['balanced', 'paranoid'],
    description: 'Через политики Mozilla Firefox блокирует запросы на доступ к геолокации от новых сайтов (BlockNewRequests = 1) и отключает телеметрию Mozilla.',
    sideEffects: 'Сайты в Firefox не будут показывать запрос на определение местоположения. Перезапустите Firefox после включения.',
    sources: ['Mozilla Policy Templates', 'privacy.sexy'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Mozilla\\Firefox\\Permissions\\Location', name: 'BlockNewRequests', valueType: 'DWord', protectedValue: 1, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Mozilla\\Firefox', name: 'DisableTelemetry', valueType: 'DWord', protectedValue: 1, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Mozilla\\Firefox', name: 'DisableFirefoxStudies', valueType: 'DWord', protectedValue: 1, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Mozilla\\Firefox', name: 'DisablePocket', valueType: 'DWord', protectedValue: 1, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Mozilla\\Firefox', name: 'DisableFeedbackCommands', valueType: 'DWord', protectedValue: 1, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Mozilla\\Firefox\\GenerativeAI', name: 'Enabled', valueType: 'DWord', protectedValue: 0, defaultValue: null }
    ]
  },

  // ===================== 6. NETWORK TAB =====================
  {
    id: 'wlansvc_ethernet_only',
    category: 'wifi_network',
    tab: 'network',
    title: 'Служба автонастройки Wi-Fi (WlanSvc) — ТОЛЬКО ДЛЯ КАБЕЛЯ ETHERNET!',
    risk: 'high',
    riskWeight: 6,
    requiresAdmin: true,
    preset: [],
    description: 'Полностью отключает службу WlanSvc, закрывая любую возможность для Electron/Win32-приложений сканировать окружающие Wi-Fi роутеры (BSSID) напрямую через Native Wi-Fi API в обход lfsvc.',
    sideEffects: '⚠️ ВНИМАНИЕ: Wi-Fi на компьютере полностью перестанет работать! Включайте ТОЛЬКО если вы сидите по проводу (Ethernet). Не входит в автоматические пресеты.',
    sources: ['privacy.sexy', 'Windows 11 Security Hardening'],
    checks: [
      { type: 'service', name: 'WlanSvc', protectedStartType: 'Disabled', defaultStartType: 'Automatic' }
    ]
  },
  {
    id: 'wifi_sense_hotspots',
    category: 'wifi_network',
    tab: 'network',
    title: 'Wi-Fi Sense и отправка отчётов о точках доступа (BSSID)',
    risk: 'high',
    riskWeight: 8,
    requiresAdmin: true,
    preset: ['minimal', 'balanced', 'paranoid'],
    description: 'Отключает функцию Wi-Fi Sense, автоматическое подключение к открытым хот-спотам и отправку данных об окружающих Wi-Fi сетях в Microsoft (используется для пополнения базы Wi-Fi триангуляции).',
    sideEffects: 'Нет заметных побочных эффектов — вы по-прежнему сможете подключаться к любым Wi-Fi сетям вручную.',
    sources: ['ChrisTitusTech/winutil', 'privacy.sexy', 'hellzerg/optimizer', 'builtbybel/Privatezilla'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Microsoft\\PolicyManager\\default\\WiFi\\AllowWiFiHotSpotReporting', name: 'Value', valueType: 'DWord', protectedValue: 0, defaultValue: 1 },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Microsoft\\PolicyManager\\default\\WiFi\\AllowAutoConnectToWiFiSenseHotspots', name: 'Value', valueType: 'DWord', protectedValue: 0, defaultValue: 1 },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Microsoft\\WcmSvc\\wifinetworkmanager\\config', name: 'AutoConnectAllowedOEM', valueType: 'DWord', protectedValue: 0, defaultValue: 1 }
    ]
  },
  {
    id: 'windows_doh_enforce',
    category: 'wifi_network',
    tab: 'network',
    title: 'Шифрованный DNS-over-HTTPS (DoH) в Windows 11, Chrome и Edge',
    risk: 'high',
    riskWeight: 8,
    requiresAdmin: true,
    preset: ['minimal', 'balanced', 'paranoid'],
    description: 'Включает автоматический переход на шифрованный DNS-over-HTTPS в Windows 11 (EnableAutoDoh = 2) и браузерах Chrome/Edge (DnsOverHttpsMode = automatic), защищая DNS-запросы от перехвата провайдером (UDP 53).',
    sideEffects: 'Работает автоматически с поддерживаемыми DNS (Cloudflare 1.1.1.1, Quad9 9.9.9.9, Google 8.8.8.8) и не ломает локальные сети.',
    sources: ['Microsoft Docs', 'Chrome / Edge Enterprise Policy', 'privacy.sexy'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters', name: 'EnableAutoDoh', valueType: 'DWord', protectedValue: 2, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Google\\Chrome', name: 'DnsOverHttpsMode', valueType: 'String', protectedValue: 'automatic', defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge', name: 'DnsOverHttpsMode', valueType: 'String', protectedValue: 'automatic', defaultValue: null }
    ]
  },
  {
    id: 'smhnr_dns_leak',
    category: 'wifi_network',
    tab: 'network',
    title: 'Отключение Smart Multi-Homed Name Resolution (главная DNS-утечка Windows 11)',
    risk: 'critical',
    riskWeight: 10,
    requiresAdmin: true,
    preset: ['minimal', 'balanced', 'paranoid'],
    description: 'По умолчанию Windows 11 отправляет DNS-запросы параллельно сразу через ВСЕ сетевые адаптеры (включая реальный DNS вашего провайдера) даже при включённом VPN! Политика DisableSmartNameResolution = 1 закрывает эту дыру.',
    sideEffects: 'Нет негативных последствий — DNS-запросы будут идти строго через приоритетный интерфейс (ваш VPN).',
    sources: ['privacy.sexy', 'Mullvad / OpenVPN Security Guides', 'hellzerg/optimizer'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient', name: 'DisableSmartNameResolution', valueType: 'DWord', protectedValue: 1, defaultValue: null }
    ]
  },
  {
    id: 'wpad_disable',
    category: 'wifi_network',
    tab: 'network',
    title: 'Отключение WPAD (автопоиск прокси в локальной сети)',
    risk: 'medium',
    riskWeight: 4,
    requiresAdmin: false,
    preset: ['balanced', 'paranoid'],
    description: 'Отключает автоматическое обнаружение прокси-сервера (WpadOverride = 1), которое рассылает запросы в локальную сеть провайдера/роутера и может раскрывать сетевую конфигурацию.',
    sideEffects: 'Не влияет на обычный домашний интернет и VPN (нужно только в редких корпоративных сетях с авто-прокси).',
    sources: ['privacy.sexy', 'Microsoft Security Baseline'],
    checks: [
      { type: 'registry', path: 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Wpad', name: 'WpadOverride', valueType: 'DWord', protectedValue: 1, defaultValue: null }
    ]
  },
  {
    id: 'ipv6_full_disable',
    category: 'wifi_network',
    tab: 'network',
    title: 'Полное отключение IPv6 на всех интерфейсах (защита от IPv6-утечек)',
    risk: 'high',
    riskWeight: 7,
    requiresAdmin: true,
    preset: [],
    description: 'Отключает стек IPv6 на всех сетевых интерфейсах Windows (DisabledComponents = 255 / 0xFF). Исключает любые утечки реального IPv6 в обход IPv4-VPN/прокси со стороны браузеров и CLI-приложений.',
    sideEffects: 'После включения потребуется перезагрузка ПК. Отключает IPv6 (обычный IPv4-интернет работает без изменений, но если провайдер работает только по IPv6 — пропадёт сеть). Не входит в автоматические пресеты.',
    sources: ['ip.net.coffee/news', 'Microsoft Docs', 'privacy.sexy'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters', name: 'DisabledComponents', valueType: 'DWord', protectedValue: 255, defaultValue: null }
    ]
  },
  {
    id: 'firewall_block_udp_ntp',
    category: 'wifi_network',
    tab: 'network',
    title: 'Блокировка исходящих UDP-запросов NTP (порт 123) в Брандмауэре Windows',
    risk: 'high',
    riskWeight: 6,
    requiresAdmin: true,
    preset: ['paranoid'],
    description: 'Создаёт правило Брандмауэра Windows, блокирующее прямой исходящий UDP-трафик на порт 123 (NTP). Некоторые CLI/ИИ-приложения могут делать прямые UDP-запросы к NTP-серверам в обход прокси для проверки реального времени и часового пояса.',
    sideEffects: 'Автоматическая синхронизация часов Windows через NTP перестанет работать, пока включена защита (часы продолжат идти нормально).',
    sources: ['ip.net.coffee/news', 'Windows Defender Firewall'],
    checks: [
      { type: 'firewall', ruleName: 'GeoGuard_Block_Outbound_NTP_UDP123', protocol: 'UDP', remotePort: '123' }
    ]
  },
  {
    id: 'teredo_disable',
    category: 'wifi_network',
    tab: 'network',
    title: 'Отключение туннелирования IPv6 Teredo',
    risk: 'high',
    riskWeight: 6,
    requiresAdmin: true,
    preset: ['balanced', 'paranoid'],
    description: 'Отключает механизм туннелирования IPv6 через IPv4 (Teredo). Известный вектор утечки реального IP-адреса в обход многих VPN-клиентов.',
    sideEffects: 'Может повлиять на мультиплеер в старых играх Xbox Live, использующих Teredo NAT.',
    sources: ['ChrisTitusTech/winutil', 'privacy.sexy', 'hellzerg/optimizer'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters', name: 'DisabledComponents', valueType: 'DWord', protectedValue: 1, defaultValue: null, bitmask: true }
    ]
  },
  {
    id: 'mdns_llmnr_disable',
    category: 'wifi_network',
    tab: 'network',
    title: 'Отключение LLMNR и mDNS (утечки имён и DNS в локальной сети)',
    risk: 'medium',
    riskWeight: 5,
    requiresAdmin: true,
    preset: ['balanced', 'paranoid'],
    description: 'Отключает широковещательные протоколы LLMNR и mDNS, которые могут отправлять DNS-запросы в локальную сеть мимо VPN-туннеля и раскрывать имя вашего ПК.',
    sideEffects: 'В домашних сетях обнаружение локальных устройств по коротким именам (.local) может не работать.',
    sources: ['privacy.sexy', 'hellzerg/optimizer'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient', name: 'EnableMulticast', valueType: 'DWord', protectedValue: 0, defaultValue: null },
      { type: 'registry', path: 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters', name: 'EnableMDNS', valueType: 'DWord', protectedValue: 0, defaultValue: null }
    ]
  },
  {
    id: 'delivery_optimization',
    category: 'wifi_network',
    tab: 'network',
    title: 'Оптимизация доставки P2P (Delivery Optimization)',
    risk: 'medium',
    riskWeight: 5,
    requiresAdmin: true,
    preset: ['balanced', 'paranoid'],
    description: 'Запрещает Windows обмениваться фрагментами обновлений с другими компьютерами в локальной сети и Интернете по P2P, что может раскрывать ваш IP-адрес и подсеть сторонним узлам.',
    sideEffects: 'Обновления Windows будут скачиваться напрямую с серверов Microsoft (HTTP).',
    sources: ['ChrisTitusTech/winutil', 'Raphire/Win11Debloat', 'farag2/Sophia-Script-for-Windows'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeliveryOptimization', name: 'DODownloadMode', valueType: 'DWord', protectedValue: 0, defaultValue: null }
    ]
  },
  {
    id: 'ncsi_active_probing',
    category: 'wifi_network',
    tab: 'network',
    title: 'Активные сетевые зонды Microsoft (NCSI Active Probing)',
    risk: 'medium',
    riskWeight: 4,
    requiresAdmin: true,
    preset: ['paranoid'],
    description: 'При каждом подключении к сети Windows автоматически обращается к серверам www.msftconnecttest.com, раскрывая Microsoft ваш внешний IP-адрес и время подключения.',
    sideEffects: 'В трее Windows значок сети иногда может показывать «Нет подключения к Интернету», хотя интернет работает.',
    sources: ['privacy.sexy', 'hellzerg/optimizer', 'EXLOUD/Windows-Telemetry-Disabler'],
    checks: [
      { type: 'registry', path: 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\NlaSvc\\Parameters\\Internet', name: 'EnableActiveProbing', valueType: 'DWord', protectedValue: 0, defaultValue: 1 }
    ]
  },
  {
    id: 'hosts_location_endpoints',
    category: 'network_blocking',
    tab: 'network',
    title: 'Блокировка серверов геолокации Microsoft в файле hosts',
    risk: 'critical',
    riskWeight: 10,
    requiresAdmin: true,
    preset: ['paranoid'],
    description: 'Перенаправляет на 0.0.0.0 официальные домены геолокации Microsoft (inference.location.live.net, location.live.net, collection.location.live.net, agps.location.live.net). Даже если обновление Windows снова включит службу локации, она не сможет отправить BSSID-данные в Microsoft.',
    sideEffects: 'Полностью блокирует сетевые запросы к Microsoft Location API для любых программ и служб на ПК.',
    sources: ['hagezi/dns-blocklists', 'privacy.sexy', 'crazy-max/WindowsSpyBlocker'],
    checks: [
      {
        type: 'hosts',
        marker: 'GEOGUARD_LOCATION_ENDPOINTS',
        domains: [
          'location.live.net',
          'inference.location.live.net',
          'collection.location.live.net',
          'agps.location.live.net',
          'pos.location.live.net'
        ]
      }
    ]
  },
  {
    id: 'hosts_telemetry_endpoints',
    category: 'network_blocking',
    tab: 'network',
    title: 'Блокировка ключевых доменов телеметрии Microsoft в файле hosts',
    risk: 'high',
    riskWeight: 6,
    requiresAdmin: true,
    preset: ['paranoid'],
    description: 'Блокирует основные узлы сбора телеметрии Microsoft (vortex.data.microsoft.com, telecommand.telemetry.microsoft.com, settings-win.data.microsoft.com и др.) через системный файл hosts.',
    sideEffects: 'Может блокировать Windows Insider, Feedback Hub и часть телеметрических проверок Store.',
    sources: ['hagezi/dns-blocklists', 'crazy-max/WindowsSpyBlocker', 'StevenBlack/hosts'],
    checks: [
      {
        type: 'hosts',
        marker: 'GEOGUARD_TELEMETRY_ENDPOINTS',
        domains: [
          'vortex.data.microsoft.com',
          'vortex-win.data.microsoft.com',
          'telecommand.telemetry.microsoft.com',
          'oca.telemetry.microsoft.com',
          'sqm.telemetry.microsoft.com',
          'watson.telemetry.microsoft.com',
          'settings-win.data.microsoft.com',
          'functional.events.data.microsoft.com',
          'v10.events.data.microsoft.com',
          'eu-mobile.events.data.microsoft.com',
          'browser.events.data.msn.com',
          'pipe.aria.microsoft.com',
          'aria.microsoft.com',
          'choice.microsoft.com',
          'feedback.windows.com',
          'incoming.telemetry.mozilla.org'
        ]
      }
    ]
  },
  {
    id: 'hosts_ai_analytics_endpoints',
    category: 'network_blocking',
    tab: 'network',
    title: 'Блокировка серверов аналитики ИИ-клиентов (Datadog US5, Sentry, Honeycomb, Intercom, Statsig, PostHog, Segment) в hosts',
    risk: 'medium',
    riskWeight: 5,
    requiresAdmin: true,
    preset: ['paranoid'],
    description: 'Блокирует в файле hosts домены телеметрии и продуктовой аналитики ИИ-клиентов (Datadog US5, Sentry DSN Claude Code, Honeycomb, Intercom, Statsig, PostHog, Segment, Amplitude, Mixpanel, Microsoft Events). Основной API api.anthropic.com НЕ затрагивается (для 1P-логов используйте L7 Telemetry Filter Proxy во вкладке «Гигиена ИИ»).',
    sideEffects: 'Рекомендуется включать ПОСЛЕ правила переменных окружения телеметрии CLI (чтобы избежать TCP-ретраев при блокировке #23474). Не влияет на работу ИИ-моделей, но может отключить A/B-тесты и виджеты Intercom на сторонних сайтах.',
    sources: ['hagezi/dns-blocklists', 'privacyfilters/Microsoft-Blocker', 'anthropics/claude-code'],
    checks: [
      {
        type: 'hosts',
        marker: 'GEOGUARD_AI_ANALYTICS_ENDPOINTS',
        domains: [
          'http-intake.logs.us5.datadoghq.com',
          'browser-intake-us5-datadoghq.com',
          'browser-intake-datadoghq.com',
          'o1158394.ingest.us.sentry.io',
          'api.honeycomb.io',
          'api-iam.intercom.io',
          'widget.intercom.io',
          'intercomcdn.com',
          'launchdarkly.com',
          'events.launchdarkly.com',
          'statsig.anthropic.com',
          'api.statsig.com',
          'statsigapi.net',
          'events.statsigapi.net',
          'us.i.posthog.com',
          'eu.i.posthog.com',
          'api.segment.io',
          'cdn.segment.com',
          'api.amplitude.com',
          'api2.amplitude.com',
          'api.mixpanel.com',
          'mobile.events.data.microsoft.com',
          'self.events.data.microsoft.com'
        ]
      }
    ]
  }
];

const GITHUB_SOURCES = [
  { name: 'Net.Coffee (ip.net.coffee)', url: 'https://ip.net.coffee/', stars: 'Вдохновение', focus: 'Идеи проверок чистоты IP для ИИ (Claude/ChatGPT/Codex), сплит-туннелинга, 12 DNSBL-списков, BGP/RPKI, UDP NTP 123, QUIC и разборы скрытых утечек в /news/' },
  { name: 'Raphire/Win11Debloat', url: 'https://github.com/Raphire/Win11Debloat', stars: '18k+', focus: 'PowerShell-скрипт для отключения телеметрии, Windows Recall, Copilot, Bing, виджетов и датчиков в Win11' },
  { name: 'ChrisTitusTech/winutil', url: 'https://github.com/ChrisTitusTech/winutil', stars: '30k+', focus: 'Комплексная утилита: политики LocationAndSensors, DiagTrack, задачи планировщика' },
  { name: 'farag2/Sophia-Script-for-Windows', url: 'https://github.com/farag2/Sophia-Script-for-Windows', stars: '12k+', focus: 'Глубокая настройка приватности, ConsentStore, часовых поясов и телеметрии с откатом' },
  { name: 'undergroundwires/privacy.sexy', url: 'https://github.com/undergroundwires/privacy.sexy', stars: '11k+', focus: 'Модульная база скриптов приватности с разбором каждого ключа реестра и побочных эффектов' },
  { name: 'hellzerg/optimizer', url: 'https://github.com/hellzerg/optimizer', stars: '16k+', focus: 'Отключение телеметрии, Wi-Fi Sense, Teredo, NCSI и сетевых утечек' },
  { name: 'builtbybel/Bloatynosy', url: 'https://github.com/builtbybel/Bloatynosy', stars: '8k+', focus: 'Аудит приватности Windows 11 на основе политик и переключателей' },
  { name: 'hagezi/dns-blocklists', url: 'https://github.com/hagezi/dns-blocklists', stars: '14k+', focus: 'Списки блокировки доменов телеметрии и серверов геолокации Microsoft (location.live.net)' },
  { name: 'crazy-max/WindowsSpyBlocker', url: 'https://github.com/crazy-max/WindowsSpyBlocker', stars: '8k+', focus: 'Анализ сетевого трафика Windows и блокировка эндпоинтов телеметрии' },
  { name: 'Chrome / Edge / Brave / Mozilla Policies', url: 'https://chromeenterprise.google/policies/', stars: 'Official', focus: 'Официальные корпоративные политики браузеров для жёсткого запрета Geolocation API, QUIC и WebRTC UDP' },
  { name: 'LeDragoX/Win-Debloat-Tools', url: 'https://github.com/LeDragoX/Win-Debloat-Tools', stars: '5k+', focus: 'Управление службами (lfsvc, MapsBroker, DiagTrack) и политиками приватности' },
  { name: 'sevsec/windows-11-privacy', url: 'https://github.com/sevsec/windows-11-privacy', stars: '1k+', focus: 'Целевые скрипты для Location services, Sensor Overrides и Activity History' },
  { name: 'EXLOUD/Windows-Telemetry-Disabler', url: 'https://github.com/EXLOUD/Windows-Telemetry-Disabler', stars: '1k+', focus: 'Глубокое отключение служб телеметрии и NCSI-зондов' },
  { name: 'starshas/Windows11-Telemetry-Remover', url: 'https://github.com/starshas/Windows11-Telemetry-Remover', stars: 'Audit', focus: 'Аудит и выборочное исправление ключей телеметрии и служб Windows 11' }
];

module.exports = {
  CATEGORIES,
  RULES,
  GITHUB_SOURCES
};
