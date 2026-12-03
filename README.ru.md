# <img src="public/logo.svg" width="32" height="32" align="absmiddle" alt="GeoGuard Anti-AI" /> GeoGuard Anti-AI

[English](README.md) | **Русский** | [简体中文](README.zh.md)

[![Release](https://img.shields.io/github/v/release/Gumko/geoguard-anti-ai?style=flat-square&color=38bdf8)](https://github.com/Gumko/geoguard-anti-ai/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/Gumko/geoguard-anti-ai/total?style=flat-square&color=0ea5e9)](https://github.com/Gumko/geoguard-anti-ai/releases)
[![Build](https://img.shields.io/github/actions/workflow/status/Gumko/geoguard-anti-ai/release.yml?style=flat-square)](https://github.com/Gumko/geoguard-anti-ai/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-34d399?style=flat-square)](LICENSE)
[![Platform](https://img.shields.io/badge/Windows-10%20%7C%2011-0078d4?style=flat-square)](README.ru.md)
[![VirusTotal](https://img.shields.io/badge/VirusTotal-0%2F67%20Clean-22c55e?style=flat-square)](https://github.com/Gumko/geoguard-anti-ai/releases/latest)

<p>
  <a href="#quick-start">Быстрый старт</a> •
  <a href="#features">Возможности</a> •
  <a href="#comparison">Сравнение</a> •
  <a href="#how-it-works">Принципы работы</a> •
  <a href="#security">Безопасность</a> •
  <a href="#roadmap">Roadmap</a> •
  <a href="llms.txt">llms.txt</a>
</p>

**Локальный инструмент аудита и блокировки утечек геолокации и телеметрии в Windows 10 / 11** без внешних зависимостей — на чистом **Node.js + PowerShell**.

GeoGuard Anti-AI объединяет 55 правил приватности и антителеметрии Windows (207 проверок), проверку косвенных маркеров ОС, аудит ИИ-приложений и живую диагностику IP / DNS / WebRTC с автоматическим бэкапом и откатом в один клик.

![GeoGuard Anti-AI Dashboard](docs/screenshot-dashboard.png)

---

<a id="quick-start"></a>
## 🚀 Быстрый старт (за 30 секунд)

### Вариант 1: Одна команда PowerShell (Portable `.exe`)
Скачивает последний релиз напрямую с GitHub и запускает (Node.js не нужен):
```powershell
irm https://github.com/Gumko/geoguard-anti-ai/releases/latest/download/GeoGuard-Anti-AI.exe -OutFile GeoGuard-Anti-AI.exe; .\GeoGuard-Anti-AI.exe
```
Или скачайте вручную из [**Releases**](https://github.com/Gumko/geoguard-anti-ai/releases/latest) и сверьте с `SHA256SUMS.txt` (`Get-FileHash .\GeoGuard-Anti-AI.exe -Algorithm SHA256`).

<details>
<summary><b>Вариант 2: Запуск из исходников или своя сборка <code>.exe</code> (Node.js 20+)</b></summary>

```bash
git clone https://github.com/Gumko/geoguard-anti-ai.git
cd geoguard-anti-ai
node server.js   # или запустите GeoGuard-Admin.bat от имени администратора
```
Откройте `http://127.0.0.1:3847`. Сборка `.exe`:
```bash
npm run build:exe
```

</details>

---

<a id="features"></a>
## ✨ Возможности

- **55 правил приватности и антителеметрии (207 проверок)** в разделах **Система и приложения**, **Браузеры** и **Сеть и утечки**:
  - Служба геолокации (`lfsvc`), датчики, `ConsentStore`, очистка `LfSvc\Cache`, авто-часовой пояс, Find My Device
  - ИИ-приватность Windows 11: Recall (`DisableAIDataAnalysis` + `AllowRecallEnablement`), Copilot (`TurnOffWindowsCopilot` + `RemoveMicrosoftCopilotApp`), Click To Do, ИИ в Paint/Блокноте и `textAndImageGeneration`, виджеты, облачный буфер обмена
  - Глубокая телеметрия: `DiagTrack`, `dmwappushservice`, `AllowTelemetry`, `OneSettings`, `AllowDeviceNameInTelemetry`, `CloudContent`, `EnableCdp`, ETW AutoLoggers, AppCompat/CEIP, 13 задач планировщика (включая `DeviceCensus`, `KernelCeipTask`, `UsbCeip`, `RefreshCache`), телеметрия NVIDIA / Intel / Adobe / Office и блокировка доменов в `hosts` (Microsoft, Mozilla и аналитика ИИ-клиентов)
  - Отключение телеметрии ИИ CLI и SDK: официальные переменные окружения (`DO_NOT_TRACK`, `OTEL_SDK_DISABLED`, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`, `GEMINI_TELEMETRY_ENABLED`, `GOOSE_DISABLE_TELEMETRY`, `CONTINUE_CLI_ENABLE_TELEMETRY`, `GH_TELEMETRY`, `HF_HUB_DISABLE_TELEMETRY`, `LANGSMITH_TRACING`, `LITELLM_TELEMETRY_DISABLED`, `CHROMA_ANONYMIZED_TELEMETRY`, `POSTHOG_DISABLED`, `SENTRY_ENABLED` и др.)
  - Политики браузеров (Chrome, Edge, Brave, Firefox — автоматически скрываются для неустановленных браузеров): геолокация, WebRTC UDP, встроенный ИИ и телеметрия браузеров (Chrome GenAI/Gemini Nano, Edge Copilot Sidebar/Shopping/SiteInfo, Brave Leo/P3A/Stats, Firefox AI/Pocket/Studies), Privacy Sandbox, QUIC/HTTP3 и фоновый DNS-префетчинг
  - Сетевая защита: SMHNR (`DisableSmartNameResolution`), DoH, Teredo (битовая маска `DisabledComponents`), IPv6, mDNS/LLMNR, WPAD, NCSI, Wi-Fi Sense, `WlanSvc` (только для Ethernet с подтверждением), правило Брандмауэра UDP 123 (NTP)
- **Косвенный отпечаток ОС, браузеры и аудит ИИ-агентов:**
  - Мгновенная проверка с красной пульсацией и советами: страна, валюта и часовой пояс Windows, `LocaleName`, `Device setup region`, раскладки клавиатуры, видимость прокси и `MachineGuid`
  - Мгновенная проверка несоответствия языков браузера прямо на вкладке **«Браузеры»**
  - Обнаружение установленных/запущенных ИИ- и Desktop-приложений (Claude, ChatGPT/Codex, Google Antigravity/Gemini CLI, Grok Desktop, Cursor / Grok Build, Windsurf, Perplexity, Copilot, Ollama) и аудит безопасности ИИ-агентов
- **Проверка IP и маршрутов (только чтение):**
  - Тест сплит-туннелинга и доступности 31 сервиса (AI API, соцсети, узлы Cloudflare)
  - 3-кратная проверка реального DNS-резолвера (`whoami.akamai.net`), IPv4/IPv6 dual-stack и WebRTC Multi-STUN UDP
  - Глубокий инспектор IP: сравнение геобаз, 12 чёрных списков DNSBL, RIPE Stat BGP/RPKI (с понятными статусами `VALID` / `НЕТ ROA` / `INVALID` и подсказками), RDAP/WHOIS, проверка открытых портов и карта

![Deep IP Inspector & Routes Check](docs/screenshot-ip-check.png)

- **Сканер GPS в фото (EXIF):**
  - Автономный сканер JPEG EXIF GPS через кнопку «Обзор» или по пути к папке/файлу
- **Безопасность, обновления и экспорт:**
  - Автоматический бэкап в `backups/original-state.json` + кнопка **«Откатить всё»**
  - Встроенная **проверка обновлений** в окне «О программе» с мягкой подсветкой кнопки при выходе новой версии
  - Массовое выделение галочками + экспорт готового `.ps1` скрипта
  - Интерфейс на 3 языках (**English**, **Русский**, **中文**) с мгновенным переключением всех результатов без повторного сканирования
  - Обезличенный **Debug-отчёт** в разделе «О программе» (без IP, имён пользователя/ПК, MAC и GUID)

---

<a id="comparison"></a>
## ⚖️ Почему GeoGuard Anti-AI?

| Возможность | GeoGuard Anti-AI | Обычные `.ps1`-твикеры | Онлайн IP-чекеры |
| :--- | :---: | :---: | :---: |
| **Наглядный аудит + побочные эффекты** | ✅ | ❌ | ❌ |
| **Автоснимок состояния и откат в 1 клик** | ✅ | ⚠️ Частично | ❌ |
| **Косвенный отпечаток ОС (`Locale`, `GeoID`, `Timezone`, `MachineGuid`)** | ✅ | ❌ | ❌ |
| **Сплит-туннелинг 31 сервиса + DNS/WebRTC/RIPE** | ✅ | ❌ | ⚠️ Разрозненные сайты |
| **Безопасные пресеты без поломки ВКС (Zoom/Meet/Телемост)** | ✅ | ⚠️ Часто ломают WebRTC | ❌ |
| **Нулевые зависимости + портативный `.exe`** | ✅ | ⚠️ Только скрипты | 🌐 Только облако |

---

<a id="roadmap"></a>
## 🗺️ Дорожная карта (Roadmap)

- [x] 55 правил приватности и антителеметрии Windows 10/11 с `backups/original-state.json` и откатом в 1 клик
- [x] Deep IP Inspector (12 DNSBL, RIPE BGP/RPKI, RDAP/WHOIS, карта) и тест 31 сервиса
- [x] Безопасные пресеты без поломки ВКС (Zoom, Google Meet, Яндекс Телемост, Discord)
- [x] Автосборка `.exe` в GitHub Actions с SHA-256, VirusTotal и Hybrid Analysis
- [ ] Политики приватности для браузеров Opera и Vivaldi ([#1](https://github.com/Gumko/geoguard-anti-ai/issues/1))
- [ ] Локализация интерфейса на японский (`ja`) и немецкий (`de`) ([#2](https://github.com/Gumko/geoguard-anti-ai/issues/2))
- [ ] Расширенный аудит ИИ-клиентов: Zed, Cline, Roo Code, LM Studio, Jan ([#3](https://github.com/Gumko/geoguard-anti-ai/issues/3))

---

## 💡 Частые сценарии и FAQ

<details>
<summary><b>Нажмите, чтобы развернуть частые сценарии и ответы</b></summary>

- **Как не дать ИИ-приложениям и CLI (Claude Code, ChatGPT, Codex, Antigravity, Cursor / Grok Build) вычислить реальный регион:** программа проверяет косвенные маркеры ОС (`LocaleName`, страна/валюта/часовой пояс, `Device setup region`, переменные прокси, `MachineGuid`) и отключает API геолокации Windows, `SMHNR` и телеметрию.
- **Как закрыть утечки DNS, IPv6, Teredo и WebRTC UDP за VPN:** отключает `Smart Multi-Homed Name Resolution`, `Teredo`, `QUIC/HTTP3`, фоновый DNS-префетчинг и проверяет 31 сервис + 3-кратный DNS Akamai + WebRTC STUN + узлы Cloudflare.
- **Безопасный откат и переносимость:** каждый изменяемый ключ, служба или задача сохраняются в `backups/original-state.json` до изменений, а выбранный набор правил можно выгрузить в отдельный `.ps1`-скрипт.
- **Для ИИ-агентов и краулеров:** см. [llms.txt](llms.txt) и [AGENTS.md](AGENTS.md).

</details>

---

<a id="how-it-works"></a>
## ⚙️ Принципы работы ПО

GeoGuard Anti-AI работает строго локально на `127.0.0.1` (`3847`–`3867`) — без фоновых служб, драйверов ядра и скрытой телеметрии.

```mermaid
flowchart LR
  UI["Веб-интерфейс (127.0.0.1)"] --> API["Локальный сервер Node.js"]
  API -->|"Только чтение (аудит)"| PS["powershell.exe / Реестр / WMI"]
  API -->|"По кнопке пользователя"| Net["31 сервис / DNS / WebRTC / RIPE"]
  API -->|"1. Снимок до изменений"| Bkp["backups/original-state.json"]
  Bkp -->|"2. Применение или откат в 1 клик"| PS
```

1. **Безопасный аудит («Сканировать Windows»):** считывает ключи реестра, службы (`lfsvc`, `DiagTrack`), задачи планировщика, политики браузеров, `ConsentStore` и косвенные маркеры (`LocaleName`, `GeoID`, `Timezone`, `MachineGuid`) без каких-либо изменений в системе.
2. **Сетевая диагностика по запросу («Сканировать всё» / «IP и маршруты»):** только при нажатии кнопки проверяет 31 сервис, 3-кратный DNS-резолвер Akamai, WebRTC STUN и RIPE/RDAP/DNSBL напрямую с вашего ПК.
3. **Защита без поломки ВКС и откат:** перед первым изменением исходное состояние сохраняется в `backups/original-state.json` (доступен полный откат кнопкой **«Откатить всё»**), а правила WebRTC исключены из авто-пресетов, чтобы не ломать видеозвонки (Zoom, Яндекс Телемост, Google Meet, Discord).
4. **Экспорт `.ps1`:** выбранные правила можно выгрузить в читаемый PowerShell-скрипт.

---

<a id="security"></a>
## 🛡️ Отчёт о проверке на вирусы и прозрачность

> Подробный отчёт: **[SECURITY.md](SECURITY.md)** — для каждого релиза на странице [**Releases**](https://github.com/Gumko/geoguard-anti-ai/releases/latest) автоматически публикуются актуальный файл `SHA256SUMS.txt` и ссылки на отчёты VirusTotal / Hybrid Analysis.

| Критерий | Статус | Детали |
| :--- | :--- | :--- |
| **Microsoft Defender (`MpCmdRun.exe`)** | ✅ **Угроз не найдено (0)** | Проверка `dist/GeoGuard-Anti-AI.exe` (`ScanType 3`) |
| **VirusTotal (67 антивирусов)** | ✅ **[0 / 67 Чисто (базовый скан)](https://www.virustotal.com/gui/file/8276d780ca33180b6090c640a0e188b62754b1333bc10f299c6055fa43994474)** | Каждый релиз автоматически отправляется в VirusTotal (ссылка на странице релиза) |
| **Hybrid Analysis** | 🔍 **[Отчёты в Releases](https://github.com/Gumko/geoguard-anti-ai/releases/latest)** | Поведенческий анализ сэмпла прикладывается к каждому релизу |
| **SHA-256 (`GeoGuard-Anti-AI.exe`)** | ✅ **Автопроверка** | Публикуется в `SHA256SUMS.txt` на странице каждого [**релиза**](https://github.com/Gumko/geoguard-anti-ai/releases/latest) |
| **Внешние зависимости** | ✅ **Ноль (`{}`)** | Только встроенные модули Node.js и штатный `powershell.exe` |
| **Исходный код** | ✅ **Полностью открыт** | Без обфускации, упаковщиков и скрытой автозагрузки |

*Примечание:* так как портативный `.exe` собран через Node.js SEA без платного EV-сертификата подписи кода и обращается к реестру / `hosts`, Windows SmartScreen может показать стандартное предупреждение о неизвестном издателе. Вы всегда можете сверить `SHA256SUMS.txt` на странице релиза или запустить/собрать программу из исходников (`node server.js` / `npm run build:exe`).

---

## ⭐ История звёзд

[![Star History Chart](https://api.star-history.com/svg?repos=Gumko/geoguard-anti-ai&type=Date)](https://www.star-history.com/#Gumko/geoguard-anti-ai&Date)

---

## 🤝 Участие в развитии

Будем рады новым правилам приватности, идеям и баг-репортам:
- Правила оформления PR: [CONTRIBUTING.md](CONTRIBUTING.md) и [Code of Conduct](CODE_OF_CONDUCT.md)
- Создать [Bug Report](https://github.com/Gumko/geoguard-anti-ai/issues/new?template=bug_report.yml) или [Feature Request](https://github.com/Gumko/geoguard-anti-ai/issues/new?template=feature_request.yml)

### 🐞 Столкнулись с ошибкой? Приложите обезличенный Debug-отчёт
1. Нажмите кнопку **ℹ️ О программе** в правом верхнем углу окна GeoGuard Anti-AI.
2. Нажмите **🐞 Скачать Debug-отчёт (без личных данных)** — файл `geoguard-debug-ГГГГ-ММ-ДД.json` сохранится в вашу папку **Загрузки (`Downloads`)**.
3. Нажмите кнопку **🐛 Сообщить об ошибке** рядом (или создайте [Bug Report](https://github.com/Gumko/geoguard-anti-ai/issues/new?template=bug_report.yml)) и прикрепите этот файл. Все личные данные (IPv4/IPv6, имя пользователя, имя ПК, MAC и `MachineGuid`) автоматически вырезаются перед сохранением.

> Если **GeoGuard Anti-AI** помог защитить вашу приватность или найти утечку VPN, поставьте репозиторию ⭐ — это помогает проекту развиваться!

---

## 🙏 Источники и благодарности

<details>
<summary><b>Открытые проекты и исследования, на которые опирается GeoGuard Anti-AI</b></summary>

- [Raphire/Win11Debloat](https://github.com/Raphire/Win11Debloat) · [ChrisTitusTech/winutil](https://github.com/ChrisTitusTech/winutil) · [farag2/Sophia-Script-for-Windows](https://github.com/farag2/Sophia-Script-for-Windows)
- [undergroundwires/privacy.sexy](https://github.com/undergroundwires/privacy.sexy) · [hellzerg/optimizer](https://github.com/hellzerg/optimizer) · [builtbybel/Bloatynosy](https://github.com/builtbybel/Bloatynosy)
- [hagezi/dns-blocklists](https://github.com/hagezi/dns-blocklists) · [crazy-max/WindowsSpyBlocker](https://github.com/crazy-max/WindowsSpyBlocker) · [Net.Coffee (ip.net.coffee)](https://ip.net.coffee/)

</details>

---

## ☕ Поддержать проект

GeoGuard Anti-AI полностью бесплатен и с открытым исходным кодом. Если утилита помогла защитить приватность или найти утечку VPN, вы можете добровольно поддержать автора:

| Монета / Сеть | Адрес |
| :--- | :--- |
| **USDT (TRC-20)** | `TATdZicvZd18KQ3L8MqtNuw2t9cLL4WmKu` |
| **TON / GRAM** | `UQApB3sRWs_IygkQLdPznIDHQcECTC6AC2oW_wUp1YZPibsx` |
| **Bitcoin (BTC)** | `bc1qa9p2t2fckj7u2ld22yk6xye5du0pg9r80c6n43` |
| **Ethereum (ETH)** | `0xCF6d5504aBb02763bc150011015baDCcfd70FBbd` |

---

## 📄 Лицензия

MIT — см. [LICENSE](LICENSE).
