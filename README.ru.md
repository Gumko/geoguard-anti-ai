# <img src="public/logo.svg" width="32" height="32" align="absmiddle" alt="GeoGuard Anti-AI" /> GeoGuard Anti-AI

[English](README.md) | **Русский** | [简体中文](README.zh.md)

[![Release](https://img.shields.io/github/v/release/Gumko/geoguard-anti-ai?style=flat-square&color=38bdf8)](https://github.com/Gumko/geoguard-anti-ai/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-34d399?style=flat-square)](LICENSE)
[![Platform](https://img.shields.io/badge/Windows-10%20%7C%2011-0078d4?style=flat-square)](README.ru.md)
[![Zero Deps](https://img.shields.io/badge/Runtime%20Deps-Zero-a855f7?style=flat-square)](package.json)
[![Defender Scan](https://img.shields.io/badge/Defender-0%20Threats-22c55e?style=flat-square)](SECURITY.md)
[![VirusTotal](https://img.shields.io/badge/VirusTotal-0%2F67%20Clean-22c55e?style=flat-square)](https://www.virustotal.com/gui/file/8276d780ca33180b6090c640a0e188b62754b1333bc10f299c6055fa43994474)

**Локальный инструмент аудита и блокировки утечек геолокации и телеметрии в Windows 10 / 11** без внешних зависимостей — на чистом **Node.js + PowerShell**.

GeoGuard Anti-AI объединяет проверенные правила приватности Windows в одной наглядной панели с уровнями риска, понятным описанием каждого пункта, предупреждениями о побочных эффектах, автоматическим резервным копированием, откатом в один клик и живой диагностикой IP / DNS / WebRTC.

![GeoGuard Anti-AI Dashboard](docs/screenshot-dashboard.png)

![Deep IP Inspector & Routes Check](docs/screenshot-ip-check.png)
---

## ✨ Возможности

- **51 правило приватности** в разделах **Система и приложения**, **Браузеры** и **Сеть и утечки**:
  - Служба геолокации (`lfsvc`), датчики, `ConsentStore`, очистка `LfSvc\Cache`, авто-часовой пояс, Find My Device
  - Windows Recall, Copilot, Виджеты / Новости и интересы (`TaskbarDa` в Win 11, `EnableFeeds` в Win 10), облачный буфер обмена
  - Телеметрия (`DiagTrack`, `dmwappushservice`, `AllowTelemetry`), ETW AutoLoggers, AppCompat/CEIP, задачи планировщика, блокировка в `hosts`
  - Политики браузеров (Chrome, Edge, Brave, Firefox — автоматически скрываются для неустановленных браузеров): геолокация, WebRTC UDP, Privacy Sandbox, QUIC/HTTP3
  - Сетевая защита: SMHNR (`DisableSmartNameResolution`), DoH, Teredo (битовая маска `DisabledComponents`), IPv6, mDNS/LLMNR, WPAD, NCSI, Wi-Fi Sense, `WlanSvc` (только для Ethernet с подтверждением), правило Брандмауэра UDP 123 (NTP)
- **Косвенный отпечаток ОС и аудит ИИ-агентов:**
  - Проверка `LocaleName`, согласованности страны и валюты Windows, `Device setup region`, раскладок клавиатуры, видимости прокси и `MachineGuid`
  - Обнаружение установленных/запущенных ИИ- и Desktop-приложений (Claude, ChatGPT/Codex, Google Antigravity/Gemini CLI, Grok Desktop, Cursor / Grok Build, Windsurf, Perplexity, Copilot, Ollama) и проверка безопасности ИИ-агентов
- **Проверка IP и маршрутов (только чтение):**
  - Тест сплит-туннелинга и доступности 31 сервиса (AI API, соцсети, узлы Cloudflare)
  - 3-кратная проверка реального DNS-резолвера (`whoami.akamai.net`), IPv4/IPv6 dual-stack, WebRTC Multi-STUN UDP, сверка языков браузера со страной IP
  - Глубокий инспектор IP: сравнение геобаз, 12 чёрных списков DNSBL, RIPE Stat BGP/RPKI, RDAP/WHOIS, проверка открытых портов и карта
- **Сканер GPS в фото (EXIF):**
  - Автономный сканер JPEG EXIF GPS через кнопку «Обзор» или по пути к папке/файлу
- **Безопасность и экспорт:**
  - Автоматический бэкап в `backups/original-state.json` + кнопка **«Откатить всё»**
  - Массовое выделение галочками + экспорт готового `.ps1` скрипта
  - Интерфейс на 3 языках (**English**, **Русский**, **中文**) с экраном выбора языка при первом запуске
  - Обезличенный **Debug-отчёт** в разделе «О программе» (без IP, имён пользователя/ПК, MAC и GUID)

---

## 🚀 Быстрый старт

### Вариант 1: Portable `.exe` (рекомендуется)
1. Скачайте `GeoGuard-Anti-AI.exe` из раздела [**Releases**](https://github.com/Gumko/geoguard-anti-ai/releases/latest).
2. Запустите файл (подтвердите запрос UAC для системных и сетевых настроек).
3. Установка Node.js не требуется.

### Вариант 2: Запуск из исходников
Требуется **Node.js 20+** (проверено на `v24.22.1`) под Windows 10 / 11:

```bat
GeoGuard-Admin.bat
```
Или вручную:
```bash
node server.js
```
Затем откройте `http://127.0.0.1:3847`.

### Сборка `.exe` из исходников
```bash
npm run build:exe
```
Создаёт `dist/GeoGuard-Anti-AI.exe` на базе Node.js SEA + `resedit-cli` + `postject`.

---

## 🙏 Источники и благодарности

Правила и идеи проверок основаны на открытых исследованиях и проектах сообщества:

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

1. **Безопасный аудит («Сканировать Windows»):** считывает ключи реестра, службы (`lfsvc`, `DiagTrack`), задачи планировщика, политики браузеров, `ConsentStore` и косвенные маркеры (`LocaleName`, `GeoID`, `MachineGuid`) без каких-либо изменений в системе.
2. **Сетевая диагностика по запросу («Сканировать всё» / «IP и маршруты»):** только при нажатии кнопки проверяет 31 сервис, 3-кратный DNS-резолвер Akamai, WebRTC STUN и RIPE/RDAP/DNSBL напрямую с вашего ПК.
3. **Защита без поломки ВКС и откат:** перед первым изменением исходное состояние сохраняется в `backups/original-state.json` (доступен полный откат кнопкой **«Откатить всё»**), а правила WebRTC исключены из авто-пресетов, чтобы не ломать видеозвонки (Zoom, Яндекс Телемост, Google Meet, Discord).
4. **Экспорт `.ps1`:** выбранные правила можно выгрузить в читаемый PowerShell-скрипт.

---

## 🛡️ Отчёт о проверке на вирусы и прозрачность

> Подробный отчёт: **[SECURITY.md](SECURITY.md)**

| Критерий | Статус | Детали |
| :--- | :--- | :--- |
| **Microsoft Defender (`MpCmdRun.exe`)** | ✅ **Угроз не найдено (0)** | Проверка `dist/GeoGuard-Anti-AI.exe` (`ScanType 3`) |
| **VirusTotal (67 антивирусов)** | ✅ **[0 / 67 Чисто](https://www.virustotal.com/gui/file/8276d780ca33180b6090c640a0e188b62754b1333bc10f299c6055fa43994474)** | Ни один антивирус (Kaspersky, ESET, Bitdefender, Dr.Web и др.) не нашёл угроз |
| **Hybrid Analysis** | 🔍 **[Отчёт песочницы](https://hybrid-analysis.com/sample/8276d780ca33180b6090c640a0e188b62754b1333bc10f299c6055fa43994474)** | Поведенческий анализ сэмпла в песочнице |
| **Внешние зависимости** | ✅ **Ноль (`{}`)** | Только встроенные модули Node.js и штатный `powershell.exe` |
| **Исходный код** | ✅ **Полностью открыт** | Без обфускации, упаковщиков и скрытой автозагрузки |
| **SHA-256 (`GeoGuard-Anti-AI.exe`)** | Проверено | `8276D780CA33180B6090C640A0E188B62754B1333BC10F299C6055FA43994474` |

*Примечание:* так как портативный `.exe` собран через Node.js SEA без платного EV-сертификата подписи кода и обращается к реестру / `hosts`, Windows SmartScreen может показать стандартное предупреждение о неизвестном издателе. Вы всегда можете сверить SHA-256 хеш или запустить/собрать программу из исходников (`node server.js` / `npm run build:exe`).

---

## ⭐ История звёзд

[![Star History Chart](https://api.star-history.com/svg?repos=Gumko/geoguard-anti-ai&type=Date)](https://www.star-history.com/#Gumko/geoguard-anti-ai&Date)

---

## 📄 Лицензия

MIT — см. [LICENSE](LICENSE).
