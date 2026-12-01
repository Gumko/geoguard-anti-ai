# <img src="public/logo.svg" width="32" height="32" align="absmiddle" alt="GeoGuard Anti-AI" /> GeoGuard Anti-AI

[English](README.md) | **Русский** | [简体中文](README.zh.md)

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
1. Скачайте `GeoGuard-Anti-AI.exe` из раздела [**Releases**](https://github.com/RadaGum/geoguard-anti-ai/releases/latest).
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

## 📄 Лицензия

MIT — см. [LICENSE](LICENSE).
