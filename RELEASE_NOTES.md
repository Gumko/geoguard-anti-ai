### EN — What's New in v1.0.5

- **Fixed Local Server Disconnect Under PAC / Proxy Connections (fixes #5):** Fixed an unhandled socket `ECONNRESET` / `EPIPE` error when a proxy tunnel closed or reset during **IP & Routes Check**, which could crash the local GeoGuard server process.
- **Resilient Local Server & Watchdog:** Added global unhandled-error protection (errors are logged into Debug Report instead of terminating the app) and extended the minimized-window idle watchdog to 30 minutes.
- **Proxy-Aware Update Checks & Version Sync:** Update checks now also follow Windows PAC / system proxy settings, and the reported app version is synced to `v1.0.5`.

<details>
<summary><b>Русский (RU) — Что нового в v1.0.5</b></summary>

- **Исправлена потеря связи с локальным сервером при работе через PAC / прокси (исправляет #5):** устранена неперехваченная ошибка сокета (`ECONNRESET` / `EPIPE`) при обрыве туннеля прокси во время «Проверки IP и маршрутов», которая могла завершать процесс локального сервера GeoGuard.
- **Повышена устойчивость локального сервера:** добавлена глобальная защита от неперехваченных ошибок сокетов (ошибки теперь записываются в Debug Report вместо падения процесса), а таймаут фонового простоя свёрнутого окна увеличен до 30 минут.
- **Проверка обновлений через системный прокси и синхронизация версии:** проверка обновлений теперь также учитывает PAC / системный прокси Windows, а версия в интерфейсе синхронизирована с `v1.0.5`.

</details>

<details>
<summary><b>简体中文 (ZH) — v1.0.5 更新内容</b></summary>

- **修复使用 PAC / 代理时本地服务断开的问题（修复 #5）：** 修复了在「IP 与路由检测」期间代理隧道意外重置（`ECONNRESET` / `EPIPE`）导致未捕获异常并终止本地 GeoGuard 服务进程的问题。
- **增强本地服务稳定性：** 添加全局未捕获异常保护（错误仅记录到 Debug Report 而不导致进程崩溃），并将最小化窗口的空闲超时延长至 30 分钟。
- **更新检测支持系统代理并同步版本号：** 更新检查现同样遵循 Windows PAC / 系统代理设置，界面版本号已同步至 `v1.0.5`。

</details>
