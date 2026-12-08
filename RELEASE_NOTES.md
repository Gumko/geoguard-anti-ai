### EN — What's New in v1.0.4

- **Windows PAC Setup Script Support ("Use setup script"):** The **IP & Routes Check** tab now automatically reads Windows PAC scripts (`AutoConfigURL`) and routes each service check according to your PAC rules instead of falling back to a direct ISP connection (fixes #4).
- **Windows System Proxy & Environment Proxy Support:** Also honors manual Windows system proxies (with bypass exceptions) and proxy environment variables across HTTP, HTTPS, SOCKS5 (with remote DNS), and SOCKS4a.
- **Clear Proxy Route Indicators:** Shows an active PAC/proxy banner in **IP & Routes Check**, adds a per-service route badge (`PROXY` / `SOCKS5`) in the 31-service table, and displays active Windows PAC URLs in the **System** tab's Proxy card.

<details>
<summary><b>Русский (RU) — Что нового в v1.0.4</b></summary>

- **Поддержка сценария настройки прокси Windows (PAC):** раздел **«Проверка IP и маршрутов»** теперь автоматически учитывает настройку Windows «Использовать сценарий настройки» (`AutoConfigURL`) и проверяет каждый сервис по правилам вашего PAC-файла вместо прямого доступа через провайдера (исправляет #4).
- **Поддержка ручного системного прокси и переменных окружения:** учитываются ручной прокси Windows (с исключениями) и системные переменные прокси для HTTP, HTTPS, SOCKS5 (с удалённым DNS) и SOCKS4a.
- **Наглядная индикация маршрута в интерфейсе:** в разделе **«Проверка IP и маршрутов»** отображается баннер активного PAC/прокси, в таблице 31 сервиса — бейдж маршрута (`PROXY` / `SOCKS5`), а в карточке прокси на вкладке **«Система»** — адрес активного PAC-сценария.

</details>

<details>
<summary><b>简体中文 (ZH) — v1.0.4 更新内容</b></summary>

- **支持 Windows 自动配置脚本（PAC）：** **IP 与路由检测** 页面现在会自动读取 Windows 的「使用设置脚本」（`AutoConfigURL`），按 PAC 规则逐项路由检测，不再误走运营商直连（修复 #4）。
- **支持 Windows 系统代理与环境变量代理：** 同时支持手动系统代理（含绕过列表）及环境变量代理，兼容 HTTP、HTTPS、SOCKS5（远程 DNS）与 SOCKS4a。
- **清晰的代理路由标识：** 在 **IP 与路由检测** 顶部显示当前生效的 PAC/代理横幅，在 31 项服务列表中标注路由徽章（`PROXY` / `SOCKS5`），并在 **系统** 页面的代理卡片中显示 PAC 地址。

</details>
