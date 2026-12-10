### EN — What's New in v1.0.7

- **Windows System Root CA Trust (DLP / Antivirus / Corporate Proxy Fix):** GeoGuard now loads trusted root certificates from the Windows System Certificate Store alongside Node's bundled CAs, fixing `self-signed certificate in certificate chain` errors during update checks and HTTPS diagnostics behind DLP systems, corporate proxies, or antivirus HTTPS inspection.
- **Automatic Version Sync Across UI & Portable `.exe`:** The **About** modal version badge now dynamically displays the running server version from `/api/meta`, and `build-exe.js` automatically syncs `APP_VERSION` and `.exe` file/product metadata directly from `package.json`.

<details>
<summary><b>Русский (RU) — Что нового в v1.0.7</b></summary>

- **Поддержка системного хранилища корневых сертификатов Windows (исправление для DLP / антивирусов / корпоративных прокси):** приложение теперь автоматически подгружает доверенные корневые сертификаты Windows вместе со стандартным бандлом Node.js — это устраняет ошибку `self-signed certificate in certificate chain` при проверке обновлений и HTTPS-диагностике на ПК с DLP-системами и антивирусной проверкой HTTPS.
- **Автоматическая синхронизация версии в UI и `.exe`:** бейдж версии в окне «О программе» теперь всегда подставляется динамически из `/api/meta`, а `build-exe.js` автоматически синхронизирует `APP_VERSION` и метаданные `.exe` (`FileVersion` / `ProductVersion`) напрямую из `package.json`.

</details>

<details>
<summary><b>简体中文 (ZH) — v1.0.7 更新内容</b></summary>

- **支持 Windows 系统根证书存储（修复 DLP / 杀毒软件 / 企业代理报错）：** 应用启动时自动加载 Windows 系统受信任的根证书，解决在 DLP 系统、企业代理或 HTTPS 检测环境下检查更新和网络诊断时出现 `self-signed certificate in certificate chain` 错误的问题。
- **自动同步界面与 `.exe` 版本号：** 「关于」弹窗中的版本标签现改为从 `/api/meta` 动态读取，`build-exe.js` 自动从 `package.json` 同步 `APP_VERSION` 与 `.exe` 文件版本元数据。

</details>
