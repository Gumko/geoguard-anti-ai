# Contributing to GeoGuard Anti-AI

Thank you for considering contributing to **GeoGuard Anti-AI**!

## Development Setup

1. Clone the repository on Windows 10 or Windows 11 with **Node.js 20+** installed:
   ```bash
   git clone https://github.com/Gumko/geoguard-anti-ai.git
   cd geoguard-anti-ai
   ```
2. Keep **zero external runtime dependencies** in `package.json` (`dependencies: {}`).
3. Run the local server:
   ```bash
   node server.js
   ```
4. Before submitting a Pull Request, verify syntax for all JS files:
   ```bash
   node --check rules.js
   node --check engine.js
   node --check scanners.js
   node --check server.js
   node --check build-exe.js
   node --check public/i18n.js
   node --check public/app.js
   ```

## Adding or Updating Privacy Rules

- Declarative rule definitions live in `rules.js`.
- Every new rule should include:
  - Clear `description` and honest `sideEffects` warnings.
  - Safe rollback behavior (`restore` / original value snapshot).
  - Translations for **English (`en`)**, **Russian (`ru`)**, and **Simplified Chinese (`zh`)** in `public/i18n.js`.
- Avoid enabling rules in auto-presets (`minimal`, `balanced`, `paranoid`) if they break common workflows such as browser/desktop video calls (WebRTC) or essential connectivity.
