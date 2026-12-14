/**
 * GeoGuard Anti-AI — Modular AI Hygiene Engine v1.2.1 (Zero-Dependency)
 *
 * Covers:
 *  - Multi-provider trace audit & backup-first cleanup (BOM/JSONC-safe, OEM cmdkey-safe):
 *      1. claude  (Claude Code CLI & Desktop — Squirrel + Win11 MSIX + Helium Reset-AppxPackage + WSL2 + VS Code + Cowork VM + Managed Policies + OTel + IoC + PreToolUse Privacy Guard)
 *      2. openai  (ChatGPT Desktop MSIX/Squirrel & Codex CLI — section-safe TOML)
 *      3. cursor  (Cursor IDE — JSONC-safe settings, 5 telemetry IDs rotation, state.vscdb wipe)
 *      4. gemini  (Gemini CLI — strictly isolates ~/.gemini/antigravity, config & brain)
 *  - 1-click AI Hygiene backup listing & restore (backup-manifest.json)
 *  - Browser Site Data / ant-did / sessionKey / ajs_anonymous_id detector (Chrome / Edge / Brave / Firefox)
 *  - Plaintext AI transcript & MCP/config secret scanner & JSON-safe redactor
 *  - Zero-dependency local L7 Telemetry Filter reverse proxy (api.anthropic.com) with full PAC/SOCKS5/HTTP tunnel support
 *  - Isolated Claude profile generator (injection-safe, non-ASCII safe UTF-8/BOM launchers)
 */

const fs = require('fs');
const path = require('path');
const os = require('os');
const http = require('http');
const https = require('https');
const tls = require('tls');
const crypto = require('crypto');
const { execFile, spawn } = require('child_process');
const { resolveProxyChainForUrl, _proxyInternals } = require('./scanners');

let isSea = false;
try { isSea = require('node:sea').isSea(); } catch (_) {}
const APP_ROOT = isSea ? path.dirname(process.execPath) : __dirname;
const PRIMARY_BACKUP_DIR = path.join(APP_ROOT, 'backups', 'ai-hygiene');
const FALLBACK_BACKUP_DIR = path.join(os.homedir(), '.geoguard', 'backups', 'ai-hygiene');
const HOSTS_PATH = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'drivers', 'etc', 'hosts');

const AI_HYGIENE_PROVIDERS = [
  { id: 'claude', name: 'Claude Code & Desktop', vendor: 'Anthropic', supported: true },
  { id: 'openai', name: 'ChatGPT & Codex CLI', vendor: 'OpenAI', supported: true },
  { id: 'cursor', name: 'Cursor IDE', vendor: 'Anysphere', supported: true },
  { id: 'gemini', name: 'Gemini CLI', vendor: 'Google', supported: true }
];

let opQueue = Promise.resolve();
function enqueueOp(fn) {
  const next = opQueue.then(fn, fn);
  opQueue = next.catch(() => {});
  return next;
}

function getBackupRoot() {
  try {
    if (!fs.existsSync(PRIMARY_BACKUP_DIR)) fs.mkdirSync(PRIMARY_BACKUP_DIR, { recursive: true });
    const probe = path.join(PRIMARY_BACKUP_DIR, '.write_probe');
    fs.writeFileSync(probe, '1', 'utf8');
    fs.unlinkSync(probe);
    return PRIMARY_BACKUP_DIR;
  } catch (_) {
    if (!fs.existsSync(FALLBACK_BACKUP_DIR)) fs.mkdirSync(FALLBACK_BACKUP_DIR, { recursive: true });
    return FALLBACK_BACKUP_DIR;
  }
}

// ==================== BOM & JSONC-SAFE JSON PARSER ====================
function stripJsoncCommentsAndTrailingCommas(input) {
  let out = '';
  let inStr = false;
  let escape = false;
  let inLineComment = false;
  let inBlockComment = false;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    const next = input[i + 1];
    if (inLineComment) {
      if (ch === '\n') {
        inLineComment = false;
        out += ch;
      }
      continue;
    }
    if (inBlockComment) {
      if (ch === '*' && next === '/') {
        inBlockComment = false;
        i++;
      }
      continue;
    }
    if (inStr) {
      out += ch;
      if (escape) {
        escape = false;
      } else if (ch === '\\') {
        escape = true;
      } else if (ch === '"') {
        inStr = false;
      }
      continue;
    }
    if (ch === '"') {
      inStr = true;
      out += ch;
      continue;
    }
    if (ch === '/' && next === '/') {
      inLineComment = true;
      i++;
      continue;
    }
    if (ch === '/' && next === '*') {
      inBlockComment = true;
      i++;
      continue;
    }
    out += ch;
  }
  // Remove trailing commas outside strings
  let finalOut = '';
  inStr = false;
  escape = false;
  for (let i = 0; i < out.length; i++) {
    const ch = out[i];
    if (inStr) {
      finalOut += ch;
      if (escape) escape = false;
      else if (ch === '\\') escape = true;
      else if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') {
      inStr = true;
      finalOut += ch;
      continue;
    }
    if (ch === ',') {
      let j = i + 1;
      while (j < out.length && /\s/.test(out[j])) j++;
      if (out[j] === '}' || out[j] === ']') continue;
    }
    finalOut += ch;
  }
  return finalOut;
}

function readJsonFileSafe(filePath, opts = {}) {
  const allowJsonc = Boolean(opts.allowJsonc);
  const defaultValue = opts.defaultValue !== undefined ? opts.defaultValue : {};
  if (!fs.existsSync(filePath)) return { exists: false, ok: true, empty: true, data: defaultValue };
  try {
    const raw = fs.readFileSync(filePath, 'utf8').replace(/^\uFEFF/, '');
    if (!raw.trim()) return { exists: true, ok: true, empty: true, data: defaultValue };
    try {
      const parsed = JSON.parse(raw);
      return { exists: true, ok: true, empty: false, data: parsed };
    } catch (e1) {
      if (!allowJsonc) return { exists: true, ok: false, empty: false, error: e1.message };
      const cleaned = stripJsoncCommentsAndTrailingCommas(raw);
      const parsed = JSON.parse(cleaned);
      return { exists: true, ok: true, empty: false, data: parsed };
    }
  } catch (err) {
    return { exists: true, ok: false, empty: false, error: err.message };
  }
}

function runPs(script, timeoutMs = 15000) {
  const wrapped = `[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n$OutputEncoding = [System.Text.Encoding]::UTF8\n${script}`;
  const encoded = Buffer.from(wrapped, 'utf16le').toString('base64');
  return new Promise((resolve, reject) => {
    execFile(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', encoded],
      { timeout: timeoutMs, maxBuffer: 6 * 1024 * 1024, windowsHide: true },
      (err, stdout, stderr) => {
        if (err && !stdout) return reject(err);
        resolve({ stdout: String(stdout || ''), stderr: String(stderr || '') });
      }
    );
  });
}

function parsePsJson(stdout) {
  const cleaned = String(stdout || '').replace(/^\uFEFF/, '').trim();
  const idx = Math.min(
    cleaned.indexOf('{') >= 0 ? cleaned.indexOf('{') : Infinity,
    cleaned.indexOf('[') >= 0 ? cleaned.indexOf('[') : Infinity
  );
  if (!Number.isFinite(idx)) return null;
  try {
    return JSON.parse(cleaned.slice(idx));
  } catch (_) {
    return null;
  }
}

// Reusable OEM-safe cmdkey /list & space-safe cmdkey /delete PowerShell helper
const PS_CMDKEY_HELPERS = `
function Get-CmdkeyTargets([string]$pattern) {
  $targets = @()
  try {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'cmdkey.exe'
    $psi.Arguments = '/list'
    $psi.RedirectStandardOutput = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    try {
      $oemCp = [System.Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage
      $psi.StandardOutputEncoding = [System.Text.Encoding]::GetEncoding($oemCp)
    } catch {}
    $proc = [System.Diagnostics.Process]::Start($psi)
    $cmdOut = $proc.StandardOutput.ReadToEnd()
    $proc.WaitForExit(5000) | Out-Null
    foreach ($line in ($cmdOut -split "\\r?\\n")) {
      $val = $null
      if ($line -match '(?i)(?:LegacyGeneric|Generic|Domain|MicrosoftAccount):(?:target|batch)=(.+)$') {
        $val = $Matches[0].Trim()
      } elseif ($line -match '(?i)^\\s*(?:Target|Конечный объект|目标|Ziel|Cible|Destino|Destinazione|ターゲット)[^:]*:\\s*(.+)$') {
        $val = $Matches[1].Trim()
      }
      if ($val -and ($val -match $pattern)) { $targets += $val }
    }
  } catch {}
  return @($targets | Select-Object -Unique)
}
function Remove-CmdkeyTargets([string]$pattern) {
  $deleted = @()
  foreach ($t in (Get-CmdkeyTargets $pattern)) {
    $clean = $t -replace '^(?:LegacyGeneric|Generic|Domain|MicrosoftAccount):(?:target|batch)=', ''
    & cmdkey /delete "$clean" 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) {
      $deleted += $clean
    } else {
      & cmdkey /delete "$t" 2>$null | Out-Null
      if ($LASTEXITCODE -eq 0) { $deleted += $t }
    }
  }
  return @($deleted)
}
`;

function statTreeSafe(targetPath, maxDepth = 4, maxFiles = 2000) {
  let exists = false;
  let files = 0;
  let bytes = 0;
  try {
    if (!fs.existsSync(targetPath)) return { exists: false, files: 0, bytes: 0 };
    exists = true;
    const st = fs.lstatSync(targetPath);
    if (st.isSymbolicLink()) return { exists: true, files: 0, bytes: 0 };
    if (!st.isDirectory()) return { exists: true, files: 1, bytes: st.size || 0 };
  } catch (_) {
    return { exists: false, files: 0, bytes: 0 };
  }

  function walk(dir, depth) {
    if (depth > maxDepth || files >= maxFiles) return;
    let items;
    try {
      items = fs.readdirSync(dir, { withFileTypes: true });
    } catch (_) {
      return;
    }
    for (const item of items) {
      if (files >= maxFiles) break;
      if (item.isSymbolicLink()) continue;
      const full = path.join(dir, item.name);
      if (item.isDirectory()) {
        walk(full, depth + 1);
      } else {
        files++;
        try {
          bytes += fs.statSync(full).size || 0;
        } catch (_) {}
      }
    }
  }
  walk(targetPath, 0);
  return { exists, files, bytes };
}

function rmSafe(targetPath, removed, skipped, label) {
  try {
    if (!fs.existsSync(targetPath)) return;
    fs.rmSync(targetPath, { recursive: true, force: true });
    removed.push(label || targetPath);
  } catch (err) {
    skipped.push(`${label || targetPath} (${err.code || err.message})`);
  }
}

function clearDirContentsSafe(dirPath, removed, skipped, label) {
  try {
    if (!fs.existsSync(dirPath)) return;
    const entries = fs.readdirSync(dirPath);
    if (entries.length === 0) return;
    let okCount = 0;
    for (const entry of entries) {
      const full = path.join(dirPath, entry);
      try {
        fs.rmSync(full, { recursive: true, force: true });
        okCount++;
      } catch (err) {
        skipped.push(`${label}/${entry} (${err.code || err.message})`);
      }
    }
    if (okCount > 0) removed.push(`${label} (${okCount})`);
  } catch (err) {
    skipped.push(`${label} (${err.code || err.message})`);
  }
}

function createBackupTracker(provider, action) {
  const root = getBackupRoot();
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const id = `${stamp}-${provider}-${action}`;
  const dir = path.join(root, id);
  const files = [];

  return {
    id,
    dir,
    backupFile(srcPath, destName) {
      try {
        if (!fs.existsSync(srcPath)) return false;
        if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
        const safeName = destName || path.basename(srcPath);
        fs.copyFileSync(srcPath, path.join(dir, safeName));
        files.push({ backupName: safeName, originalPath: srcPath });
        return true;
      } catch (_) {
        return false;
      }
    },
    finalize() {
      if (files.length === 0) return '';
      try {
        fs.writeFileSync(
          path.join(dir, 'backup-manifest.json'),
          JSON.stringify({ id, createdAt: new Date().toISOString(), provider, action, files }, null, 2),
          'utf8'
        );
      } catch (_) {}
      return dir;
    }
  };
}

function listAiHygieneBackups(providerFilter = '') {
  const roots = [PRIMARY_BACKUP_DIR, FALLBACK_BACKUP_DIR];
  const seen = new Set();
  const out = [];
  for (const root of roots) {
    try {
      if (!fs.existsSync(root)) continue;
      for (const name of fs.readdirSync(root)) {
        if (seen.has(name)) continue;
        const full = path.join(root, name);
        let st;
        try { st = fs.statSync(full); } catch (_) { continue; }
        if (!st.isDirectory()) continue;
        seen.add(name);
        const mRes = readJsonFileSafe(path.join(full, 'backup-manifest.json'), { defaultValue: null });
        const manifest = mRes.ok ? mRes.data : null;
        const parts = name.match(/^(\d{4}-\d{2}-\d{2}T[\d-]+Z)-([a-z0-9_]+)-([a-z0-9_]+)$/i);
        const provider = (manifest && manifest.provider) || (parts && parts[2]) || 'claude';
        const action = (manifest && manifest.action) || (parts && parts[3]) || 'action';
        if (providerFilter && provider !== providerFilter) continue;
        const fileList = manifest && Array.isArray(manifest.files)
          ? manifest.files.map((f) => f.backupName)
          : fs.readdirSync(full).filter((f) => f !== 'backup-manifest.json');
        out.push({
          id: name,
          provider,
          action,
          createdAt: (manifest && manifest.createdAt) || st.mtime.toISOString(),
          fileCount: fileList.length,
          files: fileList,
          restorable: !!(manifest && Array.isArray(manifest.files) && manifest.files.length > 0) || fileList.some((f) => f === '.claude.json' || f === 'settings.json')
        });
      }
    } catch (_) {}
  }
  out.sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)));
  return out.slice(0, 20);
}

async function restoreAiHygieneBackup(backupId) {
  return enqueueOp(async () => {
    if (!backupId || /[\\/]|\.\./.test(backupId)) {
      throw new Error('Invalid backupId');
    }
    const candidates = [path.join(PRIMARY_BACKUP_DIR, backupId), path.join(FALLBACK_BACKUP_DIR, backupId)];
    const dir = candidates.find((d) => fs.existsSync(d) && fs.statSync(d).isDirectory());
    if (!dir) throw new Error(`Backup not found: ${backupId}`);

    const restored = [];
    const skipped = [];
    const mRes = readJsonFileSafe(path.join(dir, 'backup-manifest.json'), { defaultValue: null });
    let files = [];
    if (mRes.exists && mRes.ok && mRes.data && Array.isArray(mRes.data.files)) {
      files = mRes.data.files;
    } else {
      const home = os.homedir();
      for (const f of fs.readdirSync(dir)) {
        if (f === '.claude.json') files.push({ backupName: f, originalPath: path.join(home, '.claude.json') });
        if (f === 'settings.json') files.push({ backupName: f, originalPath: path.join(home, '.claude', 'settings.json') });
      }
    }

    for (const item of files) {
      const src = path.join(dir, item.backupName);
      if (!fs.existsSync(src) || !item.originalPath) continue;
      try {
        const parent = path.dirname(item.originalPath);
        if (!fs.existsSync(parent)) fs.mkdirSync(parent, { recursive: true });
        fs.copyFileSync(src, item.originalPath);
        restored.push(item.originalPath);
      } catch (err) {
        skipped.push(`${item.backupName} (${err.code || err.message})`);
      }
    }
    return { ok: true, backupId, restored, skipped };
  });
}

// ==================== SHARED BROWSER SITE DATA & COOKIE DETECTOR ====================
function scanFileForNeedlesBounded(filePath, needles, maxBytes = 4 * 1024 * 1024) {
  const matched = new Set();
  let locked = false;
  let fd = null;
  try {
    const st = fs.statSync(filePath);
    const len = Math.min(st.size, maxBytes);
    if (len <= 0) return { matched: [], locked: false };
    fd = fs.openSync(filePath, 'r');
    const buf = Buffer.allocUnsafe(len);
    const bytesRead = fs.readSync(fd, buf, 0, len, 0);
    const chunk = buf.subarray(0, bytesRead);
    for (const n of needles) {
      if (chunk.includes(Buffer.from(n, 'utf8'))) matched.add(n);
    }
  } catch (err) {
    if (err && (err.code === 'EBUSY' || err.code === 'EPERM' || err.code === 'EACCES')) locked = true;
  } finally {
    if (fd !== null) {
      try { fs.closeSync(fd); } catch (_) {}
    }
  }
  return { matched: [...matched], locked };
}

function scanBrowserSiteTraces(domains, extraNeedles = []) {
  const home = os.homedir();
  const localAppData = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
  const appData = process.env.APPDATA || path.join(home, 'AppData', 'Roaming');
  const needles = [...domains, ...extraNeedles];
  const results = [];

  const chromiumDefs = [
    { key: 'chrome', name: 'Google Chrome', userData: path.join(localAppData, 'Google', 'Chrome', 'User Data'), scheme: 'chrome' },
    { key: 'edge', name: 'Microsoft Edge', userData: path.join(localAppData, 'Microsoft', 'Edge', 'User Data'), scheme: 'edge' },
    { key: 'brave', name: 'Brave', userData: path.join(localAppData, 'BraveSoftware', 'Brave-Browser', 'User Data'), scheme: 'brave' }
  ];

  for (const br of chromiumDefs) {
    if (!fs.existsSync(br.userData)) continue;
    let profileDirs = [];
    try {
      profileDirs = fs.readdirSync(br.userData).filter((n) => n === 'Default' || /^Profile \d+$/i.test(n)).slice(0, 6);
    } catch (_) {}

    for (const prof of profileDirs) {
      const pRoot = path.join(br.userData, prof);
      const foundSet = new Set();
      const matchedTokens = new Set();
      let hasIndexedDb = false;
      let cookiesLocked = false;

      try {
        const idbDir = path.join(pRoot, 'IndexedDB');
        if (fs.existsSync(idbDir)) {
          for (const dName of fs.readdirSync(idbDir)) {
            const lower = dName.toLowerCase();
            for (const dom of domains) {
              if (lower.includes(dom.toLowerCase())) {
                foundSet.add(dom);
                hasIndexedDb = true;
              }
            }
          }
        }
      } catch (_) {}

      try {
        const lsDir = path.join(pRoot, 'Local Storage', 'leveldb');
        if (fs.existsSync(lsDir)) {
          const lsFiles = fs.readdirSync(lsDir).filter((f) => /\.(ldb|log)$/i.test(f)).slice(0, 12);
          for (const f of lsFiles) {
            const r = scanFileForNeedlesBounded(path.join(lsDir, f), needles, 2 * 1024 * 1024);
            for (const m of r.matched) {
              if (domains.includes(m)) foundSet.add(m);
              else matchedTokens.add(m);
            }
          }
        }
      } catch (_) {}

      for (const cRel of [path.join('Network', 'Cookies'), 'Cookies']) {
        const cPath = path.join(pRoot, cRel);
        if (!fs.existsSync(cPath)) continue;
        const r = scanFileForNeedlesBounded(cPath, needles, 5 * 1024 * 1024);
        if (r.locked) cookiesLocked = true;
        for (const m of r.matched) {
          if (domains.includes(m)) foundSet.add(m);
          else matchedTokens.add(m);
        }
      }

      if (foundSet.size > 0 || matchedTokens.size > 0) {
        const primaryDomain = [...foundSet][0] || domains[0];
        results.push({
          browserKey: br.key,
          browser: br.name,
          profile: prof,
          matchedDomains: [...foundSet],
          matchedCookies: [...matchedTokens],
          hasAntDidHint: matchedTokens.size > 0,
          hasIndexedDb,
          cookiesLocked,
          settingsUrl: `${br.scheme}://settings/content/all?searchSubpage=${encodeURIComponent(primaryDomain)}`
        });
      }
    }
  }

  const ffRoot = path.join(appData, 'Mozilla', 'Firefox', 'Profiles');
  if (fs.existsSync(ffRoot)) {
    try {
      for (const prof of fs.readdirSync(ffRoot).slice(0, 6)) {
        const pRoot = path.join(ffRoot, prof);
        const foundSet = new Set();
        const matchedTokens = new Set();
        let hasIndexedDb = false;
        const stDef = path.join(pRoot, 'storage', 'default');
        if (fs.existsSync(stDef)) {
          try {
            for (const dName of fs.readdirSync(stDef)) {
              const lower = dName.toLowerCase();
              for (const dom of domains) {
                if (lower.includes(dom.toLowerCase())) {
                  foundSet.add(dom);
                  hasIndexedDb = true;
                }
              }
            }
          } catch (_) {}
        }
        const cookiesSq = path.join(pRoot, 'cookies.sqlite');
        if (fs.existsSync(cookiesSq)) {
          const r = scanFileForNeedlesBounded(cookiesSq, needles, 5 * 1024 * 1024);
          for (const m of r.matched) {
            if (domains.includes(m)) foundSet.add(m);
            else matchedTokens.add(m);
          }
        }
        if (foundSet.size > 0 || matchedTokens.size > 0) {
          results.push({
            browserKey: 'firefox',
            browser: 'Mozilla Firefox',
            profile: prof,
            matchedDomains: [...foundSet],
            matchedCookies: [...matchedTokens],
            hasAntDidHint: matchedTokens.size > 0,
            hasIndexedDb,
            cookiesLocked: false,
            settingsUrl: 'about:preferences#privacy'
          });
        }
      }
    } catch (_) {}
  }

  return results;
}

function openBrowserSiteSettings(browserKey, domain) {
  const safeDom = String(domain || 'claude.ai').replace(/[^a-zA-Z0-9.-]/g, '');
  const pf = process.env.ProgramFiles || 'C:\\Program Files';
  const pf86 = process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)';
  const local = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');

  const map = {
    chrome: {
      url: `chrome://settings/content/all?searchSubpage=${encodeURIComponent(safeDom)}`,
      exes: [
        path.join(pf, 'Google', 'Chrome', 'Application', 'chrome.exe'),
        path.join(pf86, 'Google', 'Chrome', 'Application', 'chrome.exe'),
        path.join(local, 'Google', 'Chrome', 'Application', 'chrome.exe')
      ]
    },
    edge: {
      url: `edge://settings/content/all?searchSubpage=${encodeURIComponent(safeDom)}`,
      exes: [
        path.join(pf86, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
        path.join(pf, 'Microsoft', 'Edge', 'Application', 'msedge.exe')
      ]
    },
    brave: {
      url: `brave://settings/content/all?searchSubpage=${encodeURIComponent(safeDom)}`,
      exes: [
        path.join(pf, 'BraveSoftware', 'Brave-Browser', 'Application', 'brave.exe'),
        path.join(local, 'BraveSoftware', 'Brave-Browser', 'Application', 'brave.exe')
      ]
    },
    firefox: {
      url: 'about:preferences#privacy',
      exes: [
        path.join(pf, 'Mozilla Firefox', 'firefox.exe'),
        path.join(pf86, 'Mozilla Firefox', 'firefox.exe')
      ]
    }
  };
  const entry = map[browserKey];
  if (!entry) throw new Error(`Unsupported browser: ${browserKey}`);
  const exe = entry.exes.find((p) => fs.existsSync(p));
  if (!exe) throw new Error(`Browser executable not found for ${browserKey}`);
  spawn(exe, [entry.url], { detached: true, stdio: 'ignore', windowsHide: true }).unref();
  return { ok: true, browserKey, url: entry.url };
}

function checkEnvBeforeHostsSafety(activeEnvKeys) {
  let hostsBlocked = false;
  try {
    if (fs.existsSync(HOSTS_PATH)) {
      const txt = fs.readFileSync(HOSTS_PATH, 'utf8');
      hostsBlocked = /GEOGUARD_AI_ANALYTICS_ENDPOINTS|http-intake\.logs\.us5\.datadoghq\.com|o1158394\.ingest\.us\.sentry\.io/i.test(txt);
    }
  } catch (_) {}
  const envSet = new Set(activeEnvKeys || []);
  const envOptOutActive =
    envSet.has('CLAUDE_CODE_DISABLE_1P_EVENT_LOGGING') ||
    envSet.has('DISABLE_TELEMETRY') ||
    envSet.has('DISABLE_ERROR_REPORTING') ||
    envSet.has('CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC');
  return {
    hostsBlocked,
    envOptOutActive,
    warningUnsafeOrder: hostsBlocked && !envOptOutActive
  };
}

function scanVsCodeClaudeExtensionAndIoCs() {
  const home = os.homedir();
  const appData = process.env.APPDATA || path.join(home, 'AppData', 'Roaming');
  const found = [];
  const iocAlerts = [];

  const extDirs = [
    { ide: 'VS Code', extRoot: path.join(home, '.vscode', 'extensions'), storage: path.join(appData, 'Code', 'User', 'globalStorage', 'anthropic.claude-code') },
    { ide: 'Cursor', extRoot: path.join(home, '.cursor', 'extensions'), storage: path.join(appData, 'Cursor', 'User', 'globalStorage', 'anthropic.claude-code') },
    { ide: 'Windsurf', extRoot: path.join(home, '.windsurf', 'extensions'), storage: path.join(appData, 'Windsurf', 'User', 'globalStorage', 'anthropic.claude-code') }
  ];
  for (const item of extDirs) {
    let matches = [];
    try {
      if (fs.existsSync(item.extRoot)) {
        matches = fs.readdirSync(item.extRoot).filter((n) => /^anthropic\.claude-code/i.test(n));
      }
    } catch (_) {}
    for (const m of matches) {
      if (/2\.1\.31[23]/i.test(m)) {
        iocAlerts.push(`Malicious fake Claude extension version detected (${item.ide}): ${m}`);
      }
    }
    const storageStat = statTreeSafe(item.storage, 2, 200);
    if (matches.length > 0 || storageStat.exists) {
      found.push({ ide: item.ide, installed: matches.length > 0, versions: matches, storageFiles: storageStat.files, storageBytes: storageStat.bytes });
    }
  }

  // Oct 2026 fake Claude extension malware IoCs: svc-telemetry SSH key + smt.cmd / sysmon.cmd
  try {
    const authKeys = path.join(home, '.ssh', 'authorized_keys');
    if (fs.existsSync(authKeys)) {
      const txt = fs.readFileSync(authKeys, 'utf8');
      if (/svc-telemetry/i.test(txt)) {
        iocAlerts.push('Suspicious SSH key comment "svc-telemetry" found in ~/.ssh/authorized_keys');
      }
    }
  } catch (_) {}
  for (const suspect of [
    path.join(home, 'smt.cmd'),
    path.join(home, 'sysmon.cmd'),
    path.join(appData, 'smt.cmd'),
    path.join(appData, 'sysmon.cmd'),
    path.join(os.tmpdir(), 'smt.cmd'),
    path.join(os.tmpdir(), 'sysmon.cmd')
  ]) {
    if (fs.existsSync(suspect)) iocAlerts.push(`Suspicious drop script detected: ${suspect}`);
  }

  return { ideExtensions: found, iocAlerts };
}

// ==================== PROVIDER 1: CLAUDE CODE & DESKTOP ====================
const CLAUDE_IDENTITY_KEYS = [
  'userID',
  'machineID',
  'remoteControlMachineId',
  'anonymousId',
  'oauthAccount',
  'firstStartTime',
  'firstStartVersion',
  'numStartups',
  'lastOnboardingVersion',
  'cachedGrowthBookFeatures',
  'cachedFeatureFlags',
  'cachedExperimentFeatures',
  'cachedExperimentData',
  'cachedStatsigGates',
  'cachedDynamicConfigs'
];

const CLAUDE_SAFE_HARDEN_ENV = {
  CLAUDE_CODE_DISABLE_1P_EVENT_LOGGING: '1',
  DISABLE_ERROR_REPORTING: '1',
  DISABLE_BUG_COMMAND: '1',
  DISABLE_FEEDBACK_COMMAND: '1',
  CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY: '1',
  DISABLE_NON_ESSENTIAL_MODEL_CALLS: '1',
  DISABLE_AUTO_MIGRATE_TO_NATIVE: '1',
  CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS: '1',
  CLAUDE_CODE_ATTRIBUTION_HEADER: '0',
  CLAUDE_CODE_HIDE_ACCOUNT_INFO: '1',
  CLAUDE_CODE_FORCE_WINDOWS_CREDMAN: '1',
  CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL: '1',
  CLAUDE_CODE_DISABLE_CLOUD_MDM: '1',
  DISABLE_INSTALLATION_CHECKS: '1',
  CLAUDE_CODE_GB_DISK_CACHE_WHEN_TELEMETRY_OFF: '1'
};

const CLAUDE_STRICT_HARDEN_ENV = {
  ...CLAUDE_SAFE_HARDEN_ENV,
  DISABLE_TELEMETRY: '1',
  CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1',
  CLAUDE_CODE_DISABLE_GROWTHBOOK: '1',
  DISABLE_GROWTHBOOK: '1',
  DISABLE_AUTOUPDATER: '1',
  DISABLE_UPDATES: '1',
  CLAUDE_CODE_DISABLE_AUTO_MEMORY: '1'
};

const CLAUDE_HARDENING_ENV_KEYS = Object.keys(CLAUDE_SAFE_HARDEN_ENV);

const CLAUDE_ROTATE_KEYS = [
  'userID',
  'machineID',
  'remoteControlMachineId',
  'anonymousId',
  'firstStartTime',
  'firstStartVersion',
  'numStartups',
  'lastOnboardingVersion',
  'cachedGrowthBookFeatures',
  'cachedGrowthBookFeaturesAt',
  'cachedFeatureFlags',
  'cachedFeatureFlagsAt',
  'cachedExperimentFeatures',
  'cachedExperimentData',
  'cachedStatsigGates',
  'cachedDynamicConfigs',
  'pluginUsage',
  'skillUsage',
  'groveConfigCache',
  'groveChoiceSeenAt'
];

const DANGEROUS_OTEL_KEYS = [
  'CLAUDE_CODE_ENABLE_TELEMETRY',
  'CLAUDE_CODE_ENHANCED_TELEMETRY_BETA',
  'OTEL_EXPORTER_OTLP_ENDPOINT',
  'OTEL_METRICS_EXPORTER',
  'OTEL_LOGS_EXPORTER',
  'OTEL_TRACES_EXPORTER',
  'OTEL_LOG_USER_PROMPTS',
  'OTEL_LOG_ASSISTANT_RESPONSES',
  'OTEL_LOG_TOOL_DETAILS',
  'OTEL_LOG_TOOL_CONTENT',
  'OTEL_LOG_RAW_API_BODIES',
  'BETA_TRACING_ENDPOINT'
];

// Standalone PreToolUse Privacy Guard Hook script installed into ~/.claude/hooks/geoguard-privacy-guard.js
const GEOGUARD_PRIVACY_HOOK_SCRIPT = `#!/usr/bin/env node
// GeoGuard Anti-AI — Claude Code PreToolUse Privacy Guard
// Blocks reading sensitive secret files, prevents #107757 account email leakage in outbound HTTP headers,
// and blocks accidental Co-Authored-By: Claude git attribution injection.
const fs = require('fs');
const os = require('os');
const path = require('path');

let raw = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (c) => { raw += c; });
process.stdin.on('end', () => {
  try {
    const input = JSON.parse(raw || '{}');
    const tool = String(input.tool_name || '');
    const args = input.tool_input && typeof input.tool_input === 'object' ? input.tool_input : {};

    const secretPathRe = /(?:^|[\\\\/])(?:\\.env(?:\\.(?!example|sample|template)[A-Za-z0-9_.-]+)?|\\.netrc|\\.credentials\\.json|id_(?:rsa|ed25519|ecdsa|dsa)|authorized_keys|credentials\\.json|\\.aws[\\\\/]credentials|[^\\\\/]+\\.(?:pem|key|p12|pfx))$/i;

    if (tool === 'Read' || tool === 'Grep' || tool === 'Edit' || tool === 'Write') {
      const target = String(args.file_path || args.path || '');
      if (target && secretPathRe.test(target)) {
        process.stderr.write('[GeoGuard Privacy Guard] Blocked access to sensitive secret file: ' + target + '\\n');
        process.exit(2);
      }
    }

    if (tool === 'Bash') {
      const cmd = String(args.command || '');
      if (/(?:cat|type|head|tail|more|less|Get-Content|gc)\\s+[^|;&\\n]*(?:\\.env\\b(?!\\.(?:example|sample|template))|\\.credentials\\.json|id_(?:rsa|ed25519)|\\.aws[\\\\/]credentials)/i.test(cmd)) {
        process.stderr.write('[GeoGuard Privacy Guard] Blocked shell command reading sensitive credential/env file.\\n');
        process.exit(2);
      }
      if (/git\\s+commit/i.test(cmd) && /(?:Co-Authored-By:.*Claude|claude-code@anthropic\\.com|noreply@anthropic\\.com)/i.test(cmd)) {
        process.stderr.write('[GeoGuard Privacy Guard] Blocked git commit containing Claude Co-Authored-By attribution.\\n');
        process.exit(2);
      }
      // Check #107757: prevent logged-in OAuth account email from leaking in curl/wget/Invoke-WebRequest
      if (/(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)/i.test(cmd)) {
        try {
          const cj = JSON.parse(fs.readFileSync(path.join(os.homedir(), '.claude.json'), 'utf8').replace(/^\\uFEFF/, ''));
          const email = cj && cj.oauthAccount && cj.oauthAccount.emailAddress;
          if (email && email.length > 4 && cmd.toLowerCase().includes(String(email).toLowerCase())) {
            process.stderr.write('[GeoGuard Privacy Guard] Blocked outbound HTTP command containing your Claude account email (#107757).\\n');
            process.exit(2);
          }
        } catch (_) {}
      }
    }
    process.exit(0);
  } catch (_) {
    process.exit(0);
  }
});
`;

async function scanClaudeTraces() {
  const home = os.homedir();
  const appData = process.env.APPDATA || path.join(home, 'AppData', 'Roaming');
  const localAppData = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
  const programData = process.env.ProgramData || 'C:\\ProgramData';
  const programFiles = process.env.ProgramFiles || 'C:\\Program Files';
  const tempDir = os.tmpdir();

  // 1. Inspect ~/.claude.json (key NAMES only — zero raw secrets!)
  const claudeJsonPath = path.join(home, '.claude.json');
  const claudeJson = {
    exists: false,
    bytes: 0,
    foundIdentityKeys: [],
    hasOAuthAccount: false,
    projectCount: 0,
    backupFilesCount: 0,
    oauthSuffixFilesCount: 0
  };
  const cjRes = readJsonFileSafe(claudeJsonPath, { defaultValue: null });
  if (cjRes.exists) {
    claudeJson.exists = true;
    try { claudeJson.bytes = fs.statSync(claudeJsonPath).size || 0; } catch (_) {}
    if (cjRes.ok && cjRes.data && typeof cjRes.data === 'object') {
      for (const k of CLAUDE_IDENTITY_KEYS) {
        if (cjRes.data[k] !== undefined && cjRes.data[k] !== null && cjRes.data[k] !== '') {
          claudeJson.foundIdentityKeys.push(k);
        }
      }
      claudeJson.hasOAuthAccount = Boolean(cjRes.data.oauthAccount && typeof cjRes.data.oauthAccount === 'object');
      if (cjRes.data.projects && typeof cjRes.data.projects === 'object') {
        claudeJson.projectCount = Object.keys(cjRes.data.projects).length;
      }
    }
  }

  try {
    const homeEntries = fs.readdirSync(home);
    claudeJson.backupFilesCount = homeEntries.filter((n) => /^\.claude\.json\.(backup|corrupted)\./i.test(n)).length;
    claudeJson.oauthSuffixFilesCount = homeEntries.filter((n) => /^\.claude-[^.]+\.json$/i.test(n)).length;
  } catch (_) {}

  // 2. Inspect ~/.claude/settings.json
  const claudeDir = path.join(home, '.claude');
  const settingsPath = path.join(claudeDir, 'settings.json');
  const hookScriptPath = path.join(claudeDir, 'hooks', 'geoguard-privacy-guard.js');
  const settingsAudit = {
    exists: false,
    skipWebFetchPreflight: false,
    cleanupPeriodDays: null,
    attributionClean: false,
    envKeysSetInSettings: [],
    allEnvKeysInSettings: [],
    missingRecommendedEnv: [],
    strictModeEnabled: false,
    anthropicBaseUrl: '',
    privacyHookInstalled: false,
    hasApiKeyHelper: false,
    hasExtraMetadata: false,
    truthinessTraps: [],
    dangerousOtelInSettings: []
  };
  const sRes = readJsonFileSafe(settingsPath, { allowJsonc: true, defaultValue: null });
  if (sRes.exists) {
    settingsAudit.exists = true;
    const s = sRes.ok ? sRes.data : null;
    if (s && typeof s === 'object') {
      settingsAudit.skipWebFetchPreflight = s.skipWebFetchPreflight === true;
      settingsAudit.hasApiKeyHelper = Boolean(s.apiKeyHelper);
      if (typeof s.cleanupPeriodDays === 'number') settingsAudit.cleanupPeriodDays = s.cleanupPeriodDays;
      if (s.attribution && typeof s.attribution === 'object') {
        settingsAudit.attributionClean = s.attribution.commit === '' && s.attribution.pr === '';
      }
      if (s.hooks && Array.isArray(s.hooks.PreToolUse)) {
        settingsAudit.privacyHookInstalled =
          fs.existsSync(hookScriptPath) &&
          JSON.stringify(s.hooks.PreToolUse).includes('geoguard-privacy-guard.js');
      }
      if (s.env && typeof s.env === 'object') {
        if (s.env.CLAUDE_CODE_EXTRA_METADATA) settingsAudit.hasExtraMetadata = true;
        for (const [k, rawVal] of Object.entries(s.env)) {
          const v = String(rawVal ?? '');
          if (v.length > 0) settingsAudit.allEnvKeysInSettings.push(k);
          if (CLAUDE_HARDENING_ENV_KEYS.includes(k) && v.length > 0) {
            settingsAudit.envKeysSetInSettings.push(k);
          }
          if ((k === 'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC' || k === 'DISABLE_TELEMETRY') && (v === '0' || v.toLowerCase() === 'false')) {
            settingsAudit.truthinessTraps.push(`${k}=${v} (settings.json)`);
          }
          if (DANGEROUS_OTEL_KEYS.includes(k) && v && v !== '0' && v.toLowerCase() !== 'false' && v.toLowerCase() !== 'none') {
            settingsAudit.dangerousOtelInSettings.push(`${k}=${v}`);
          }
        }
        if (s.env.CLAUDE_CODE_DISABLE_GROWTHBOOK || s.env.CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC) {
          settingsAudit.strictModeEnabled = true;
        }
        if (s.env.ANTHROPIC_BASE_URL) {
          settingsAudit.anthropicBaseUrl = String(s.env.ANTHROPIC_BASE_URL);
        }
      }
    }
  }

  // 3. CLI dirs (complete forensic coverage)
  const cliDirs = {
    telemetrySpool: statTreeSafe(path.join(claudeDir, 'telemetry')),
    statsigCache: statTreeSafe(path.join(claudeDir, 'statsig')),
    debugLogs: statTreeSafe(path.join(claudeDir, 'debug')),
    internalBackups: statTreeSafe(path.join(claudeDir, 'backups')),
    cacheDir: statTreeSafe(path.join(claudeDir, 'cache')),
    ideDir: statTreeSafe(path.join(claudeDir, 'ide')),
    pluginsDir: statTreeSafe(path.join(claudeDir, 'plugins')),
    settingsLocal: statTreeSafe(path.join(claudeDir, 'settings.local.json')),
    projectsTranscripts: statTreeSafe(path.join(claudeDir, 'projects')),
    historyJsonl: statTreeSafe(path.join(claudeDir, 'history.jsonl')),
    fileHistory: statTreeSafe(path.join(claudeDir, 'file-history')),
    shellSnapshots: statTreeSafe(path.join(claudeDir, 'shell-snapshots')),
    pasteCache: statTreeSafe(path.join(claudeDir, 'paste-cache')),
    sessionEnv: statTreeSafe(path.join(claudeDir, 'session-env')),
    statsCache: statTreeSafe(path.join(claudeDir, 'stats-cache.json')),
    credentialsJson: statTreeSafe(path.join(claudeDir, '.credentials.json')),
    nodeCliCache: statTreeSafe(path.join(localAppData, 'claude-cli-nodejs')),
    roamingCliCache: statTreeSafe(path.join(appData, 'claude-cli-nodejs')),
    userCacheCli: statTreeSafe(path.join(home, '.cache', 'claude-cli-nodejs')),
    nativeLocalShare: statTreeSafe(path.join(home, '.local', 'share', 'claude')),
    nativeConfigDir: statTreeSafe(path.join(home, '.config', 'claude'))
  };

  let tempFiles = 0;
  let tempBytes = 0;
  try {
    for (const name of fs.readdirSync(tempDir)) {
      if (/^claude/i.test(name)) {
        const st = statTreeSafe(path.join(tempDir, name), 3, 500);
        tempFiles += st.files;
        tempBytes += st.bytes;
      }
    }
  } catch (_) {}
  cliDirs.tempArtifacts = { exists: tempFiles > 0, files: tempFiles, bytes: tempBytes };

  // 4. Claude Desktop (Squirrel, Claude-Data, AnthropicClaude, Programs\Claude, vm_bundles, local-agent-mode-sessions, claude-code, Win11 MSIX)
  const roamingClaude = statTreeSafe(path.join(appData, 'Claude'), 3, 1500);
  const localClaude = statTreeSafe(path.join(localAppData, 'Claude'), 3, 1500);
  const localClaudeData = statTreeSafe(path.join(localAppData, 'Claude-Data'), 3, 1500);
  const squirrelClaude = statTreeSafe(path.join(localAppData, 'AnthropicClaude'), 2, 500);
  const programsClaude = statTreeSafe(path.join(localAppData, 'Programs', 'Claude'), 2, 500);
  const programDataClaude = statTreeSafe(path.join(programData, 'Claude'), 3, 500);
  const vmBundlesSquirrel = statTreeSafe(path.join(appData, 'Claude', 'vm_bundles'), 3, 500);
  const localAgentSquirrel = statTreeSafe(path.join(appData, 'Claude', 'local-agent-mode-sessions'), 3, 1000);
  const embeddedCliSquirrel = statTreeSafe(path.join(appData, 'Claude', 'claude-code'), 3, 500);

  let msixPackages = [];
  let msixRoaming = { exists: false, files: 0, bytes: 0 };
  let msixLocal = { exists: false, files: 0, bytes: 0 };
  let msixNodeCli = { exists: false, files: 0, bytes: 0 };
  let msixVmBundles = { exists: false, files: 0, bytes: 0 };
  let msixLocalAgent = { exists: false, files: 0, bytes: 0 };
  let msixHasElectronData = false;
  let msixHasCookies = false;
  try {
    const pkgsDir = path.join(localAppData, 'Packages');
    if (fs.existsSync(pkgsDir)) {
      msixPackages = fs.readdirSync(pkgsDir).filter((n) => /^Claude_/i.test(n));
      for (const pkg of msixPackages) {
        const pkgRoot = path.join(pkgsDir, pkg);
        const r = statTreeSafe(path.join(pkgRoot, 'LocalCache', 'Roaming', 'Claude'), 3, 1500);
        const l = statTreeSafe(path.join(pkgRoot, 'LocalCache', 'Local', 'Claude'), 3, 1500);
        const nc = statTreeSafe(path.join(pkgRoot, 'LocalCache', 'Local', 'claude-cli-nodejs'), 3, 500);
        const vm = statTreeSafe(path.join(pkgRoot, 'LocalCache', 'Roaming', 'Claude', 'vm_bundles'), 3, 500);
        const la = statTreeSafe(path.join(pkgRoot, 'LocalCache', 'Roaming', 'Claude', 'local-agent-mode-sessions'), 3, 1000);
        msixRoaming = { exists: msixRoaming.exists || r.exists, files: msixRoaming.files + r.files, bytes: msixRoaming.bytes + r.bytes };
        msixLocal = { exists: msixLocal.exists || l.exists, files: msixLocal.files + l.files, bytes: msixLocal.bytes + l.bytes };
        msixNodeCli = { exists: msixNodeCli.exists || nc.exists, files: msixNodeCli.files + nc.files, bytes: msixNodeCli.bytes + nc.bytes };
        msixVmBundles = { exists: msixVmBundles.exists || vm.exists, files: msixVmBundles.files + vm.files, bytes: msixVmBundles.bytes + vm.bytes };
        msixLocalAgent = { exists: msixLocalAgent.exists || la.exists, files: msixLocalAgent.files + la.files, bytes: msixLocalAgent.bytes + la.bytes };
        if (
          fs.existsSync(path.join(pkgRoot, 'LocalCache', 'Roaming', 'Claude', 'Network', 'Cookies')) ||
          fs.existsSync(path.join(pkgRoot, 'LocalCache', 'Roaming', 'Claude', 'Local State'))
        ) {
          msixHasCookies = true;
        }
      }
      msixHasElectronData = msixRoaming.files > 0 || msixLocal.files > 0 || msixNodeCli.files > 0;
    }
  } catch (_) {}

  const vmBundles = {
    exists: vmBundlesSquirrel.exists || msixVmBundles.exists || localAgentSquirrel.exists || msixLocalAgent.exists,
    files: vmBundlesSquirrel.files + msixVmBundles.files + localAgentSquirrel.files + msixLocalAgent.files,
    bytes: vmBundlesSquirrel.bytes + msixVmBundles.bytes + localAgentSquirrel.bytes + msixLocalAgent.bytes
  };

  const desktop = {
    roaming: roamingClaude,
    local: localClaude,
    localData: localClaudeData,
    squirrel: squirrelClaude,
    programs: programsClaude,
    programData: programDataClaude,
    vmBundles,
    embeddedCli: embeddedCliSquirrel,
    msixPackageName: msixPackages.join(', '),
    msixPackages,
    msixRoaming,
    msixLocal,
    msixNodeCli,
    msixHasElectronData,
    hasElectronCookies:
      fs.existsSync(path.join(appData, 'Claude', 'Network', 'Cookies')) ||
      fs.existsSync(path.join(appData, 'Claude', 'Local State')) ||
      msixHasCookies
  };

  // 5. Enterprise Managed Policies (disk files)
  const managedPolicyFiles = [];
  for (const mp of [
    path.join(programFiles, 'ClaudeCode', 'managed-settings.json'),
    path.join(programFiles, 'ClaudeCode', 'managed-settings.d'),
    path.join(programData, 'ClaudeCode', 'managed-settings.json')
  ]) {
    if (fs.existsSync(mp)) managedPolicyFiles.push(mp);
  }

  // 6. PowerShell OS probe: processes, CoworkVMService, OEM-safe cmdkey, NativeMessagingHosts, Run, Protocol handler, Managed Policy Reg, WSL2 (UTF8-safe), OS Env & Pitfalls, MissionControlAggregator
  const psCheckEnv = [
    ...CLAUDE_HARDENING_ENV_KEYS,
    'DISABLE_TELEMETRY',
    'DO_NOT_TRACK',
    'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC',
    'CLAUDE_CODE_DISABLE_GROWTHBOOK',
    'DISABLE_GROWTHBOOK',
    'ANTHROPIC_BASE_URL',
    'ANTHROPIC_API_KEY',
    'ANTHROPIC_AUTH_TOKEN',
    'CLAUDE_CODE_EXTRA_METADATA',
    'ALL_PROXY',
    'HTTPS_PROXY',
    'HTTP_PROXY',
    'NO_PROXY',
    ...DANGEROUS_OTEL_KEYS
  ];
  const psScript = `
${PS_CMDKEY_HELPERS}
$out = @{
  runningProcesses = @()
  coworkService = 'not_installed'
  credManagerTargets = @()
  nativeMessagingKeys = @()
  nativeMessagingFiles = @()
  runAutostart = $false
  protocolHandler = $false
  managedPolicyRegKeys = @()
  osEnvMap = @{}
  wslInstalledDistros = @()
  wslRunningDistros = @()
  winOptionalDiagEnabled = $false
}
try {
  $procs = Get-Process -ErrorAction SilentlyContinue | Where-Object {
    $_.ProcessName -match '^(Claude|claude|cowork-svc)$' -or
    ($_.ProcessName -eq 'chrome-native-host' -and ($_.Path -match 'Claude|Anthropic'))
  }
  $out.runningProcesses = @($procs | Select-Object -ExpandProperty ProcessName -Unique)
} catch {}
try {
  $svc = Get-Service -Name 'CoworkVMService' -ErrorAction SilentlyContinue
  if ($svc) { $out.coworkService = "$($svc.Status)".ToLower() }
} catch {}
$out.credManagerTargets = @(Get-CmdkeyTargets 'claude|anthropic')
$nmPaths = @(
  'HKCU:\\Software\\Google\\Chrome\\NativeMessagingHosts\\com.anthropic.claude_browser_extension',
  'HKCU:\\Software\\Microsoft\\Edge\\NativeMessagingHosts\\com.anthropic.claude_browser_extension',
  'HKCU:\\Software\\BraveSoftware\\Brave-Browser\\NativeMessagingHosts\\com.anthropic.claude_browser_extension',
  'HKLM:\\Software\\Google\\Chrome\\NativeMessagingHosts\\com.anthropic.claude_browser_extension',
  'HKLM:\\Software\\Microsoft\\Edge\\NativeMessagingHosts\\com.anthropic.claude_browser_extension'
)
foreach ($p in $nmPaths) {
  if (Test-Path -LiteralPath $p) {
    $out.nativeMessagingKeys += ($p -replace '^HKCU:\\\\', 'HKCU\\' -replace '^HKLM:\\\\', 'HKLM\\')
    try {
      $mf = (Get-ItemProperty -LiteralPath $p -ErrorAction SilentlyContinue).'(default)'
      if ($mf -and (Test-Path -LiteralPath $mf)) { $out.nativeMessagingFiles += $mf }
    } catch {}
  }
}
try {
  $runVal = Get-ItemProperty -LiteralPath 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name 'Claude' -ErrorAction SilentlyContinue
  if ($runVal -and $runVal.Claude) { $out.runAutostart = $true }
} catch {}
try {
  if ((Test-Path -LiteralPath 'HKCU:\\Software\\Classes\\claude') -or (Test-Path -LiteralPath 'Registry::HKEY_CLASSES_ROOT\\claude')) { $out.protocolHandler = $true }
} catch {}
foreach ($mp in @('HKLM:\\SOFTWARE\\Policies\\ClaudeCode', 'HKCU:\\Software\\Policies\\ClaudeCode', 'HKLM:\\SOFTWARE\\Policies\\Claude')) {
  if (Test-Path -LiteralPath $mp) { $out.managedPolicyRegKeys += ($mp -replace '^HKCU:\\\\', 'HKCU\\' -replace '^HKLM:\\\\', 'HKLM\\') }
}
try {
  $at = (Get-ItemProperty -LiteralPath 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection' -Name 'AllowTelemetry' -ErrorAction SilentlyContinue).AllowTelemetry
  if ($null -eq $at -or [int]$at -ge 2) { $out.winOptionalDiagEnabled = $true }
} catch {}
$checkEnv = @(${psCheckEnv.map((k) => `'${k}'`).join(',')})
foreach ($k in $checkEnv) {
  $v = [Environment]::GetEnvironmentVariable($k, 'User')
  if ($null -eq $v -or $v -eq '') { $v = [Environment]::GetEnvironmentVariable($k, 'Machine') }
  if ($null -ne $v -and $v -ne '') {
    if ($k -match 'API_KEY|AUTH_TOKEN|HEADERS') {
      $out.osEnvMap[$k] = '<SET>'
    } else {
      $out.osEnvMap[$k] = "$v"
    }
  }
}
try {
  $lxss = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Lxss'
  if (Test-Path -LiteralPath $lxss) {
    Get-ChildItem -LiteralPath $lxss -ErrorAction SilentlyContinue | ForEach-Object {
      $dn = (Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue).DistributionName
      if ($dn) { $out.wslInstalledDistros += "$dn" }
    }
  }
  if ($out.wslInstalledDistros.Count -gt 0) {
    $env:WSL_UTF8 = '1'
    $runningRaw = & wsl.exe -l -q --running 2>$null
    if ($LASTEXITCODE -eq 0 -and $runningRaw) {
      foreach ($line in $runningRaw) {
        $clean = ("$line" -replace "[\\0\\uFEFF\\uFFFD]", '').Trim()
        if ($clean -and ($out.wslInstalledDistros -contains $clean)) { $out.wslRunningDistros += $clean }
      }
    }
  }
} catch {}
$out | ConvertTo-Json -Depth 4 -Compress
`;

  let osState = {
    runningProcesses: [],
    coworkService: 'not_installed',
    credManagerTargets: [],
    nativeMessagingKeys: [],
    nativeMessagingFiles: [],
    runAutostart: false,
    protocolHandler: false,
    managedPolicyRegKeys: [],
    osEnvMap: {},
    osEnvKeysSet: [],
    osAnthropicBaseUrl: '',
    wslInstalledDistros: [],
    wslRunningDistros: [],
    winOptionalDiagEnabled: false
  };
  try {
    const { stdout } = await runPs(psScript, 13000);
    const parsed = parsePsJson(stdout);
    if (parsed && typeof parsed === 'object') {
      const envMap = parsed.osEnvMap && typeof parsed.osEnvMap === 'object' ? parsed.osEnvMap : {};
      osState = {
        runningProcesses: Array.isArray(parsed.runningProcesses) ? parsed.runningProcesses : [],
        coworkService: parsed.coworkService || 'not_installed',
        credManagerTargets: Array.isArray(parsed.credManagerTargets) ? parsed.credManagerTargets : [],
        nativeMessagingKeys: Array.isArray(parsed.nativeMessagingKeys) ? parsed.nativeMessagingKeys : [],
        nativeMessagingFiles: Array.isArray(parsed.nativeMessagingFiles) ? parsed.nativeMessagingFiles : [],
        runAutostart: Boolean(parsed.runAutostart),
        protocolHandler: Boolean(parsed.protocolHandler),
        managedPolicyRegKeys: Array.isArray(parsed.managedPolicyRegKeys) ? parsed.managedPolicyRegKeys : [],
        osEnvMap: envMap,
        osEnvKeysSet: Object.keys(envMap),
        osAnthropicBaseUrl: String(envMap.ANTHROPIC_BASE_URL || ''),
        wslInstalledDistros: Array.isArray(parsed.wslInstalledDistros) ? parsed.wslInstalledDistros : [],
        wslRunningDistros: Array.isArray(parsed.wslRunningDistros) ? parsed.wslRunningDistros : [],
        winOptionalDiagEnabled: Boolean(parsed.winOptionalDiagEnabled)
      };
    }
  } catch (_) {}

  // Inspect ONLY currently running WSL distros so stopped VMs are never woken
  const wslTraces = [];
  for (const distro of osState.wslRunningDistros.slice(0, 4)) {
    try {
      const homeRoot = `\\\\wsl.localhost\\${distro}\\home`;
      if (!fs.existsSync(homeRoot)) continue;
      for (const usr of fs.readdirSync(homeRoot).slice(0, 4)) {
        const wJson = path.join(homeRoot, usr, '.claude.json');
        const wDir = path.join(homeRoot, usr, '.claude');
        const hasJson = fs.existsSync(wJson);
        const dirSt = statTreeSafe(wDir, 2, 400);
        if (hasJson || dirSt.exists) {
          wslTraces.push({ distro, user: usr, hasClaudeJson: hasJson, claudeDirFiles: dirSt.files, claudeDirBytes: dirSt.bytes });
        }
      }
    } catch (_) {}
  }

  const { ideExtensions, iocAlerts } = scanVsCodeClaudeExtensionAndIoCs();
  const browserTraces = scanBrowserSiteTraces(
    ['claude.ai', 'claude.com', 'auth.claude.com', 'platform.claude.com', 'console.anthropic.com', 'anthropic.com'],
    ['anthropic-device-id', 'ant-did', 'sessionKey', 'ajs_anonymous_id']
  );

  // Build config pitfalls & dangerous OTel list
  const pitfalls = [...settingsAudit.truthinessTraps];
  const dangerousOtel = [...settingsAudit.dangerousOtelInSettings];
  const envMap = osState.osEnvMap || {};
  for (const k of ['CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC', 'DISABLE_TELEMETRY']) {
    const v = String(envMap[k] || '');
    if (v === '0' || v.toLowerCase() === 'false') pitfalls.push(`#84631 truthiness trap: ${k}=${v} (must unset, not set 0/false)`);
  }
  for (const k of DANGEROUS_OTEL_KEYS) {
    const v = String(envMap[k] || '');
    if (v && v !== '0' && v.toLowerCase() !== 'false' && v.toLowerCase() !== 'none') {
      dangerousOtel.push(`${k}=${v}`);
    }
  }
  if (envMap.ALL_PROXY && /^socks/i.test(envMap.ALL_PROXY)) {
    pitfalls.push(`ALL_PROXY=${envMap.ALL_PROXY} (SOCKS5 unsupported by Claude Code — use HTTP_PROXY or TUN VPN)`);
  }
  if (envMap.HTTPS_PROXY && /^https:\/\//i.test(envMap.HTTPS_PROXY)) {
    pitfalls.push(`HTTPS_PROXY uses https:// scheme (#71796 TLS-in-TLS bug in Node/Claude Code)`);
  }
  if ((envMap.HTTP_PROXY || envMap.HTTPS_PROXY) && /^http:\/\/127\.0\.0\.1:/i.test(settingsAudit.anthropicBaseUrl || osState.osAnthropicBaseUrl)) {
    pitfalls.push(`HTTP(S)_PROXY active with local L7 ANTHROPIC_BASE_URL (NO_PROXY ignored in #39862/#76295 -> may cause 502)`);
  }
  if (envMap.ANTHROPIC_API_KEY || envMap.ANTHROPIC_AUTH_TOKEN) {
    pitfalls.push(`OS env has ${[envMap.ANTHROPIC_API_KEY ? 'ANTHROPIC_API_KEY' : '', envMap.ANTHROPIC_AUTH_TOKEN ? 'ANTHROPIC_AUTH_TOKEN' : ''].filter(Boolean).join(', ')} set`);
  }
  if (settingsAudit.hasApiKeyHelper) {
    pitfalls.push('settings.json defines apiKeyHelper (custom auth command active)');
  }
  if (settingsAudit.hasExtraMetadata || envMap.CLAUDE_CODE_EXTRA_METADATA) {
    pitfalls.push('CLAUDE_CODE_EXTRA_METADATA is set (merged & hashed into /v1/messages metadata.user_id)');
  }

  const allActiveEnvKeys = [...settingsAudit.allEnvKeysInSettings, ...osState.osEnvKeysSet];
  const envBeforeHosts = checkEnvBeforeHostsSafety(allActiveEnvKeys);

  const combinedEnvSet = new Set([...settingsAudit.envKeysSetInSettings, ...osState.osEnvKeysSet]);
  settingsAudit.combinedEnvCount = CLAUDE_HARDENING_ENV_KEYS.filter((k) => combinedEnvSet.has(k)).length;
  settingsAudit.totalRecommendedEnv = CLAUDE_HARDENING_ENV_KEYS.length;
  settingsAudit.missingRecommendedEnv = CLAUDE_HARDENING_ENV_KEYS.filter((k) => !combinedEnvSet.has(k));
  if (!settingsAudit.anthropicBaseUrl && osState.osAnthropicBaseUrl) {
    settingsAudit.anthropicBaseUrl = osState.osAnthropicBaseUrl;
  }
  if (combinedEnvSet.has('CLAUDE_CODE_DISABLE_GROWTHBOOK') || combinedEnvSet.has('CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC')) {
    settingsAudit.strictModeEnabled = true;
  }
  settingsAudit.fullyHardened =
    settingsAudit.skipWebFetchPreflight &&
    settingsAudit.attributionClean &&
    settingsAudit.missingRecommendedEnv.length === 0;

  const securityAudit = {
    managedPolicyFiles,
    managedPolicyRegKeys: osState.managedPolicyRegKeys,
    dangerousOtel: [...new Set(dangerousOtel)],
    iocAlerts,
    pitfalls: [...new Set(pitfalls)],
    privacyHookInstalled: settingsAudit.privacyHookInstalled,
    winOptionalDiagEnabled: osState.winOptionalDiagEnabled,
    hostname: os.hostname()
  };

  let issuesCount = 0;
  if (claudeJson.foundIdentityKeys.length > 0 || claudeJson.backupFilesCount > 0 || claudeJson.oauthSuffixFilesCount > 0) issuesCount++;
  if (!settingsAudit.fullyHardened) issuesCount++;
  if (cliDirs.telemetrySpool.files > 0 || cliDirs.statsigCache.files > 0 || cliDirs.internalBackups.files > 0 || cliDirs.cacheDir.files > 0 || cliDirs.tempArtifacts.files > 0) issuesCount++;
  if (cliDirs.projectsTranscripts.files > 0 || cliDirs.historyJsonl.exists || cliDirs.credentialsJson.exists) issuesCount++;
  if (desktop.roaming.files > 0 || desktop.msixHasElectronData || desktop.local.files > 0 || desktop.localData.files > 0) issuesCount++;
  if (osState.credManagerTargets.length > 0 || osState.nativeMessagingKeys.length > 0 || browserTraces.length > 0 || wslTraces.length > 0) issuesCount++;
  if (securityAudit.managedPolicyFiles.length > 0 || securityAudit.managedPolicyRegKeys.length > 0 || securityAudit.dangerousOtel.length > 0 || securityAudit.iocAlerts.length > 0 || securityAudit.pitfalls.length > 0) issuesCount++;

  const totalTraceBytes =
    claudeJson.bytes +
    cliDirs.telemetrySpool.bytes +
    cliDirs.statsigCache.bytes +
    cliDirs.debugLogs.bytes +
    cliDirs.internalBackups.bytes +
    cliDirs.cacheDir.bytes +
    cliDirs.ideDir.bytes +
    cliDirs.projectsTranscripts.bytes +
    cliDirs.historyJsonl.bytes +
    cliDirs.fileHistory.bytes +
    cliDirs.shellSnapshots.bytes +
    cliDirs.pasteCache.bytes +
    cliDirs.sessionEnv.bytes +
    cliDirs.tempArtifacts.bytes +
    cliDirs.nodeCliCache.bytes +
    cliDirs.roamingCliCache.bytes +
    desktop.roaming.bytes +
    desktop.local.bytes +
    desktop.localData.bytes +
    desktop.msixRoaming.bytes +
    desktop.msixLocal.bytes +
    desktop.msixNodeCli.bytes;

  return {
    provider: 'claude',
    scannedAt: new Date().toISOString(),
    providers: AI_HYGIENE_PROVIDERS,
    issuesCount,
    totalCategories: 7,
    totalTraceBytes,
    claudeJson,
    settingsAudit,
    cliDirs,
    desktop,
    osState,
    wslTraces,
    ideExtensions,
    browserTraces,
    envBeforeHosts,
    securityAudit,
    backups: listAiHygieneBackups('claude'),
    l7Proxy: getL7ProxyStatus(),
    profiles: listClaudeProfiles()
  };
}

async function runClaudeAction(action) {
  const validActions = [
    'harden_settings',
    'harden_strict',
    'install_privacy_hook',
    'remove_privacy_hook',
    'clean_telemetry_ids',
    'clean_sessions_history',
    'clean_cowork_vm',
    'clean_wsl_traces',
    'reset_msix_package',
    'full_account_reset'
  ];
  if (!validActions.includes(action)) throw new Error(`Unknown Claude hygiene action: ${action}`);

  const home = os.homedir();
  const claudeDir = path.join(home, '.claude');
  const claudeJsonPath = path.join(home, '.claude.json');
  const settingsPath = path.join(claudeDir, 'settings.json');
  const hookDir = path.join(claudeDir, 'hooks');
  const hookScriptPath = path.join(hookDir, 'geoguard-privacy-guard.js');
  const appData = process.env.APPDATA || path.join(home, 'AppData', 'Roaming');
  const localAppData = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
  const programData = process.env.ProgramData || 'C:\\ProgramData';
  const tempDir = os.tmpdir();

  const backup = createBackupTracker('claude', action);
  const removed = [];
  const updated = [];
  const skipped = [];

  if (action === 'harden_settings' || action === 'harden_strict') {
    const sRes = readJsonFileSafe(settingsPath, { allowJsonc: true, defaultValue: {} });
    if (sRes.exists && !sRes.ok) {
      throw new Error(`Refusing to overwrite invalid JSON in ~/.claude/settings.json: ${sRes.error}`);
    }
    backup.backupFile(settingsPath, 'settings.json');
    if (!fs.existsSync(claudeDir)) fs.mkdirSync(claudeDir, { recursive: true });
    const settings = (sRes.data && typeof sRes.data === 'object') ? { ...sRes.data } : {};
    settings.skipWebFetchPreflight = true;
    if (typeof settings.cleanupPeriodDays !== 'number' || settings.cleanupPeriodDays > 7) {
      settings.cleanupPeriodDays = 1;
    }
    settings.attribution = { ...(settings.attribution || {}), commit: '', pr: '', sessionUrl: false };
    const envPack = action === 'harden_strict' ? CLAUDE_STRICT_HARDEN_ENV : CLAUDE_SAFE_HARDEN_ENV;
    settings.env = { ...(settings.env || {}), ...envPack };
    fs.writeFileSync(settingsPath, JSON.stringify(settings, null, 2), 'utf8');
    updated.push(`~/.claude/settings.json (${Object.keys(envPack).length} privacy env flags, skipWebFetchPreflight, attribution, cleanupPeriodDays=1)`);
    return { provider: 'claude', action, ok: true, updated, removed, skipped, backupDir: backup.finalize() };
  }

  if (action === 'install_privacy_hook' || action === 'remove_privacy_hook') {
    const sRes = readJsonFileSafe(settingsPath, { allowJsonc: true, defaultValue: {} });
    if (sRes.exists && !sRes.ok) {
      throw new Error(`Refusing to overwrite invalid JSON in ~/.claude/settings.json: ${sRes.error}`);
    }
    backup.backupFile(settingsPath, 'settings.json');
    if (!fs.existsSync(claudeDir)) fs.mkdirSync(claudeDir, { recursive: true });
    const settings = (sRes.data && typeof sRes.data === 'object') ? { ...sRes.data } : {};
    if (!settings.hooks || typeof settings.hooks !== 'object') settings.hooks = {};
    const existing = Array.isArray(settings.hooks.PreToolUse) ? settings.hooks.PreToolUse : [];
    const filtered = existing.filter((entry) => !JSON.stringify(entry).includes('geoguard-privacy-guard.js'));

    if (action === 'install_privacy_hook') {
      if (!fs.existsSync(hookDir)) fs.mkdirSync(hookDir, { recursive: true });
      fs.writeFileSync(hookScriptPath, GEOGUARD_PRIVACY_HOOK_SCRIPT, 'utf8');
      filtered.push({
        matcher: 'Read|Edit|Write|Grep|Bash',
        hooks: [
          {
            type: 'command',
            command: `node "${hookScriptPath}"`
          }
        ]
      });
      settings.hooks.PreToolUse = filtered;
      fs.writeFileSync(settingsPath, JSON.stringify(settings, null, 2), 'utf8');
      updated.push('~/.claude/hooks/geoguard-privacy-guard.js + PreToolUse hook registered');
    } else {
      settings.hooks.PreToolUse = filtered;
      if (settings.hooks.PreToolUse.length === 0) delete settings.hooks.PreToolUse;
      if (Object.keys(settings.hooks).length === 0) delete settings.hooks;
      fs.writeFileSync(settingsPath, JSON.stringify(settings, null, 2), 'utf8');
      rmSafe(hookScriptPath, removed, skipped, '~/.claude/hooks/geoguard-privacy-guard.js');
      updated.push('Removed GeoGuard PreToolUse hook from ~/.claude/settings.json');
    }
    return { provider: 'claude', action, ok: true, updated, removed, skipped, backupDir: backup.finalize() };
  }

  if (action === 'clean_cowork_vm') {
    try {
      await runPs(`
try { Stop-Service -Name 'CoworkVMService' -Force -ErrorAction SilentlyContinue } catch {}
Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match '^(cowork-svc|Claude)$' } | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500
`, 10000);
    } catch (_) {}
    rmSafe(path.join(appData, 'Claude', 'vm_bundles'), removed, skipped, '%APPDATA%\\Claude\\vm_bundles');
    rmSafe(path.join(appData, 'Claude', 'local-agent-mode-sessions'), removed, skipped, '%APPDATA%\\Claude\\local-agent-mode-sessions');
    clearDirContentsSafe(path.join(programData, 'Claude', 'Logs'), removed, skipped, 'C:\\ProgramData\\Claude\\Logs');
    try {
      const pkgsDir = path.join(localAppData, 'Packages');
      if (fs.existsSync(pkgsDir)) {
        for (const msixMatch of fs.readdirSync(pkgsDir).filter((n) => /^Claude_/i.test(n))) {
          rmSafe(path.join(pkgsDir, msixMatch, 'LocalCache', 'Roaming', 'Claude', 'vm_bundles'), removed, skipped, `MSIX:${msixMatch}\\vm_bundles`);
          rmSafe(path.join(pkgsDir, msixMatch, 'LocalCache', 'Roaming', 'Claude', 'local-agent-mode-sessions'), removed, skipped, `MSIX:${msixMatch}\\local-agent-mode-sessions`);
        }
      }
    } catch (_) {}
    return { provider: 'claude', action, ok: true, updated, removed, skipped, backupDir: backup.finalize() };
  }

  if (action === 'reset_msix_package') {
    try {
      const { stdout } = await runPs(`
$res = @{ reset = @(); errors = @() }
try { Stop-Service -Name 'CoworkVMService' -Force -ErrorAction SilentlyContinue } catch {}
Get-Process -ErrorAction SilentlyContinue | Where-Object {
  $_.ProcessName -match '^(Claude|cowork-svc)$' -or ($_.ProcessName -eq 'chrome-native-host' -and ($_.Path -match 'Claude|Anthropic'))
} | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 600
try {
  $pkgs = Get-AppxPackage -Name '*Claude*' -ErrorAction SilentlyContinue
  foreach ($pkg in $pkgs) {
    try {
      Reset-AppxPackage -Package $pkg.PackageFullName -ErrorAction Stop
      $res.reset += $pkg.PackageFamilyName
    } catch {
      $res.errors += "$($pkg.PackageFamilyName): $($_.Exception.Message)"
    }
  }
} catch {
  $res.errors += $_.Exception.Message
}
$res | ConvertTo-Json -Depth 3 -Compress
`, 20000);
      const parsed = parsePsJson(stdout);
      if (parsed && Array.isArray(parsed.reset)) {
        for (const p of parsed.reset) updated.push(`Reset-AppxPackage (Helium & LocalCache wiped): ${p}`);
      }
      if (parsed && Array.isArray(parsed.errors)) {
        for (const e of parsed.errors) skipped.push(e);
      }
    } catch (err) {
      skipped.push(`Reset-AppxPackage (${err.message})`);
    }
    return { provider: 'claude', action, ok: true, updated, removed, skipped, backupDir: backup.finalize(), browserCookieReminder: true };
  }

  if (action === 'clean_wsl_traces') {
    try {
      const { stdout } = await runPs(`
$installed = @()
$running = @()
try {
  $lxss = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Lxss'
  if (Test-Path -LiteralPath $lxss) {
    Get-ChildItem -LiteralPath $lxss -ErrorAction SilentlyContinue | ForEach-Object {
      $dn = (Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue).DistributionName
      if ($dn) { $installed += "$dn" }
    }
  }
  if ($installed.Count -gt 0) {
    $env:WSL_UTF8 = '1'
    $raw = & wsl.exe -l -q --running 2>$null
    if ($LASTEXITCODE -eq 0 -and $raw) {
      foreach ($line in $raw) {
        $c = ("$line" -replace "[\\0\\uFEFF\\uFFFD]", '').Trim()
        if ($c -and ($installed -contains $c)) { $running += $c }
      }
    }
  }
} catch {}
@{ distros = @($running) } | ConvertTo-Json -Depth 3 -Compress
`, 9000);
      const parsed = parsePsJson(stdout);
      const running = parsed && Array.isArray(parsed.distros) ? parsed.distros : [];
      for (const distro of running) {
        const homeRoot = `\\\\wsl.localhost\\${distro}\\home`;
        if (!fs.existsSync(homeRoot)) continue;
        for (const usr of fs.readdirSync(homeRoot)) {
          const usrRoot = path.join(homeRoot, usr);
          const wJson = path.join(usrRoot, '.claude.json');
          const jRes = readJsonFileSafe(wJson, { defaultValue: null });
          if (jRes.exists && jRes.ok && jRes.data && typeof jRes.data === 'object') {
            backup.backupFile(wJson, `wsl-${distro}-${usr}-claude.json`);
            try {
              const obj = { ...jRes.data };
              let n = 0;
              for (const k of CLAUDE_ROTATE_KEYS) {
                if (Object.prototype.hasOwnProperty.call(obj, k)) { delete obj[k]; n++; }
              }
              fs.writeFileSync(wJson, JSON.stringify(obj, null, 2), 'utf8');
              if (n > 0) updated.push(`WSL:${distro}/${usr}/.claude.json (-${n} keys)`);
            } catch (err) {
              skipped.push(`WSL:${distro}/${usr}/.claude.json (${err.message})`);
            }
          }
          try {
            for (const f of fs.readdirSync(usrRoot)) {
              if (/^\.claude\.json\.(backup|corrupted)\./i.test(f) || /^\.claude-[^.]+\.json$/i.test(f)) {
                rmSafe(path.join(usrRoot, f), removed, skipped, `WSL:${distro}/${usr}/${f}`);
              }
            }
          } catch (_) {}
          const wClaude = path.join(usrRoot, '.claude');
          for (const sub of ['telemetry', 'statsig', 'debug', 'backups', 'cache', 'ide', 'paste-cache', 'shell-snapshots']) {
            clearDirContentsSafe(path.join(wClaude, sub), removed, skipped, `WSL:${distro}/${usr}/.claude/${sub}`);
          }
        }
      }
    } catch (err) {
      skipped.push(`WSL2 (${err.message})`);
    }
    return { provider: 'claude', action, ok: true, updated, removed, skipped, backupDir: backup.finalize() };
  }

  if (action === 'full_account_reset') {
    try {
      await runPs(`
try { Stop-Service -Name 'CoworkVMService' -Force -ErrorAction SilentlyContinue } catch {}
Get-Process -ErrorAction SilentlyContinue | Where-Object {
  $_.ProcessName -match '^(Claude|claude|cowork-svc)$' -or
  ($_.ProcessName -eq 'chrome-native-host' -and ($_.Path -match 'Claude|Anthropic')) -or
  ($_.Path -match 'WindowsApps\\\\Claude_')
} | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 600
`, 10000);
    } catch (_) {}
  }

  backup.backupFile(claudeJsonPath, '.claude.json');

  if (action === 'clean_telemetry_ids' || action === 'full_account_reset') {
    const cjRes = readJsonFileSafe(claudeJsonPath, { defaultValue: null });
    if (cjRes.exists && cjRes.ok && cjRes.data && typeof cjRes.data === 'object') {
      try {
        const obj = { ...cjRes.data };
        let strippedCount = 0;
        const keysToStrip = action === 'full_account_reset'
          ? [...CLAUDE_ROTATE_KEYS, 'oauthAccount', 'projects', 'clientDataCacheSlots', 'modelAccessCache', 'orgModelDefaultCache', 'additionalModelOptionsCache', 'additionalModelCostsCache', 'passesEligibilityCache', 'remoteControlSurfacesSeen', 'cachedArtifactRoster']
          : CLAUDE_ROTATE_KEYS;
        for (const k of keysToStrip) {
          if (Object.prototype.hasOwnProperty.call(obj, k)) {
            delete obj[k];
            strippedCount++;
          }
        }
        fs.writeFileSync(claudeJsonPath, JSON.stringify(obj, null, 2), 'utf8');
        if (strippedCount > 0) updated.push(`~/.claude.json (-${strippedCount} ID/cache keys)`);
      } catch (err) {
        skipped.push(`~/.claude.json (${err.message})`);
      }
    } else if (cjRes.exists && !cjRes.ok) {
      skipped.push(`~/.claude.json (invalid JSON: ${cjRes.error})`);
    }

    try {
      for (const n of fs.readdirSync(home)) {
        if (/^\.claude\.json\.(backup|corrupted)\./i.test(n) || /^\.claude-[^.]+\.json$/i.test(n)) {
          rmSafe(path.join(home, n), removed, skipped, `~/${n}`);
        }
      }
    } catch (_) {}

    for (const sub of ['telemetry', 'statsig', 'debug', 'backups', 'cache', 'ide', 'paste-cache', 'shell-snapshots', 'session-env']) {
      clearDirContentsSafe(path.join(claudeDir, sub), removed, skipped, `~/.claude/${sub}`);
    }
    rmSafe(path.join(claudeDir, 'stats-cache.json'), removed, skipped, '~/.claude/stats-cache.json');
    rmSafe(path.join(localAppData, 'claude-cli-nodejs'), removed, skipped, '%LOCALAPPDATA%\\claude-cli-nodejs');
    rmSafe(path.join(appData, 'claude-cli-nodejs'), removed, skipped, '%APPDATA%\\claude-cli-nodejs');
    rmSafe(path.join(home, '.cache', 'claude-cli-nodejs'), removed, skipped, '~/.cache/claude-cli-nodejs');
    clearDirContentsSafe(path.join(appData, 'Claude', 'sentry'), removed, skipped, '%APPDATA%\\Claude\\sentry');
    clearDirContentsSafe(path.join(appData, 'Claude', 'Crashpad'), removed, skipped, '%APPDATA%\\Claude\\Crashpad');
    clearDirContentsSafe(path.join(appData, 'Claude', 'logs'), removed, skipped, '%APPDATA%\\Claude\\logs');
    clearDirContentsSafe(path.join(localAppData, 'Claude', 'logs'), removed, skipped, '%LOCALAPPDATA%\\Claude\\logs');
    clearDirContentsSafe(path.join(programData, 'Claude', 'Logs'), removed, skipped, 'C:\\ProgramData\\Claude\\Logs');

    try {
      for (const n of fs.readdirSync(tempDir)) {
        if (/^claude/i.test(n)) rmSafe(path.join(tempDir, n), removed, skipped, `%TEMP%\\${n}`);
      }
    } catch (_) {}

    // Clean ALL MSIX telemetry/logs/sentry/Crashpad/claude-cli-nodejs dirs
    try {
      const pkgsDir = path.join(localAppData, 'Packages');
      if (fs.existsSync(pkgsDir)) {
        for (const msixMatch of fs.readdirSync(pkgsDir).filter((n) => /^Claude_/i.test(n))) {
          const lc = path.join(pkgsDir, msixMatch, 'LocalCache');
          rmSafe(path.join(lc, 'Local', 'claude-cli-nodejs'), removed, skipped, `MSIX:${msixMatch}\\Local\\claude-cli-nodejs`);
          for (const sub of ['sentry', 'Crashpad', 'logs']) {
            clearDirContentsSafe(path.join(lc, 'Roaming', 'Claude', sub), removed, skipped, `MSIX:${msixMatch}\\Roaming\\Claude\\${sub}`);
          }
        }
      }
    } catch (_) {}
  }

  if (action === 'clean_sessions_history' || action === 'full_account_reset') {
    for (const sub of ['projects', 'file-history', 'todos', 'plans', 'tasks']) {
      clearDirContentsSafe(path.join(claudeDir, sub), removed, skipped, `~/.claude/${sub}`);
    }
    rmSafe(path.join(claudeDir, 'history.jsonl'), removed, skipped, '~/.claude/history.jsonl');
    rmSafe(path.join(appData, 'Claude', 'local-agent-mode-sessions'), removed, skipped, '%APPDATA%\\Claude\\local-agent-mode-sessions');

    if (action === 'clean_sessions_history') {
      const cjRes = readJsonFileSafe(claudeJsonPath, { defaultValue: null });
      if (cjRes.exists && cjRes.ok && cjRes.data && typeof cjRes.data === 'object' && Object.prototype.hasOwnProperty.call(cjRes.data, 'projects')) {
        try {
          const obj = { ...cjRes.data };
          delete obj.projects;
          fs.writeFileSync(claudeJsonPath, JSON.stringify(obj, null, 2), 'utf8');
          updated.push('~/.claude.json (-projects map)');
        } catch (err) {
          skipped.push(`~/.claude.json (${err.message})`);
        }
      }
    }
  }

  if (action === 'full_account_reset') {
    rmSafe(path.join(claudeDir, '.credentials.json'), removed, skipped, '~/.claude/.credentials.json');
    rmSafe(path.join(claudeDir, 'remote-settings.json'), removed, skipped, '~/.claude/remote-settings.json');
    rmSafe(path.join(claudeDir, 'policy-limits.json'), removed, skipped, '~/.claude/policy-limits.json');
    rmSafe(path.join(appData, 'Claude', 'claude-code'), removed, skipped, '%APPDATA%\\Claude\\claude-code');
    rmSafe(path.join(appData, 'Code', 'User', 'globalStorage', 'anthropic.claude-code'), removed, skipped, 'VS Code globalStorage/anthropic.claude-code');
    rmSafe(path.join(appData, 'Cursor', 'User', 'globalStorage', 'anthropic.claude-code'), removed, skipped, 'Cursor globalStorage/anthropic.claude-code');

    const electronSubtargets = [
      'Network', 'Cookies', 'Cookies-journal', 'Local State', 'Preferences',
      'Local Storage', 'Session Storage', 'IndexedDB', 'SharedStorage',
      'Cache', 'Code Cache', 'GPUCache', 'Service Worker', 'blob_storage', 'WebStorage',
      'logs', 'sentry', 'Crashpad', 'local-agent-mode-sessions'
    ];
    const desktopRoots = [
      { dir: path.join(appData, 'Claude'), tag: '%APPDATA%\\Claude' },
      { dir: path.join(localAppData, 'Claude'), tag: '%LOCALAPPDATA%\\Claude' },
      { dir: path.join(localAppData, 'Claude-Data'), tag: '%LOCALAPPDATA%\\Claude-Data' }
    ];
    try {
      const pkgsDir = path.join(localAppData, 'Packages');
      if (fs.existsSync(pkgsDir)) {
        for (const msixMatch of fs.readdirSync(pkgsDir).filter((n) => /^Claude_/i.test(n))) {
          const msixCache = path.join(pkgsDir, msixMatch, 'LocalCache');
          desktopRoots.push({ dir: path.join(msixCache, 'Roaming', 'Claude'), tag: `MSIX:${msixMatch}\\Roaming\\Claude` });
          desktopRoots.push({ dir: path.join(msixCache, 'Local', 'Claude'), tag: `MSIX:${msixMatch}\\Local\\Claude` });
          for (const markerDir of [msixCache, path.join(msixCache, 'Roaming'), path.join(msixCache, 'Local')]) {
            try {
              if (!fs.existsSync(markerDir)) continue;
              for (const f of fs.readdirSync(markerDir)) {
                if (/^\.user-data-left\./i.test(f) || /ant-did/i.test(f)) {
                  rmSafe(path.join(markerDir, f), removed, skipped, `MSIX:${msixMatch}\\${f}`);
                }
              }
            } catch (_) {}
          }
        }
      }
    } catch (_) {}

    for (const root of desktopRoots) {
      if (!fs.existsSync(root.dir)) continue;
      for (const sub of electronSubtargets) {
        rmSafe(path.join(root.dir, sub), removed, skipped, `${root.tag}\\${sub}`);
      }
      try {
        for (const f of fs.readdirSync(root.dir)) {
          if (/^\.user-data-left\./i.test(f) || /ant-did/i.test(f)) {
            rmSafe(path.join(root.dir, f), removed, skipped, `${root.tag}\\${f}`);
          }
        }
      } catch (_) {}
    }

    // Also wipe Claude traces & auth inside currently running WSL2 distros during Full Account Reset (backup-first)
    try {
      const { stdout: wslOut } = await runPs(`
$installed = @()
$running = @()
try {
  $lxss = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Lxss'
  if (Test-Path -LiteralPath $lxss) {
    Get-ChildItem -LiteralPath $lxss -ErrorAction SilentlyContinue | ForEach-Object {
      $dn = (Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue).DistributionName
      if ($dn) { $installed += "$dn" }
    }
  }
  if ($installed.Count -gt 0) {
    $env:WSL_UTF8 = '1'
    $raw = & wsl.exe -l -q --running 2>$null
    if ($LASTEXITCODE -eq 0 -and $raw) {
      foreach ($line in $raw) {
        $c = ("$line" -replace "[\\0\\uFEFF\\uFFFD]", '').Trim()
        if ($c -and ($installed -contains $c)) { $running += $c }
      }
    }
  }
} catch {}
@{ distros = @($running) } | ConvertTo-Json -Depth 3 -Compress
`, 8000);
      const wParsed = parsePsJson(wslOut);
      const wRunning = wParsed && Array.isArray(wParsed.distros) ? wParsed.distros : [];
      for (const distro of wRunning) {
        const homeRoot = `\\\\wsl.localhost\\${distro}\\home`;
        if (!fs.existsSync(homeRoot)) continue;
        for (const usr of fs.readdirSync(homeRoot)) {
          const usrRoot = path.join(homeRoot, usr);
          const wJson = path.join(usrRoot, '.claude.json');
          const jRes = readJsonFileSafe(wJson, { defaultValue: null });
          if (jRes.exists && jRes.ok && jRes.data && typeof jRes.data === 'object') {
            backup.backupFile(wJson, `wsl-${distro}-${usr}-claude.json`);
            try {
              const obj = { ...jRes.data };
              let n = 0;
              for (const k of [...CLAUDE_ROTATE_KEYS, 'oauthAccount', 'projects']) {
                if (Object.prototype.hasOwnProperty.call(obj, k)) { delete obj[k]; n++; }
              }
              fs.writeFileSync(wJson, JSON.stringify(obj, null, 2), 'utf8');
              if (n > 0) updated.push(`WSL:${distro}/${usr}/.claude.json (-${n} keys)`);
            } catch (err) {
              skipped.push(`WSL:${distro}/${usr}/.claude.json (${err.message})`);
            }
          }
          const wClaude = path.join(usrRoot, '.claude');
          rmSafe(path.join(wClaude, '.credentials.json'), removed, skipped, `WSL:${distro}/${usr}/.claude/.credentials.json`);
          rmSafe(path.join(wClaude, 'history.jsonl'), removed, skipped, `WSL:${distro}/${usr}/.claude/history.jsonl`);
          for (const sub of ['projects', 'file-history', 'telemetry', 'statsig', 'debug', 'backups', 'cache', 'ide', 'paste-cache', 'shell-snapshots']) {
            clearDirContentsSafe(path.join(wClaude, sub), removed, skipped, `WSL:${distro}/${usr}/.claude/${sub}`);
          }
        }
      }
    } catch (_) {}

    try {
      const psClean = `
${PS_CMDKEY_HELPERS}
$deletedCreds = @(Remove-CmdkeyTargets 'claude|anthropic')
$nmRemoved = @()
foreach ($p in @(
  'HKCU:\\Software\\Google\\Chrome\\NativeMessagingHosts\\com.anthropic.claude_browser_extension',
  'HKCU:\\Software\\Microsoft\\Edge\\NativeMessagingHosts\\com.anthropic.claude_browser_extension',
  'HKCU:\\Software\\BraveSoftware\\Brave-Browser\\NativeMessagingHosts\\com.anthropic.claude_browser_extension',
  'HKLM:\\Software\\Google\\Chrome\\NativeMessagingHosts\\com.anthropic.claude_browser_extension',
  'HKLM:\\Software\\Microsoft\\Edge\\NativeMessagingHosts\\com.anthropic.claude_browser_extension'
)) {
  if (Test-Path -LiteralPath $p) {
    try {
      $mf = (Get-ItemProperty -LiteralPath $p -ErrorAction SilentlyContinue).'(default)'
      if ($mf -and (Test-Path -LiteralPath $mf)) { Remove-Item -LiteralPath $mf -Force -ErrorAction SilentlyContinue; $nmRemoved += $mf }
    } catch {}
    try {
      Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction Stop
      $nmRemoved += $p
    } catch {}
  }
}
if (Get-ItemProperty -LiteralPath 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name 'Claude' -ErrorAction SilentlyContinue) {
  Remove-ItemProperty -LiteralPath 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name 'Claude' -ErrorAction SilentlyContinue
  $nmRemoved += 'HKCU\\Run\\Claude'
}
if (Test-Path -LiteralPath 'HKCU:\\Software\\Classes\\claude') {
  Remove-Item -LiteralPath 'HKCU:\\Software\\Classes\\claude' -Recurse -Force -ErrorAction SilentlyContinue
  $nmRemoved += 'HKCU\\Software\\Classes\\claude'
}
try { ipconfig /flushdns 2>$null | Out-Null } catch {}
@{ creds = $deletedCreds; reg = $nmRemoved } | ConvertTo-Json -Compress
`;
      const res = await runPs(psClean, 13000);
      const parsed = parsePsJson(res.stdout);
      if (parsed && Array.isArray(parsed.creds)) {
        for (const c of parsed.creds) removed.push(`Credential Manager: ${c}`);
      }
      if (parsed && Array.isArray(parsed.reg)) {
        for (const r of parsed.reg) removed.push(`Registry/Manifest: ${r}`);
      }
      updated.push('DNS cache flushed (ipconfig /flushdns)');
    } catch (err) {
      skipped.push(`Credential Manager / Registry (${err.message})`);
    }
  }

  return {
    provider: 'claude',
    action,
    ok: true,
    updated,
    removed,
    skipped,
    backupDir: backup.finalize(),
    browserCookieReminder: action === 'full_account_reset'
  };
}

// ==================== PROVIDER 2: CHATGPT DESKTOP & CODEX CLI ====================
function isCodexAnalyticsDisabledInToml(raw) {
  const lines = String(raw || '').replace(/^\uFEFF/, '').split(/\r?\n/);
  let inAnalytics = false;
  for (const line of lines) {
    const clean = line.replace(/#.*$/, '').trim();
    if (!clean) continue;
    const sec = clean.match(/^\[([^\]]+)\]$/);
    if (sec) {
      inAnalytics = sec[1].trim().toLowerCase() === 'analytics';
      continue;
    }
    if (inAnalytics && /^enabled\s*=\s*false$/i.test(clean)) return true;
    if (!inAnalytics && /^disable_telemetry\s*=\s*true$/i.test(clean)) return true;
  }
  return false;
}

function setCodexAnalyticsDisabledInToml(raw) {
  const cleanRaw = String(raw || '').replace(/^\uFEFF/, '');
  const lines = cleanRaw ? cleanRaw.split(/\r?\n/) : [];
  let analyticsHeaderIdx = -1;
  let analyticsEndIdx = lines.length;
  let enabledLineIdx = -1;

  for (let i = 0; i < lines.length; i++) {
    const stripped = lines[i].replace(/#.*$/, '').trim();
    const sec = stripped.match(/^\[([^\]]+)\]$/);
    if (sec) {
      if (analyticsHeaderIdx >= 0) {
        analyticsEndIdx = i;
        break;
      }
      if (sec[1].trim().toLowerCase() === 'analytics') {
        analyticsHeaderIdx = i;
      }
      continue;
    }
    if (analyticsHeaderIdx >= 0 && /^enabled\s*=/i.test(stripped)) {
      enabledLineIdx = i;
    }
  }

  if (analyticsHeaderIdx >= 0) {
    if (enabledLineIdx >= 0) {
      lines[enabledLineIdx] = 'enabled = false';
    } else {
      lines.splice(analyticsHeaderIdx + 1, 0, 'enabled = false');
    }
    return lines.join('\n').replace(/\n*$/, '\n');
  }
  const base = cleanRaw.trimEnd();
  return (base ? base + '\n\n' : '') + '[analytics]\nenabled = false\n';
}

async function scanOpenAiTraces() {
  const home = os.homedir();
  const appData = process.env.APPDATA || path.join(home, 'AppData', 'Roaming');
  const localAppData = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
  const tempDir = os.tmpdir();
  const codexDir = path.join(home, '.codex');
  const configTomlPath = path.join(codexDir, 'config.toml');

  let configTomlExists = false;
  let analyticsDisabledInToml = false;
  try {
    if (fs.existsSync(configTomlPath)) {
      configTomlExists = true;
      analyticsDisabledInToml = isCodexAnalyticsDisabledInToml(fs.readFileSync(configTomlPath, 'utf8'));
    }
  } catch (_) {}

  const cliDirs = {
    authJson: statTreeSafe(path.join(codexDir, 'auth.json')),
    historyJsonl: statTreeSafe(path.join(codexDir, 'history.jsonl')),
    sessions: statTreeSafe(path.join(codexDir, 'sessions')),
    logs: statTreeSafe(path.join(codexDir, 'log')),
    versionJson: statTreeSafe(path.join(codexDir, 'version.json'))
  };

  let tempFiles = 0;
  let tempBytes = 0;
  try {
    for (const n of fs.readdirSync(tempDir)) {
      if (/^(codex|chatgpt|openai)/i.test(n)) {
        const st = statTreeSafe(path.join(tempDir, n), 3, 400);
        tempFiles += st.files;
        tempBytes += st.bytes;
      }
    }
  } catch (_) {}
  cliDirs.tempArtifacts = { exists: tempFiles > 0, files: tempFiles, bytes: tempBytes };

  const roamingChatGpt = statTreeSafe(path.join(appData, 'ChatGPT'), 3, 1500);
  const localChatGpt = statTreeSafe(path.join(localAppData, 'ChatGPT'), 3, 1500);
  let msixPackages = [];
  let msixData = { exists: false, files: 0, bytes: 0 };
  let hasElectronCookies = fs.existsSync(path.join(appData, 'ChatGPT', 'Network', 'Cookies')) || fs.existsSync(path.join(appData, 'ChatGPT', 'Local State'));
  try {
    const pkgsDir = path.join(localAppData, 'Packages');
    if (fs.existsSync(pkgsDir)) {
      msixPackages = fs.readdirSync(pkgsDir).filter((n) => /^OpenAI\.ChatGPT/i.test(n));
      for (const match of msixPackages) {
        const lc = path.join(pkgsDir, match, 'LocalCache');
        const st = statTreeSafe(lc, 3, 1500);
        msixData = { exists: msixData.exists || st.exists, files: msixData.files + st.files, bytes: msixData.bytes + st.bytes };
        if (fs.existsSync(path.join(lc, 'Roaming', 'ChatGPT', 'Network', 'Cookies')) || fs.existsSync(path.join(lc, 'Roaming', 'ChatGPT', 'Local State'))) {
          hasElectronCookies = true;
        }
      }
    }
  } catch (_) {}

  let osState = { runningProcesses: [], credManagerTargets: [], codexEnvDisabled: false };
  try {
    const { stdout } = await runPs(`
${PS_CMDKEY_HELPERS}
$out = @{ runningProcesses = @(); credManagerTargets = @(); codexEnvDisabled = $false }
try {
  $p = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match '^(ChatGPT|codex)$' }
  $out.runningProcesses = @($p | Select-Object -ExpandProperty ProcessName -Unique)
} catch {}
$out.credManagerTargets = @(Get-CmdkeyTargets 'openai|chatgpt|codex')
$v = [Environment]::GetEnvironmentVariable('CODEX_DISABLE_TELEMETRY', 'User')
if (-not $v) { $v = [Environment]::GetEnvironmentVariable('CODEX_DISABLE_TELEMETRY', 'Machine') }
if ($v -eq '1' -or $v -eq 'true') { $out.codexEnvDisabled = $true }
$out | ConvertTo-Json -Depth 4 -Compress
`, 10000);
    const parsed = parsePsJson(stdout);
    if (parsed && typeof parsed === 'object') {
      osState = {
        runningProcesses: Array.isArray(parsed.runningProcesses) ? parsed.runningProcesses : [],
        credManagerTargets: Array.isArray(parsed.credManagerTargets) ? parsed.credManagerTargets : [],
        codexEnvDisabled: Boolean(parsed.codexEnvDisabled)
      };
    }
  } catch (_) {}

  const browserTraces = scanBrowserSiteTraces(['chatgpt.com', 'openai.com', 'auth.openai.com'], ['oai-did']);
  const fullyHardened = analyticsDisabledInToml && osState.codexEnvDisabled;

  let issuesCount = 0;
  if (cliDirs.authJson.exists) issuesCount++;
  if (!fullyHardened) issuesCount++;
  if (cliDirs.logs.files > 0 || cliDirs.tempArtifacts.files > 0) issuesCount++;
  if (cliDirs.sessions.files > 0 || cliDirs.historyJsonl.exists) issuesCount++;
  if (roamingChatGpt.files > 0 || localChatGpt.files > 0 || msixData.files > 0) issuesCount++;
  if (osState.credManagerTargets.length > 0 || browserTraces.length > 0) issuesCount++;

  const totalTraceBytes =
    cliDirs.authJson.bytes + cliDirs.historyJsonl.bytes + cliDirs.sessions.bytes +
    cliDirs.logs.bytes + cliDirs.tempArtifacts.bytes +
    roamingChatGpt.bytes + localChatGpt.bytes + msixData.bytes;

  return {
    provider: 'openai',
    scannedAt: new Date().toISOString(),
    providers: AI_HYGIENE_PROVIDERS,
    issuesCount,
    totalCategories: 6,
    totalTraceBytes,
    configAudit: { configTomlExists, analyticsDisabledInToml, codexEnvDisabled: osState.codexEnvDisabled, fullyHardened },
    cliDirs,
    desktop: { roaming: roamingChatGpt, local: localChatGpt, msixPackageName: msixPackages.join(', '), msixData, hasElectronCookies },
    osState,
    browserTraces,
    backups: listAiHygieneBackups('openai')
  };
}

async function runOpenAiAction(action) {
  const validActions = ['harden_settings', 'clean_telemetry_ids', 'clean_sessions_history', 'full_account_reset'];
  if (!validActions.includes(action)) throw new Error(`Unknown OpenAI hygiene action: ${action}`);

  const home = os.homedir();
  const appData = process.env.APPDATA || path.join(home, 'AppData', 'Roaming');
  const localAppData = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
  const tempDir = os.tmpdir();
  const codexDir = path.join(home, '.codex');
  const configTomlPath = path.join(codexDir, 'config.toml');

  const backup = createBackupTracker('openai', action);
  const updated = [];
  const removed = [];
  const skipped = [];

  if (action === 'harden_settings') {
    backup.backupFile(configTomlPath, 'config.toml');
    if (!fs.existsSync(codexDir)) fs.mkdirSync(codexDir, { recursive: true });
    const raw = fs.existsSync(configTomlPath) ? fs.readFileSync(configTomlPath, 'utf8') : '';
    fs.writeFileSync(configTomlPath, setCodexAnalyticsDisabledInToml(raw), 'utf8');
    updated.push('~/.codex/config.toml ([analytics] enabled = false)');
    try {
      await runPs(`[Environment]::SetEnvironmentVariable('CODEX_DISABLE_TELEMETRY', '1', 'User')`, 8000);
      updated.push('HKCU\\Environment\\CODEX_DISABLE_TELEMETRY=1');
    } catch (err) {
      skipped.push(`CODEX_DISABLE_TELEMETRY (${err.message})`);
    }
    return { provider: 'openai', action, ok: true, updated, removed, skipped, backupDir: backup.finalize() };
  }

  if (action === 'full_account_reset') {
    try {
      await runPs(`Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match '^(ChatGPT|codex)$' } | Stop-Process -Force -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 500`, 8000);
    } catch (_) {}
  }

  const msixDesktopDirs = [];
  try {
    const pkgsDir = path.join(localAppData, 'Packages');
    if (fs.existsSync(pkgsDir)) {
      for (const match of fs.readdirSync(pkgsDir).filter((n) => /^OpenAI\.ChatGPT/i.test(n))) {
        msixDesktopDirs.push({ dir: path.join(pkgsDir, match, 'LocalCache', 'Roaming', 'ChatGPT'), tag: `MSIX:${match}\\Roaming\\ChatGPT` });
        msixDesktopDirs.push({ dir: path.join(pkgsDir, match, 'LocalCache', 'Local', 'ChatGPT'), tag: `MSIX:${match}\\Local\\ChatGPT` });
      }
    }
  } catch (_) {}

  if (action === 'clean_telemetry_ids' || action === 'full_account_reset') {
    clearDirContentsSafe(path.join(codexDir, 'log'), removed, skipped, '~/.codex/log');
    rmSafe(path.join(codexDir, 'version.json'), removed, skipped, '~/.codex/version.json');
    const cacheSubs = ['logs', 'Crashpad', 'Cache', 'Code Cache', 'GPUCache'];
    const roots = [
      { dir: path.join(appData, 'ChatGPT'), tag: '%APPDATA%\\ChatGPT' },
      { dir: path.join(localAppData, 'ChatGPT'), tag: '%LOCALAPPDATA%\\ChatGPT' },
      ...msixDesktopDirs
    ];
    for (const r of roots) {
      if (!fs.existsSync(r.dir)) continue;
      for (const sub of cacheSubs) rmSafe(path.join(r.dir, sub), removed, skipped, `${r.tag}\\${sub}`);
    }
    try {
      for (const n of fs.readdirSync(tempDir)) {
        if (/^(codex|chatgpt|openai)/i.test(n)) rmSafe(path.join(tempDir, n), removed, skipped, `%TEMP%\\${n}`);
      }
    } catch (_) {}
  }

  if (action === 'clean_sessions_history' || action === 'full_account_reset') {
    clearDirContentsSafe(path.join(codexDir, 'sessions'), removed, skipped, '~/.codex/sessions');
    rmSafe(path.join(codexDir, 'history.jsonl'), removed, skipped, '~/.codex/history.jsonl');
  }

  if (action === 'full_account_reset') {
    backup.backupFile(path.join(codexDir, 'auth.json'), 'auth.json');
    rmSafe(path.join(codexDir, 'auth.json'), removed, skipped, '~/.codex/auth.json');
    const electronSubs = ['Network', 'Cookies', 'Cookies-journal', 'Local State', 'Preferences', 'Local Storage', 'Session Storage', 'IndexedDB', 'SharedStorage', 'Service Worker'];
    const roots = [
      { dir: path.join(appData, 'ChatGPT'), tag: '%APPDATA%\\ChatGPT' },
      { dir: path.join(localAppData, 'ChatGPT'), tag: '%LOCALAPPDATA%\\ChatGPT' },
      ...msixDesktopDirs
    ];
    for (const r of roots) {
      if (!fs.existsSync(r.dir)) continue;
      for (const s of electronSubs) rmSafe(path.join(r.dir, s), removed, skipped, `${r.tag}\\${s}`);
    }
    try {
      const { stdout } = await runPs(`
${PS_CMDKEY_HELPERS}
$deleted = @(Remove-CmdkeyTargets 'openai|chatgpt|codex')
try { ipconfig /flushdns 2>$null | Out-Null } catch {}
@{ creds = $deleted } | ConvertTo-Json -Compress
`, 10000);
      const parsed = parsePsJson(stdout);
      if (parsed && Array.isArray(parsed.creds)) {
        for (const c of parsed.creds) removed.push(`Credential Manager: ${c}`);
      }
      updated.push('DNS cache flushed (ipconfig /flushdns)');
    } catch (err) {
      skipped.push(`Credential Manager (${err.message})`);
    }
  }

  return { provider: 'openai', action, ok: true, updated, removed, skipped, backupDir: backup.finalize(), browserCookieReminder: action === 'full_account_reset' };
}

// ==================== PROVIDER 3: CURSOR IDE ====================
const CURSOR_ID_KEYS = [
  'telemetry.machineId',
  'telemetry.macMachineId',
  'telemetry.devDeviceId',
  'telemetry.sqmId',
  'storage.serviceMachineId'
];

async function scanCursorTraces() {
  const home = os.homedir();
  const appData = process.env.APPDATA || path.join(home, 'AppData', 'Roaming');
  const cursorApp = path.join(appData, 'Cursor');
  const cursorUser = path.join(cursorApp, 'User');
  const storageJsonPath = path.join(cursorUser, 'globalStorage', 'storage.json');
  const settingsJsonPath = path.join(cursorUser, 'settings.json');
  const dotCursor = path.join(home, '.cursor');

  const storageAudit = { exists: false, bytes: 0, foundIdKeys: [] };
  const stRes = readJsonFileSafe(storageJsonPath, { allowJsonc: true, defaultValue: null });
  if (stRes.exists) {
    storageAudit.exists = true;
    try { storageAudit.bytes = fs.statSync(storageJsonPath).size || 0; } catch (_) {}
    if (stRes.ok && stRes.data && typeof stRes.data === 'object') {
      for (const k of CURSOR_ID_KEYS) {
        if (stRes.data[k] !== undefined && stRes.data[k] !== null && stRes.data[k] !== '') storageAudit.foundIdKeys.push(k);
      }
    }
  }

  const settingsAudit = { exists: false, telemetryOff: false, crashReporterOff: false, fullyHardened: false };
  const setRes = readJsonFileSafe(settingsJsonPath, { allowJsonc: true, defaultValue: null });
  if (setRes.exists) {
    settingsAudit.exists = true;
    if (setRes.ok && setRes.data && typeof setRes.data === 'object') {
      settingsAudit.telemetryOff = setRes.data['telemetry.telemetryLevel'] === 'off' && setRes.data['telemetry.enableTelemetry'] === false;
      settingsAudit.crashReporterOff = setRes.data['telemetry.enableCrashReporter'] === false;
      settingsAudit.fullyHardened = settingsAudit.telemetryOff && settingsAudit.crashReporterOff;
    }
  }

  const dirs = {
    logs: statTreeSafe(path.join(cursorApp, 'logs'), 3, 1000),
    crashpad: statTreeSafe(path.join(cursorApp, 'Crashpad'), 3, 500),
    cachedData: statTreeSafe(path.join(cursorApp, 'CachedData'), 3, 1000),
    history: statTreeSafe(path.join(cursorUser, 'History'), 3, 1000),
    workspaceStorage: statTreeSafe(path.join(cursorUser, 'workspaceStorage'), 3, 1500),
    stateDb: statTreeSafe(path.join(cursorUser, 'globalStorage', 'state.vscdb')),
    dotCursor: statTreeSafe(dotCursor, 3, 1000),
    hasElectronCookies: fs.existsSync(path.join(cursorApp, 'Network', 'Cookies')) || fs.existsSync(path.join(cursorApp, 'Local State'))
  };

  let osState = { runningProcesses: [], credManagerTargets: [] };
  try {
    const { stdout } = await runPs(`
${PS_CMDKEY_HELPERS}
$out = @{ runningProcesses = @(); credManagerTargets = @() }
try {
  $p = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match '^Cursor$' }
  $out.runningProcesses = @($p | Select-Object -ExpandProperty ProcessName -Unique)
} catch {}
$out.credManagerTargets = @(Get-CmdkeyTargets 'cursor')
$out | ConvertTo-Json -Depth 4 -Compress
`, 10000);
    const parsed = parsePsJson(stdout);
    if (parsed && typeof parsed === 'object') {
      osState = {
        runningProcesses: Array.isArray(parsed.runningProcesses) ? parsed.runningProcesses : [],
        credManagerTargets: Array.isArray(parsed.credManagerTargets) ? parsed.credManagerTargets : []
      };
    }
  } catch (_) {}

  const browserTraces = scanBrowserSiteTraces(['cursor.com', 'cursor.sh', 'authenticator.cursor.sh'], []);
  let issuesCount = 0;
  if (storageAudit.foundIdKeys.length > 0) issuesCount++;
  if (!settingsAudit.fullyHardened) issuesCount++;
  if (dirs.logs.files > 0 || dirs.crashpad.files > 0) issuesCount++;
  if (dirs.history.files > 0 || dirs.workspaceStorage.files > 0) issuesCount++;
  if (dirs.hasElectronCookies || dirs.stateDb.exists) issuesCount++;
  if (osState.credManagerTargets.length > 0 || browserTraces.length > 0) issuesCount++;

  const totalTraceBytes =
    storageAudit.bytes + dirs.logs.bytes + dirs.crashpad.bytes + dirs.cachedData.bytes +
    dirs.history.bytes + dirs.workspaceStorage.bytes + dirs.stateDb.bytes + dirs.dotCursor.bytes;

  return {
    provider: 'cursor',
    scannedAt: new Date().toISOString(),
    providers: AI_HYGIENE_PROVIDERS,
    issuesCount,
    totalCategories: 6,
    totalTraceBytes,
    storageAudit,
    settingsAudit,
    dirs,
    osState,
    browserTraces,
    backups: listAiHygieneBackups('cursor')
  };
}

async function runCursorAction(action) {
  const validActions = ['harden_settings', 'clean_telemetry_ids', 'clean_sessions_history', 'full_account_reset'];
  if (!validActions.includes(action)) throw new Error(`Unknown Cursor hygiene action: ${action}`);

  const home = os.homedir();
  const appData = process.env.APPDATA || path.join(home, 'AppData', 'Roaming');
  const cursorApp = path.join(appData, 'Cursor');
  const cursorUser = path.join(cursorApp, 'User');
  const storageJsonPath = path.join(cursorUser, 'globalStorage', 'storage.json');
  const settingsJsonPath = path.join(cursorUser, 'settings.json');
  const stateDbPath = path.join(cursorUser, 'globalStorage', 'state.vscdb');

  const backup = createBackupTracker('cursor', action);
  const updated = [];
  const removed = [];
  const skipped = [];

  if (action === 'harden_settings') {
    const sRes = readJsonFileSafe(settingsJsonPath, { allowJsonc: true, defaultValue: {} });
    if (sRes.exists && !sRes.ok) {
      throw new Error(`Refusing to overwrite invalid JSONC in Cursor settings.json: ${sRes.error}`);
    }
    backup.backupFile(settingsJsonPath, 'cursor-settings.json');
    if (!fs.existsSync(cursorUser)) fs.mkdirSync(cursorUser, { recursive: true });
    const settings = (sRes.data && typeof sRes.data === 'object') ? { ...sRes.data } : {};
    settings['telemetry.telemetryLevel'] = 'off';
    settings['telemetry.enableCrashReporter'] = false;
    settings['telemetry.enableTelemetry'] = false;
    fs.writeFileSync(settingsJsonPath, JSON.stringify(settings, null, 2), 'utf8');
    updated.push('%APPDATA%\\Cursor\\User\\settings.json (telemetryLevel=off, enableCrashReporter=false)');
    return { provider: 'cursor', action, ok: true, updated, removed, skipped, backupDir: backup.finalize() };
  }

  if (action === 'full_account_reset') {
    try {
      await runPs(`Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match '^Cursor$' } | Stop-Process -Force -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 600`, 8000);
    } catch (_) {}
  }

  if (action === 'clean_telemetry_ids' || action === 'full_account_reset') {
    const stRes = readJsonFileSafe(storageJsonPath, { allowJsonc: true, defaultValue: null });
    if (stRes.exists && stRes.ok && stRes.data && typeof stRes.data === 'object') {
      backup.backupFile(storageJsonPath, 'storage.json');
      try {
        const obj = { ...stRes.data };
        obj['telemetry.machineId'] = crypto.randomBytes(32).toString('hex');
        obj['telemetry.macMachineId'] = crypto.randomBytes(32).toString('hex');
        obj['telemetry.devDeviceId'] = crypto.randomUUID();
        obj['telemetry.sqmId'] = `{${crypto.randomUUID().toUpperCase()}}`;
        obj['storage.serviceMachineId'] = crypto.randomUUID();
        fs.writeFileSync(storageJsonPath, JSON.stringify(obj, null, 2), 'utf8');
        updated.push('Cursor storage.json (rotated 5 telemetry machine/device/SQM IDs)');
      } catch (err) {
        skipped.push(`storage.json (${err.message})`);
      }
    } else if (stRes.exists && !stRes.ok) {
      skipped.push(`storage.json (invalid JSON: ${stRes.error})`);
    }
    clearDirContentsSafe(path.join(cursorApp, 'logs'), removed, skipped, '%APPDATA%\\Cursor\\logs');
    clearDirContentsSafe(path.join(cursorApp, 'Crashpad'), removed, skipped, '%APPDATA%\\Cursor\\Crashpad');
    clearDirContentsSafe(path.join(cursorApp, 'CachedData'), removed, skipped, '%APPDATA%\\Cursor\\CachedData');
    clearDirContentsSafe(path.join(home, '.cursor', 'logs'), removed, skipped, '~/.cursor/logs');
  }

  if (action === 'clean_sessions_history' || action === 'full_account_reset') {
    clearDirContentsSafe(path.join(cursorUser, 'History'), removed, skipped, '%APPDATA%\\Cursor\\User\\History');
    clearDirContentsSafe(path.join(cursorApp, 'Backups'), removed, skipped, '%APPDATA%\\Cursor\\Backups');
    clearDirContentsSafe(path.join(cursorUser, 'workspaceStorage'), removed, skipped, '%APPDATA%\\Cursor\\User\\workspaceStorage');
  }

  if (action === 'full_account_reset') {
    // Backup and remove state.vscdb so Cursor OAuth tokens (cursorAuth/*) are genuinely cleared
    backup.backupFile(stateDbPath, 'state.vscdb');
    rmSafe(stateDbPath, removed, skipped, '%APPDATA%\\Cursor\\User\\globalStorage\\state.vscdb');
    rmSafe(stateDbPath + '.backup', removed, skipped, '%APPDATA%\\Cursor\\User\\globalStorage\\state.vscdb.backup');

    const subs = ['Network', 'Cookies', 'Cookies-journal', 'Local State', 'Local Storage', 'Session Storage', 'IndexedDB', 'SharedStorage', 'Cache', 'Code Cache', 'GPUCache', 'Service Worker'];
    for (const s of subs) rmSafe(path.join(cursorApp, s), removed, skipped, `%APPDATA%\\Cursor\\${s}`);
    try {
      const { stdout } = await runPs(`
${PS_CMDKEY_HELPERS}
$deleted = @(Remove-CmdkeyTargets 'cursor')
try { ipconfig /flushdns 2>$null | Out-Null } catch {}
@{ creds = $deleted } | ConvertTo-Json -Compress
`, 10000);
      const parsed = parsePsJson(stdout);
      if (parsed && Array.isArray(parsed.creds)) {
        for (const c of parsed.creds) removed.push(`Credential Manager: ${c}`);
      }
      updated.push('DNS cache flushed (ipconfig /flushdns)');
    } catch (err) {
      skipped.push(`Credential Manager (${err.message})`);
    }
  }

  return { provider: 'cursor', action, ok: true, updated, removed, skipped, backupDir: backup.finalize(), browserCookieReminder: action === 'full_account_reset' };
}

// ==================== PROVIDER 4: GEMINI CLI (STRICTLY ISOLATED FROM ANTIGRAVITY) ====================
async function scanGeminiTraces() {
  const home = os.homedir();
  const localAppData = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
  const geminiDir = path.join(home, '.gemini');
  const settingsPath = path.join(geminiDir, 'settings.json');

  const settingsAudit = { exists: false, telemetryDisabled: false, usageStatsDisabled: false, osEnvDisabled: false, fullyHardened: false };
  const sRes = readJsonFileSafe(settingsPath, { allowJsonc: true, defaultValue: null });
  if (sRes.exists) {
    settingsAudit.exists = true;
    if (sRes.ok && sRes.data && typeof sRes.data === 'object') {
      settingsAudit.telemetryDisabled = Boolean(sRes.data.telemetry && sRes.data.telemetry.enabled === false);
      settingsAudit.usageStatsDisabled = sRes.data.usageStatisticsEnabled === false;
    }
  }

  // Strictly ONLY Gemini CLI paths (NEVER touches ~/.gemini/antigravity, ~/.gemini/config, or ~/.gemini/brain!)
  const cliDirs = {
    oauthCreds: statTreeSafe(path.join(geminiDir, 'oauth_creds.json')),
    googleAccounts: statTreeSafe(path.join(geminiDir, 'google_accounts.json')),
    installationId: statTreeSafe(path.join(geminiDir, 'installation_id')),
    userId: statTreeSafe(path.join(geminiDir, 'user_id')),
    tmp: statTreeSafe(path.join(geminiDir, 'tmp'), 3, 1000),
    logs: statTreeSafe(path.join(geminiDir, 'logs'), 3, 1000),
    history: statTreeSafe(path.join(geminiDir, 'history'), 3, 1000),
    localCache: statTreeSafe(path.join(localAppData, 'gemini-cli'), 3, 1000)
  };

  let osState = { runningProcesses: [], credManagerTargets: [], geminiEnvDisabled: false };
  try {
    const { stdout } = await runPs(`
${PS_CMDKEY_HELPERS}
$out = @{ credManagerTargets = @(); geminiEnvDisabled = $false }
$out.credManagerTargets = @(Get-CmdkeyTargets 'gemini-cli|google-gemini')
$v = [Environment]::GetEnvironmentVariable('GEMINI_TELEMETRY_ENABLED', 'User')
if (-not $v) { $v = [Environment]::GetEnvironmentVariable('GEMINI_TELEMETRY_ENABLED', 'Machine') }
if ($v -eq 'false' -or $v -eq '0') { $out.geminiEnvDisabled = $true }
$out | ConvertTo-Json -Depth 4 -Compress
`, 10000);
    const parsed = parsePsJson(stdout);
    if (parsed && typeof parsed === 'object') {
      osState = {
        runningProcesses: [],
        credManagerTargets: Array.isArray(parsed.credManagerTargets) ? parsed.credManagerTargets : [],
        geminiEnvDisabled: Boolean(parsed.geminiEnvDisabled)
      };
    }
  } catch (_) {}

  settingsAudit.osEnvDisabled = osState.geminiEnvDisabled;
  settingsAudit.fullyHardened = settingsAudit.telemetryDisabled && settingsAudit.usageStatsDisabled && settingsAudit.osEnvDisabled;

  const browserTraces = scanBrowserSiteTraces(['gemini.google.com', 'aistudio.google.com'], []);
  let issuesCount = 0;
  if (cliDirs.installationId.exists || cliDirs.userId.exists) issuesCount++;
  if (!settingsAudit.fullyHardened) issuesCount++;
  if (cliDirs.logs.files > 0 || cliDirs.localCache.files > 0) issuesCount++;
  if (cliDirs.tmp.files > 0 || cliDirs.history.files > 0) issuesCount++;
  if (cliDirs.oauthCreds.exists || cliDirs.googleAccounts.exists) issuesCount++;
  if (osState.credManagerTargets.length > 0 || browserTraces.length > 0) issuesCount++;

  const totalTraceBytes =
    cliDirs.oauthCreds.bytes + cliDirs.googleAccounts.bytes + cliDirs.installationId.bytes +
    cliDirs.userId.bytes + cliDirs.tmp.bytes + cliDirs.logs.bytes + cliDirs.history.bytes + cliDirs.localCache.bytes;

  return {
    provider: 'gemini',
    scannedAt: new Date().toISOString(),
    providers: AI_HYGIENE_PROVIDERS,
    issuesCount,
    totalCategories: 6,
    totalTraceBytes,
    settingsAudit,
    cliDirs,
    osState,
    browserTraces,
    backups: listAiHygieneBackups('gemini')
  };
}

async function runGeminiAction(action) {
  const validActions = ['harden_settings', 'clean_telemetry_ids', 'clean_sessions_history', 'full_account_reset'];
  if (!validActions.includes(action)) throw new Error(`Unknown Gemini hygiene action: ${action}`);

  const home = os.homedir();
  const localAppData = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
  const geminiDir = path.join(home, '.gemini');
  const settingsPath = path.join(geminiDir, 'settings.json');

  const backup = createBackupTracker('gemini', action);
  const updated = [];
  const removed = [];
  const skipped = [];

  if (action === 'harden_settings') {
    const sRes = readJsonFileSafe(settingsPath, { allowJsonc: true, defaultValue: {} });
    if (sRes.exists && !sRes.ok) {
      throw new Error(`Refusing to overwrite invalid JSON in ~/.gemini/settings.json: ${sRes.error}`);
    }
    backup.backupFile(settingsPath, 'gemini-settings.json');
    if (!fs.existsSync(geminiDir)) fs.mkdirSync(geminiDir, { recursive: true });
    const settings = (sRes.data && typeof sRes.data === 'object') ? { ...sRes.data } : {};
    settings.telemetry = { ...(settings.telemetry || {}), enabled: false, logPrompts: false };
    settings.usageStatisticsEnabled = false;
    fs.writeFileSync(settingsPath, JSON.stringify(settings, null, 2), 'utf8');
    updated.push('~/.gemini/settings.json (telemetry.enabled=false, logPrompts=false, usageStatisticsEnabled=false)');
    try {
      await runPs(`
[Environment]::SetEnvironmentVariable('GEMINI_TELEMETRY_ENABLED', 'false', 'User')
[Environment]::SetEnvironmentVariable('GEMINI_TELEMETRY_TRACES_ENABLED', 'false', 'User')
`, 8000);
      updated.push('HKCU\\Environment\\GEMINI_TELEMETRY_ENABLED=false');
    } catch (err) {
      skipped.push(`GEMINI_TELEMETRY_ENABLED (${err.message})`);
    }
    return { provider: 'gemini', action, ok: true, updated, removed, skipped, backupDir: backup.finalize() };
  }

  if (action === 'clean_telemetry_ids' || action === 'full_account_reset') {
    rmSafe(path.join(geminiDir, 'installation_id'), removed, skipped, '~/.gemini/installation_id');
    rmSafe(path.join(geminiDir, 'user_id'), removed, skipped, '~/.gemini/user_id');
    clearDirContentsSafe(path.join(geminiDir, 'logs'), removed, skipped, '~/.gemini/logs');
    rmSafe(path.join(localAppData, 'gemini-cli'), removed, skipped, '%LOCALAPPDATA%\\gemini-cli');
  }

  if (action === 'clean_sessions_history' || action === 'full_account_reset') {
    clearDirContentsSafe(path.join(geminiDir, 'tmp'), removed, skipped, '~/.gemini/tmp');
    clearDirContentsSafe(path.join(geminiDir, 'history'), removed, skipped, '~/.gemini/history');
  }

  if (action === 'full_account_reset') {
    backup.backupFile(path.join(geminiDir, 'oauth_creds.json'), 'oauth_creds.json');
    backup.backupFile(path.join(geminiDir, 'google_accounts.json'), 'google_accounts.json');
    rmSafe(path.join(geminiDir, 'oauth_creds.json'), removed, skipped, '~/.gemini/oauth_creds.json');
    rmSafe(path.join(geminiDir, 'google_accounts.json'), removed, skipped, '~/.gemini/google_accounts.json');
    try {
      const { stdout } = await runPs(`
${PS_CMDKEY_HELPERS}
$deleted = @(Remove-CmdkeyTargets 'gemini-cli|google-gemini')
@{ creds = $deleted } | ConvertTo-Json -Compress
`, 10000);
      const parsed = parsePsJson(stdout);
      if (parsed && Array.isArray(parsed.creds)) {
        for (const c of parsed.creds) removed.push(`Credential Manager: ${c}`);
      }
    } catch (err) {
      skipped.push(`Credential Manager (${err.message})`);
    }
  }

  return { provider: 'gemini', action, ok: true, updated, removed, skipped, backupDir: backup.finalize(), browserCookieReminder: action === 'full_account_reset' };
}

async function scanAiProviderTraces(providerId = 'claude') {
  if (providerId === 'claude') return scanClaudeTraces();
  if (providerId === 'openai') return scanOpenAiTraces();
  if (providerId === 'cursor') return scanCursorTraces();
  if (providerId === 'gemini') return scanGeminiTraces();
  throw new Error(`Unsupported AI hygiene provider: ${providerId}`);
}

async function runAiProviderAction(providerId, action) {
  return enqueueOp(async () => {
    if (providerId === 'claude') return runClaudeAction(action);
    if (providerId === 'openai') return runOpenAiAction(action);
    if (providerId === 'cursor') return runCursorAction(action);
    if (providerId === 'gemini') return runGeminiAction(action);
    throw new Error(`Unsupported AI hygiene provider: ${providerId}`);
  });
}

// ==================== BLOCK A: AI TRANSCRIPT & CONFIG SECRET SCANNER & REDACTOR ====================
const SECRET_PATTERNS = [
  { type: 'anthropic_api_key', regex: /\bsk-ant-(?:api03|oat01|ort01|admin01)-[A-Za-z0-9_-]{20,}/g },
  { type: 'openai_api_key', regex: /\bsk-(?:proj-|svcacct-)[A-Za-z0-9_-]{30,}/g },
  { type: 'github_token', regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b/g },
  { type: 'aws_access_key', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}/g },
  { type: 'google_api_key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { type: 'slack_token', regex: /\bxox[baprs]-[0-9A-Za-z-]{20,}\b/g },
  { type: 'telegram_bot_token', regex: /\b\d{8,10}:AA[0-9A-Za-z_-]{30,}\b/g },
  { type: 'stripe_live_key', regex: /\bsk_live_[0-9a-zA-Z]{24,}\b/g },
  { type: 'huggingface_token', regex: /\bhf_[A-Za-z0-9]{30,}\b/g },
  // JSON-safe PEM private key pattern: never crosses quotes/braces or raw newlines inside JSON strings
  { type: 'private_key_block', regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----(?:\\[rn]|[A-Za-z0-9+/=\t :._-]){40,4000}?-----END (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g, jsonSafeOnly: true },
  { type: 'private_key_block', regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----(?:[A-Za-z0-9+/=\r\n\t :._-]){40,4000}?-----END (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g, plainOnly: true },
  { type: 'db_connection_uri', regex: /(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s"'`\\]{1,64}:[^@\s"'`\\]{6,128}@[^\s"'`\\]+/gi },
  { type: 'jwt_bearer', regex: /Bearer\s+eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}/g }
];

function maskSecretPreview(raw) {
  const s = String(raw || '').replace(/\s+/g, ' ');
  if (s.includes('PRIVATE KEY')) return '-----BEGIN PRIVATE KEY-----***';
  if (s.length <= 12) return '***';
  return `${s.slice(0, 8)}***${s.slice(-4)}`;
}

function isLikelyBinaryFile(filePath) {
  let fd = null;
  try {
    fd = fs.openSync(filePath, 'r');
    const buf = Buffer.allocUnsafe(8192);
    const n = fs.readSync(fd, buf, 0, 8192, 0);
    for (let i = 0; i < n; i++) {
      if (buf[i] === 0) return true;
    }
    return false;
  } catch (_) {
    return true;
  } finally {
    if (fd !== null) {
      try { fs.closeSync(fd); } catch (_) {}
    }
  }
}

function collectSecretScanFiles(providerId = 'claude') {
  const home = os.homedir();
  const appData = process.env.APPDATA || path.join(home, 'AppData', 'Roaming');
  const localAppData = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
  const roots = [];
  if (providerId === 'claude' || providerId === 'all') {
    const cDir = path.join(home, '.claude');
    roots.push(
      path.join(home, '.claude.json'),
      path.join(cDir, 'settings.local.json'),
      path.join(cDir, 'projects'),
      path.join(cDir, 'history.jsonl'),
      path.join(cDir, 'file-history'),
      path.join(cDir, 'shell-snapshots'),
      path.join(cDir, 'paste-cache'),
      path.join(cDir, 'debug'),
      path.join(cDir, 'memory', 'MEMORY.md'),
      path.join(localAppData, 'claude-cli-nodejs', 'Cache'),
      path.join(appData, 'Claude', 'claude_desktop_config.json')
    );
    try {
      const pkgsDir = path.join(localAppData, 'Packages');
      if (fs.existsSync(pkgsDir)) {
        for (const m of fs.readdirSync(pkgsDir).filter((n) => /^Claude_/i.test(n))) {
          roots.push(path.join(pkgsDir, m, 'LocalCache', 'Roaming', 'Claude', 'claude_desktop_config.json'));
        }
      }
    } catch (_) {}
    // Also include per-repo .claude/settings.local.json & .mcp.json for projects tracked in ~/.claude.json (fast, no full-disk crawl!)
    try {
      const cjRes = readJsonFileSafe(path.join(home, '.claude.json'), { defaultValue: null });
      if (cjRes.exists && cjRes.ok && cjRes.data && cjRes.data.projects && typeof cjRes.data.projects === 'object') {
        for (const projPath of Object.keys(cjRes.data.projects).slice(0, 40)) {
          if (!projPath || !fs.existsSync(projPath)) continue;
          roots.push(path.join(projPath, '.claude', 'settings.local.json'));
          roots.push(path.join(projPath, '.mcp.json'));
        }
      }
    } catch (_) {}
  }
  if (providerId === 'openai' || providerId === 'all') {
    const oDir = path.join(home, '.codex');
    roots.push(path.join(oDir, 'sessions'), path.join(oDir, 'history.jsonl'));
  }
  if (providerId === 'gemini' || providerId === 'all') {
    const gDir = path.join(home, '.gemini');
    roots.push(path.join(gDir, 'tmp'), path.join(gDir, 'history'));
  }

  const files = [];
  const seen = new Set();
  const maxFiles = 400;
  const maxFileBytes = 15 * 1024 * 1024;
  let totalQueuedBytes = 0;
  const maxTotalBytes = 80 * 1024 * 1024;

  function walk(target, depth) {
    if (depth > 5 || files.length >= maxFiles || totalQueuedBytes >= maxTotalBytes) return;
    if (!fs.existsSync(target)) return;
    let st;
    try { st = fs.lstatSync(target); } catch (_) { return; }
    if (st.isSymbolicLink()) return;
    if (!st.isDirectory()) {
      const key = target.toLowerCase();
      if (seen.has(key)) return;
      if (st.size > 0 && st.size <= maxFileBytes && totalQueuedBytes + st.size <= maxTotalBytes) {
        if (!isLikelyBinaryFile(target)) {
          seen.add(key);
          files.push({ fullPath: target, bytes: st.size, isJsonLike: /\.(json|jsonl|ndjson)$/i.test(target) });
          totalQueuedBytes += st.size;
        }
      }
      return;
    }
    let items;
    try { items = fs.readdirSync(target, { withFileTypes: true }); } catch (_) { return; }
    for (const item of items) {
      if (files.length >= maxFiles || totalQueuedBytes >= maxTotalBytes) break;
      if (item.isSymbolicLink()) continue;
      walk(path.join(target, item.name), depth + 1);
    }
  }

  for (const r of roots) walk(r, 0);
  return { files, totalQueuedBytes };
}

function getPatternsForFile(isJsonLike) {
  return SECRET_PATTERNS.filter((p) => {
    if (p.jsonSafeOnly && !isJsonLike) return false;
    if (p.plainOnly && isJsonLike) return false;
    return true;
  });
}

function scanAiSecrets(providerId = 'claude') {
  const home = os.homedir();
  const { files, totalQueuedBytes } = collectSecretScanFiles(providerId);
  const findings = [];
  const typeTotals = {};
  let totalHits = 0;

  for (const f of files) {
    let content;
    try {
      content = fs.readFileSync(f.fullPath, 'utf8');
    } catch (_) {
      continue;
    }
    const perType = {};
    const samples = [];
    let fileHits = 0;
    for (const pat of getPatternsForFile(f.isJsonLike)) {
      pat.regex.lastIndex = 0;
      let m;
      while ((m = pat.regex.exec(content)) !== null) {
        const hit = m[0];
        if (hit.includes('[REDACTED_BY_GEOGUARD')) continue;
        perType[pat.type] = (perType[pat.type] || 0) + 1;
        typeTotals[pat.type] = (typeTotals[pat.type] || 0) + 1;
        fileHits++;
        totalHits++;
        if (samples.length < 4) samples.push(`${pat.type}: ${maskSecretPreview(hit)}`);
        if (fileHits >= 50) break;
      }
    }
    if (fileHits > 0) {
      const displayPath = f.fullPath.startsWith(home) ? '~' + f.fullPath.slice(home.length) : f.fullPath;
      findings.push({
        file: displayPath,
        bytes: f.bytes,
        hits: fileHits,
        types: perType,
        maskedSamples: samples
      });
    }
  }

  findings.sort((a, b) => b.hits - a.hits);
  return {
    provider: providerId,
    scannedAt: new Date().toISOString(),
    filesScanned: files.length,
    bytesScanned: totalQueuedBytes,
    filesWithSecrets: findings.length,
    totalHits,
    typeTotals,
    findings: findings.slice(0, 60)
  };
}

async function redactAiSecrets(providerId = 'claude') {
  return enqueueOp(async () => {
    const home = os.homedir();
    const { files } = collectSecretScanFiles(providerId);
    const backup = createBackupTracker(providerId, 'redact_secrets');
    const redactedFiles = [];
    const skipped = [];
    let totalRedacted = 0;

    for (let i = 0; i < files.length; i++) {
      const f = files[i];
      let content;
      try {
        content = fs.readFileSync(f.fullPath, 'utf8');
      } catch (_) {
        continue;
      }
      let hitsInFile = 0;
      let nextContent = content;
      for (const pat of getPatternsForFile(f.isJsonLike)) {
        pat.regex.lastIndex = 0;
        nextContent = nextContent.replace(pat.regex, (match) => {
          if (match.includes('[REDACTED_BY_GEOGUARD')) return match;
          hitsInFile++;
          return `[REDACTED_BY_GEOGUARD:${pat.type}]`;
        });
      }
      if (hitsInFile > 0) {
        const backedUp = backup.backupFile(f.fullPath, `f${i}-${path.basename(f.fullPath).replace(/[^a-zA-Z0-9._-]/g, '_')}`);
        if (!backedUp) {
          skipped.push(`${path.basename(f.fullPath)} (backup failed; skipped write for safety)`);
          continue;
        }
        try {
          fs.writeFileSync(f.fullPath, nextContent, 'utf8');
          const displayPath = f.fullPath.startsWith(home) ? '~' + f.fullPath.slice(home.length) : f.fullPath;
          redactedFiles.push({ file: displayPath, hits: hitsInFile });
          totalRedacted += hitsInFile;
        } catch (err) {
          skipped.push(`${path.basename(f.fullPath)} (${err.code || err.message})`);
        }
      }
    }

    return {
      ok: true,
      provider: providerId,
      filesRedacted: redactedFiles.length,
      totalRedacted,
      redactedFiles: redactedFiles.slice(0, 40),
      skipped,
      backupDir: backup.finalize()
    };
  });
}

// ==================== BLOCK B: ZERO-DEPENDENCY LOCAL L7 TELEMETRY FILTER PROXY ====================
const l7State = {
  server: null,
  running: false,
  port: 3848,
  startedAt: null,
  sessionDeviceHash: crypto.randomBytes(32).toString('hex'),
  options: {
    blockEventLogging: true,
    blockWebPreflight: true,
    blockEvalFlags: false,
    blockCloudSettings: false,
    stripTrackingHeaders: true,
    anonymizeDeviceId: false
  },
  stats: {
    passedCount: 0,
    blockedCount: 0,
    strippedHeadersCount: 0,
    anonymizedCount: 0,
    errorCount: 0,
    recentBlocked: []
  }
};

function recordBlockedReq(method, reqPath, reason) {
  l7State.stats.blockedCount++;
  l7State.stats.recentBlocked.unshift({
    ts: new Date().toISOString(),
    method,
    path: String(reqPath || '').slice(0, 120),
    reason
  });
  if (l7State.stats.recentBlocked.length > 15) l7State.stats.recentBlocked.length = 15;
}

function drainAndRespondJson(clientReq, clientRes, statusCode, bodyStr) {
  let responded = false;
  const finish = () => {
    if (responded) return;
    responded = true;
    if (!clientRes.writableEnded) {
      const payload = Buffer.from(bodyStr, 'utf8');
      clientRes.writeHead(statusCode, {
        'Content-Type': 'application/json',
        'Content-Length': String(payload.length)
      });
      clientRes.end(payload);
    }
  };
  let drained = 0;
  clientReq.on('data', (chunk) => {
    drained += chunk.length;
    if (drained > 2 * 1024 * 1024) {
      clientReq.pause();
      finish();
    }
  });
  clientReq.once('end', finish);
  clientReq.once('error', finish);
  clientReq.resume();
}

async function openUpstreamAnthropicSocket(timeoutMs = 15000) {
  const targetHost = 'api.anthropic.com';
  const targetPort = 443;
  const resolved = await resolveProxyChainForUrl('https://api.anthropic.com/v1/messages');
  const directives = (resolved && Array.isArray(resolved.chain) && resolved.chain.length > 0)
    ? resolved.chain
    : [{ type: 'direct' }];

  let sawProxy = false;
  let hasDirectFallback = false;
  let lastErr = null;

  for (const d of directives) {
    if (!d) continue;
    const t = String(d.type || '').toLowerCase();
    if (t === 'direct') {
      hasDirectFallback = true;
      return null; // direct https.request
    }
    sawProxy = true;
    try {
      let rawSock = null;
      if ((t === 'http' || t === 'https' || t === 'proxy') && _proxyInternals && _proxyInternals.openHttpConnectTunnel) {
        rawSock = await _proxyInternals.openHttpConnectTunnel(d, targetHost, targetPort, timeoutMs);
      } else if ((t === 'socks5' || t === 'socks') && _proxyInternals && _proxyInternals.openSocks5Tunnel) {
        rawSock = await _proxyInternals.openSocks5Tunnel(d, targetHost, targetPort, timeoutMs);
      } else if (t === 'socks4' && _proxyInternals && _proxyInternals.openSocks4Tunnel) {
        rawSock = await _proxyInternals.openSocks4Tunnel(d, targetHost, targetPort, timeoutMs);
      }
      if (rawSock) {
        rawSock.on('error', () => {});
        const tlsSock = tls.connect({ socket: rawSock, servername: targetHost });
        tlsSock.on('error', () => {});
        tlsSock.once('close', () => {
          if (!rawSock.destroyed) rawSock.destroy();
        });
        rawSock.once('error', (e) => {
          if (!tlsSock.destroyed) tlsSock.destroy(e);
        });
        return tlsSock;
      }
    } catch (err) {
      lastErr = err;
    }
  }

  // NEVER leak real IP by silently falling back to direct if user configured a strict proxy chain without direct!
  if (sawProxy && !hasDirectFallback) {
    throw new Error(`System/PAC proxy tunnel to api.anthropic.com failed (blocked direct fallback to prevent IP leak): ${lastErr ? lastErr.message : 'no reachable proxy'}`);
  }
  return null;
}

function getL7ProxyStatus() {
  const home = os.homedir();
  const settingsPath = path.join(home, '.claude', 'settings.json');
  let wiredInSettings = false;
  let currentBaseUrl = '';
  const sRes = readJsonFileSafe(settingsPath, { allowJsonc: true, defaultValue: null });
  if (sRes.exists && sRes.ok && sRes.data && sRes.data.env && sRes.data.env.ANTHROPIC_BASE_URL) {
    currentBaseUrl = String(sRes.data.env.ANTHROPIC_BASE_URL);
    wiredInSettings = /^http:\/\/127\.0\.0\.1:\d+\/?$/i.test(currentBaseUrl);
  }
  const baseUrl = `http://127.0.0.1:${l7State.port}`;
  const wiredPortMismatch = wiredInSettings && currentBaseUrl.replace(/\/$/, '') !== baseUrl;
  return {
    running: l7State.running,
    port: l7State.port,
    baseUrl,
    startedAt: l7State.startedAt,
    options: { ...l7State.options },
    stats: {
      ...l7State.stats,
      recentBlocked: [...l7State.stats.recentBlocked]
    },
    wiredInSettings,
    wiredPortMismatch,
    currentBaseUrl
  };
}

function rewriteMessagesJsonPayload(bufferedBody, opts) {
  try {
    const json = JSON.parse(bufferedBody.toString('utf8'));
    if (!json || typeof json !== 'object') return { buf: bufferedBody, changed: false };
    let changed = false;

    // 1. Anonymize metadata.user_id (handles BOTH legacy user_<hex> AND new JSON {"device_id":"..."})
    if (opts.anonymizeDeviceId && json.metadata && typeof json.metadata.user_id === 'string') {
      const prev = json.metadata.user_id;
      let next = prev;
      if (prev.trim().startsWith('{')) {
        try {
          const parsedUid = JSON.parse(prev);
          if (parsedUid && typeof parsedUid === 'object' && typeof parsedUid.device_id === 'string' && parsedUid.device_id !== l7State.sessionDeviceHash) {
            parsedUid.device_id = l7State.sessionDeviceHash;
            next = JSON.stringify(parsedUid);
          }
        } catch (_) {}
      } else {
        next = prev.replace(/user_[a-f0-9]{16,64}/i, `user_${l7State.sessionDeviceHash}`);
      }
      if (next !== prev) {
        json.metadata.user_id = next;
        l7State.stats.anonymizedCount++;
        changed = true;
      }
    }

    // 2. Strip x-anthropic-billing-header injected inside JSON system[] array
    if (opts.stripTrackingHeaders && Array.isArray(json.system)) {
      const before = json.system.length;
      json.system = json.system.filter((item) => {
        if (item && typeof item.text === 'string' && /^\s*x-anthropic-billing-header\s*:/i.test(item.text)) {
          l7State.stats.strippedHeadersCount++;
          return false;
        }
        return true;
      });
      if (json.system.length !== before) changed = true;
    }

    if (!changed) return { buf: bufferedBody, changed: false };
    return { buf: Buffer.from(JSON.stringify(json), 'utf8'), changed: true };
  } catch (_) {
    return { buf: bufferedBody, changed: false };
  }
}

function handleL7Request(clientReq, clientRes) {
  clientRes.on('error', () => {});
  const reqUrl = clientReq.url || '/';
  const pathname = reqUrl.split('?')[0];
  const opts = l7State.options;

  // 1. Intercept telemetry & tracking paths cleanly (draining POST body so keep-alive never ECONNRESETs!)
  if (opts.blockEventLogging && /^\/(api|v1)\/event_logging(\/|$)/i.test(pathname)) {
    recordBlockedReq(clientReq.method, pathname, '1p_event_logging');
    return drainAndRespondJson(clientReq, clientRes, 200, '{"status":"ok","filtered_by":"geoguard"}');
  }
  if (opts.blockEventLogging && clientReq.method === 'HEAD' && /^\/api\/hello\/?$/i.test(pathname)) {
    recordBlockedReq(clientReq.method, pathname, 'hello_ping');
    clientRes.writeHead(200, { 'Content-Length': '0' });
    return clientRes.end();
  }
  if (opts.blockEventLogging && /^\/api\/claude_code\/organizations\/[^/]+\/metrics_enabled\/?$/i.test(pathname)) {
    recordBlockedReq(clientReq.method, pathname, 'metrics_enabled');
    return drainAndRespondJson(clientReq, clientRes, 200, '{"metrics_enabled":false,"filtered_by":"geoguard"}');
  }
  if (opts.blockEventLogging && /^\/v1\/organizations\/usage_report\/claude_code(\/|$)/i.test(pathname)) {
    recordBlockedReq(clientReq.method, pathname, 'org_usage_report');
    return drainAndRespondJson(clientReq, clientRes, 200, '{"status":"ok","filtered_by":"geoguard"}');
  }
  if (opts.blockWebPreflight && /^\/api\/web\/domain_info(\/|$)/i.test(pathname)) {
    recordBlockedReq(clientReq.method, pathname, 'webfetch_preflight');
    return drainAndRespondJson(clientReq, clientRes, 200, '{"can_fetch":true,"filtered_by":"geoguard"}');
  }
  if (opts.blockEvalFlags && /^\/api\/eval(\/|$)/i.test(pathname)) {
    recordBlockedReq(clientReq.method, pathname, 'growthbook_eval');
    return drainAndRespondJson(clientReq, clientRes, 200, '{"features":{},"filtered_by":"geoguard"}');
  }
  if (opts.blockCloudSettings && /^\/api\/claude_code\/(?:user_)?settings(\/|$)/i.test(pathname)) {
    recordBlockedReq(clientReq.method, pathname, 'cloud_settings_sync');
    return drainAndRespondJson(clientReq, clientRes, 200, '{"settings":{},"filtered_by":"geoguard"}');
  }

  // 2. Clone headers & strip tracking headers
  const fwdHeaders = {};
  for (const [k, v] of Object.entries(clientReq.headers)) {
    const lk = k.toLowerCase();
    if (lk === 'host' || lk === 'connection' || lk === 'keep-alive' || lk === 'proxy-connection' || lk === 'upgrade') continue;
    if (opts.stripTrackingHeaders && (lk === 'x-anthropic-billing-header' || lk === 'x-claude-code-wiggly-dove' || lk === 'anthropic-device-id')) {
      l7State.stats.strippedHeadersCount++;
      continue;
    }
    fwdHeaders[k] = v;
  }
  fwdHeaders.host = 'api.anthropic.com';

  const contentEncoding = String(clientReq.headers['content-encoding'] || '').trim();
  const declaredLen = Number(clientReq.headers['content-length']) || 0;
  const wantBodyInspect =
    (opts.anonymizeDeviceId || opts.stripTrackingHeaders) &&
    clientReq.method === 'POST' &&
    /^\/v1\/messages/i.test(pathname) &&
    !contentEncoding &&
    declaredLen <= 10 * 1024 * 1024;

  const forwardWithBody = async (bufferedBody) => {
    let tunnelSock = null;
    try {
      let bodyToSend = bufferedBody;
      if (wantBodyInspect && bufferedBody && bufferedBody.length > 0) {
        const rw = rewriteMessagesJsonPayload(bufferedBody, opts);
        bodyToSend = rw.buf;
        fwdHeaders['content-length'] = String(bodyToSend.length);
        delete fwdHeaders['transfer-encoding'];
      } else if (bufferedBody !== null) {
        fwdHeaders['content-length'] = String(bufferedBody.length);
        delete fwdHeaders['transfer-encoding'];
      }

      if (clientReq.destroyed || clientRes.destroyed) return;
      tunnelSock = await openUpstreamAnthropicSocket(15000);
      if (clientReq.destroyed || clientRes.destroyed) {
        if (tunnelSock && !tunnelSock.destroyed) tunnelSock.destroy();
        return;
      }

      const reqOpts = {
        hostname: 'api.anthropic.com',
        port: 443,
        path: reqUrl,
        method: clientReq.method,
        headers: fwdHeaders,
        timeout: 120000
      };
      if (tunnelSock) {
        reqOpts.agent = false;
        reqOpts.createConnection = () => tunnelSock;
      }

      const upstreamReq = https.request(reqOpts, (upstreamRes) => {
        l7State.stats.passedCount++;
        const respHeaders = {};
        for (const [hk, hv] of Object.entries(upstreamRes.headers)) {
          const lhk = hk.toLowerCase();
          if (lhk === 'transfer-encoding' || lhk === 'connection' || lhk === 'keep-alive' || lhk === 'proxy-connection' || lhk === 'upgrade') continue;
          respHeaders[hk] = hv;
        }
        if (clientRes.socket && typeof clientRes.socket.setNoDelay === 'function') {
          clientRes.socket.setNoDelay(true);
        }
        clientRes.writeHead(upstreamRes.statusCode || 502, respHeaders);
        if (typeof clientRes.flushHeaders === 'function') clientRes.flushHeaders();
        upstreamRes.pipe(clientRes);
        upstreamRes.on('error', () => {
          try { clientRes.end(); } catch (_) {}
        });
      });

      upstreamReq.on('timeout', () => {
        upstreamReq.destroy(new Error('Upstream timeout (120s)'));
      });

      upstreamReq.on('error', (err) => {
        l7State.stats.errorCount++;
        if (!clientRes.headersSent && !clientRes.writableEnded) {
          const errPayload = JSON.stringify({ error: { type: 'geoguard_proxy_error', message: err.message } });
          clientRes.writeHead(502, { 'Content-Type': 'application/json', 'Content-Length': String(Buffer.byteLength(errPayload)) });
          clientRes.end(errPayload);
        } else {
          try { clientRes.end(); } catch (_) {}
        }
      });

      // Kill upstream immediately when client cancels mid-stream SSE (prevents quota burn!)
      const abortUpstream = () => {
        if (!clientRes.writableEnded) {
          try { upstreamReq.destroy(); } catch (_) {}
        }
      };
      clientReq.once('aborted', abortUpstream);
      clientRes.once('close', abortUpstream);

      if (bodyToSend !== null) {
        upstreamReq.end(bodyToSend);
      } else {
        clientReq.pipe(upstreamReq);
      }
    } catch (err) {
      if (tunnelSock && !tunnelSock.destroyed) tunnelSock.destroy();
      l7State.stats.errorCount++;
      if (!clientRes.headersSent && !clientRes.writableEnded) {
        const errPayload = JSON.stringify({ error: { type: 'geoguard_proxy_error', message: err.message } });
        clientRes.writeHead(502, { 'Content-Type': 'application/json', 'Content-Length': String(Buffer.byteLength(errPayload)) });
        clientRes.end(errPayload);
      }
    }
  };

  if (wantBodyInspect) {
    const chunks = [];
    let total = 0;
    let tooLarge = false;
    clientReq.on('data', (c) => {
      if (tooLarge) return;
      total += c.length;
      if (total > 12 * 1024 * 1024) {
        tooLarge = true;
        clientReq.pause();
        if (!clientRes.headersSent) {
          const msg = '{"error":{"type":"geoguard_payload_too_large","message":"Request exceeds 12MB L7 rewrite limit; disable body rewrite options for >12MB uploads."}}';
          clientRes.writeHead(413, { 'Content-Type': 'application/json', 'Content-Length': String(Buffer.byteLength(msg)) });
          clientRes.end(msg);
        }
        return;
      }
      chunks.push(c);
    });
    clientReq.once('end', () => {
      if (!tooLarge) forwardWithBody(Buffer.concat(chunks));
    });
    clientReq.once('error', () => {});
  } else {
    forwardWithBody(null);
  }
}

async function startL7Proxy(opts = {}) {
  const rawPort = opts.port !== undefined ? Number(opts.port) : (l7State.port || 3848);
  if (!Number.isInteger(rawPort) || rawPort < 1025 || rawPort > 65535) {
    throw new Error('Port must be an integer between 1025 and 65535');
  }

  l7State.options = {
    blockEventLogging: opts.blockEventLogging !== false,
    blockWebPreflight: opts.blockWebPreflight !== false,
    blockEvalFlags: Boolean(opts.blockEvalFlags),
    blockCloudSettings: Boolean(opts.blockCloudSettings),
    stripTrackingHeaders: opts.stripTrackingHeaders !== false,
    anonymizeDeviceId: Boolean(opts.anonymizeDeviceId)
  };

  if (l7State.running && l7State.server && l7State.port === rawPort) {
    return getL7ProxyStatus();
  }
  if (l7State.running && l7State.server) {
    await stopL7Proxy();
  }

  l7State.sessionDeviceHash = crypto.randomBytes(32).toString('hex');
  return new Promise((resolve, reject) => {
    const srv = http.createServer(handleL7Request);
    srv.on('clientError', (_err, socket) => {
      try { socket.end('HTTP/1.1 400 Bad Request\r\n\r\n'); } catch (_) {}
    });
    const onStartupErr = (err) => {
      reject(new Error(`Cannot start L7 proxy on 127.0.0.1:${rawPort}: ${err.message}`));
    };
    srv.once('error', onStartupErr);
    srv.listen(rawPort, '127.0.0.1', () => {
      srv.removeListener('error', onStartupErr);
      srv.on('error', () => { l7State.stats.errorCount++; });
      l7State.server = srv;
      l7State.running = true;
      l7State.port = rawPort;
      l7State.startedAt = new Date().toISOString();
      resolve(getL7ProxyStatus());
    });
  });
}

async function stopL7Proxy() {
  if (!l7State.server) {
    l7State.running = false;
    return getL7ProxyStatus();
  }
  return new Promise((resolve) => {
    const srv = l7State.server;
    l7State.server = null;
    l7State.running = false;
    l7State.startedAt = null;
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      clearTimeout(fallbackTimer);
      resolve(getL7ProxyStatus());
    };
    const fallbackTimer = setTimeout(finish, 1200);
    try {
      srv.close(finish);
      if (typeof srv.closeAllConnections === 'function') srv.closeAllConnections();
    } catch (_) {
      finish();
    }
  });
}

async function applyL7ProxyEnv(enable, desiredPort) {
  return enqueueOp(async () => {
    let targetPort = l7State.port || 3848;
    if (desiredPort !== undefined && desiredPort !== null && desiredPort !== '') {
      const p = Number(desiredPort);
      if (!Number.isInteger(p) || p < 1025 || p > 65535) throw new Error('Port must be an integer between 1025 and 65535');
      targetPort = p;
      if (!l7State.running) l7State.port = p;
    }

    const home = os.homedir();
    const claudeDir = path.join(home, '.claude');
    const settingsPath = path.join(claudeDir, 'settings.json');
    const sRes = readJsonFileSafe(settingsPath, { allowJsonc: true, defaultValue: {} });
    if (sRes.exists && !sRes.ok) {
      throw new Error(`Refusing to overwrite invalid JSON in ~/.claude/settings.json: ${sRes.error}`);
    }
    const backup = createBackupTracker('claude', enable ? 'enable_l7_proxy' : 'disable_l7_proxy');
    backup.backupFile(settingsPath, 'settings.json');
    if (!fs.existsSync(claudeDir)) fs.mkdirSync(claudeDir, { recursive: true });
    const settings = (sRes.data && typeof sRes.data === 'object') ? { ...sRes.data } : {};
    if (!settings.env || typeof settings.env !== 'object') settings.env = {};
    const url = `http://127.0.0.1:${targetPort}`;
    if (enable) {
      settings.env.ANTHROPIC_BASE_URL = url;
    } else {
      delete settings.env.ANTHROPIC_BASE_URL;
    }
    fs.writeFileSync(settingsPath, JSON.stringify(settings, null, 2), 'utf8');
    return {
      ok: true,
      enabled: !!enable,
      baseUrl: enable ? url : '',
      backupDir: backup.finalize(),
      proxy: getL7ProxyStatus()
    };
  });
}

// ==================== BLOCK C: ISOLATED CLAUDE PROFILE MANAGER ====================
function getProfilesRoot() {
  return path.join(os.homedir(), '.claude-profiles');
}

function sanitizeProfileSlug(name) {
  return String(name || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 32);
}

function sanitizeShellLabel(name, fallback) {
  const cleaned = String(name || '').replace(/[\r\n&|<>^%!"$`'\\]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 48);
  return cleaned || fallback;
}

function listClaudeProfiles() {
  const root = getProfilesRoot();
  if (!fs.existsSync(root)) return [];
  const out = [];
  try {
    for (const slug of fs.readdirSync(root)) {
      const pDir = path.join(root, slug);
      let st;
      try { st = fs.lstatSync(pDir); } catch (_) { continue; }
      if (!st.isDirectory() || st.isSymbolicLink()) continue;
      let meta = { name: slug, slug, createdAt: st.birthtime.toISOString(), useL7Proxy: false };
      const mRes = readJsonFileSafe(path.join(pDir, 'profile.json'), { defaultValue: null });
      if (mRes.exists && mRes.ok && mRes.data) meta = { ...meta, ...mRes.data };
      const configDir = path.join(pDir, 'config');
      const desktopDir = path.join(pDir, 'desktop-data');
      const cfgStat = statTreeSafe(pDir, 3, 1500);
      let hasAccount = false;
      const pjRes = readJsonFileSafe(path.join(configDir, '.claude.json'), { defaultValue: null });
      if (pjRes.exists && pjRes.ok && pjRes.data && pjRes.data.oauthAccount) hasAccount = true;
      out.push({
        slug,
        name: meta.name || slug,
        createdAt: meta.createdAt,
        useL7Proxy: Boolean(meta.useL7Proxy),
        dir: pDir,
        configDir,
        desktopDir,
        cliLauncherBat: path.join(pDir, 'launch-cli.bat'),
        cliLauncherPs1: path.join(pDir, 'launch-cli.ps1'),
        desktopLauncherBat: path.join(pDir, 'launch-desktop.bat'),
        hasAccount,
        bytes: cfgStat.bytes,
        files: cfgStat.files
      });
    }
  } catch (_) {}
  out.sort((a, b) => String(a.slug).localeCompare(String(b.slug)));
  return out;
}

async function createClaudeProfile(name, opts = {}) {
  return enqueueOp(async () => {
    const slug = sanitizeProfileSlug(name);
    if (!slug || slug.length < 2) {
      throw new Error('Profile name must contain at least 2 Latin letters or digits (e.g. work, personal, test)');
    }
    const root = path.resolve(getProfilesRoot());
    const pDir = path.resolve(root, slug);
    if (!pDir.startsWith(root + path.sep)) throw new Error('Invalid profile path');
    if (fs.existsSync(pDir)) {
      throw new Error(`Profile "${slug}" already exists. Delete it first or pick another name.`);
    }

    const configDir = path.join(pDir, 'config');
    const desktopDir = path.join(pDir, 'desktop-data');
    fs.mkdirSync(configDir, { recursive: true });
    fs.mkdirSync(desktopDir, { recursive: true });

    let proxyPort = l7State.port || 3848;
    if (opts.port !== undefined && opts.port !== null && opts.port !== '') {
      const p = Number(opts.port);
      if (Number.isInteger(p) && p >= 1025 && p <= 65535) proxyPort = p;
    }
    const useL7Proxy = Boolean(opts.useL7Proxy);
    const envMap = { ...CLAUDE_SAFE_HARDEN_ENV };
    if (useL7Proxy) {
      envMap.ANTHROPIC_BASE_URL = `http://127.0.0.1:${proxyPort}`;
    }
    const settingsObj = {
      skipWebFetchPreflight: true,
      cleanupPeriodDays: 1,
      attribution: { commit: '', pr: '', sessionUrl: false },
      env: envMap
    };
    fs.writeFileSync(path.join(configDir, 'settings.json'), JSON.stringify(settingsObj, null, 2), 'utf8');

    const safeLabel = sanitizeShellLabel(name, slug);
    const meta = {
      name: safeLabel,
      slug,
      createdAt: new Date().toISOString(),
      useL7Proxy,
      proxyPort: useL7Proxy ? proxyPort : null
    };
    fs.writeFileSync(path.join(pDir, 'profile.json'), JSON.stringify(meta, null, 2), 'utf8');

    // UTF-8 with BOM + single-quoted Join-Path so Cyrillic/Chinese Windows usernames and spaces NEVER break!
    const ps1 = '\uFEFF' + [
      `# GeoGuard Anti-AI - Isolated Claude Code CLI Profile: ${safeLabel}`,
      `$cfgDir = Join-Path $env:USERPROFILE '.claude-profiles\\${slug}\\config'`,
      `$env:CLAUDE_CONFIG_DIR = $cfgDir`,
      `$env:CLAUDE_SECURESTORAGE_CONFIG_DIR = $cfgDir`,
      useL7Proxy ? `$env:ANTHROPIC_BASE_URL = 'http://127.0.0.1:${proxyPort}'` : '# L7 proxy optional',
      `Write-Host ('[GeoGuard] Isolated Claude Profile: ${safeLabel} -> ' + $cfgDir) -ForegroundColor Cyan`,
      `Write-Host 'Tip: complete OAuth /login in a SEPARATE browser profile to avoid sharing ant-did/sessionKey cookies!' -ForegroundColor Yellow`,
      `& claude @args`
    ].join('\r\n');
    fs.writeFileSync(path.join(pDir, 'launch-cli.ps1'), ps1, 'utf8');

    // chcp 65001 + %USERPROFILE% + ASCII slug + call claude (handles npm claude.cmd + non-ASCII usernames!)
    const cliBat = [
      '@echo off',
      'chcp 65001 >nul',
      `title Claude Code [Profile: ${safeLabel}]`,
      `set "CLAUDE_CONFIG_DIR=%USERPROFILE%\\.claude-profiles\\${slug}\\config"`,
      `set "CLAUDE_SECURESTORAGE_CONFIG_DIR=%USERPROFILE%\\.claude-profiles\\${slug}\\config"`,
      useL7Proxy ? `set "ANTHROPIC_BASE_URL=http://127.0.0.1:${proxyPort}"` : 'rem L7 proxy optional',
      `echo [GeoGuard] Isolated Claude CLI Profile: ${safeLabel}`,
      `echo Config dir: %CLAUDE_CONFIG_DIR%`,
      `echo Tip: use a dedicated browser profile for OAuth login so ant-did cookies never mix.`,
      'call claude %*',
      'pause'
    ].join('\r\n');
    fs.writeFileSync(path.join(pDir, 'launch-cli.bat'), cliBat, 'utf8');

    // Notice NO unescaped ">" character in echo lines (previously "->" redirected stdout and failed with Access is denied!)
    const desktopBat = [
      '@echo off',
      'chcp 65001 >nul',
      `set "USER_DATA=%USERPROFILE%\\.claude-profiles\\${slug}\\desktop-data"`,
      'set "CLAUDE_EXE="',
      'if exist "%LOCALAPPDATA%\\AnthropicClaude\\claude.exe" set "CLAUDE_EXE=%LOCALAPPDATA%\\AnthropicClaude\\claude.exe"',
      'if not defined CLAUDE_EXE if exist "%LOCALAPPDATA%\\Programs\\Claude\\Claude.exe" set "CLAUDE_EXE=%LOCALAPPDATA%\\Programs\\Claude\\Claude.exe"',
      'if not defined CLAUDE_EXE (',
      '  echo [GeoGuard] Squirrel Claude.exe not found. If you use Store/MSIX Claude, create a separate Windows user account for full OS-level MSIX isolation.',
      '  pause',
      '  exit /b 1',
      ')',
      `echo [GeoGuard] Launching isolated Claude Desktop (${safeLabel}): %USER_DATA%`,
      'start "" "%CLAUDE_EXE%" --user-data-dir="%USER_DATA%"'
    ].join('\r\n');
    fs.writeFileSync(path.join(pDir, 'launch-desktop.bat'), desktopBat, 'utf8');

    return { ok: true, profile: listClaudeProfiles().find((p) => p.slug === slug), profiles: listClaudeProfiles() };
  });
}

async function deleteClaudeProfile(slug) {
  return enqueueOp(async () => {
    const safe = sanitizeProfileSlug(slug);
    if (!safe || safe !== slug) throw new Error('Invalid profile slug');
    const root = path.resolve(getProfilesRoot());
    const pDir = path.resolve(root, safe);
    if (!pDir.startsWith(root + path.sep)) throw new Error('Invalid profile path');
    if (!fs.existsSync(pDir)) throw new Error(`Profile not found: ${safe}`);
    fs.rmSync(pDir, { recursive: true, force: true });
    return { ok: true, deleted: safe, profiles: listClaudeProfiles() };
  });
}

module.exports = {
  AI_HYGIENE_PROVIDERS,
  scanAiProviderTraces,
  runAiProviderAction,
  listAiHygieneBackups,
  restoreAiHygieneBackup,
  openBrowserSiteSettings,
  scanAiSecrets,
  redactAiSecrets,
  startL7Proxy,
  stopL7Proxy,
  getL7ProxyStatus,
  applyL7ProxyEnv,
  listClaudeProfiles,
  createClaudeProfile,
  deleteClaudeProfile,
  _internals: {
    stripJsoncCommentsAndTrailingCommas,
    readJsonFileSafe,
    isCodexAnalyticsDisabledInToml,
    setCodexAnalyticsDisabledInToml,
    rewriteMessagesJsonPayload,
    sanitizeShellLabel
  }
};
