/**
 * GeoGuard Anti-AI — Modular AI Hygiene Engine (Zero-Dependency)
 *
 * Covers:
 *  - Multi-provider trace audit & backup-first cleanup:
 *      1. claude  (Claude Code CLI & Claude Desktop — Squirrel + Win11 MSIX + WSL2 + VS Code + Cowork VM)
 *      2. openai  (ChatGPT Desktop MSIX/Squirrel & Codex CLI)
 *      3. cursor  (Cursor IDE telemetry IDs, settings, cookies & history)
 *      4. gemini  (Gemini CLI settings/auth/logs — strictly isolates Antigravity IDE dirs)
 *  - 1-click AI Hygiene backup listing & restore (backup-manifest.json)
 *  - Browser Site Data / ant-did cookie detector (Chrome / Edge / Brave / Firefox)
 *  - Plaintext AI transcript secret scanner & redactor
 *  - Zero-dependency local L7 Telemetry Filter reverse proxy for api.anthropic.com
 *  - Isolated Claude profile generator (CLAUDE_CONFIG_DIR + --user-data-dir launchers)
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

function statTreeSafe(targetPath, maxDepth = 4, maxFiles = 2000) {
  let exists = false;
  let files = 0;
  let bytes = 0;
  try {
    if (!fs.existsSync(targetPath)) return { exists: false, files: 0, bytes: 0 };
    exists = true;
    const st = fs.statSync(targetPath);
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
        const manifestPath = path.join(full, 'backup-manifest.json');
        let manifest = null;
        if (fs.existsSync(manifestPath)) {
          try { manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8')); } catch (_) {}
        }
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
    const manifestPath = path.join(dir, 'backup-manifest.json');
    let files = [];
    if (fs.existsSync(manifestPath)) {
      const m = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
      if (m && Array.isArray(m.files)) files = m.files;
    } else {
      // Backward compatibility for v1.1.0 backups without manifest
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

// ==================== SHARED BROWSER SITE DATA & ANT-DID DETECTOR ====================
const CMDKEY_TARGET_REGEX = '(?im)^\\s*(?:Target|Конечный объект|目标|Ziel|Cible|Destino|Destinazione|ターゲット)[^:]*:\\s*(.+)$';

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
      let hasIndexedDb = false;
      let hasAntDidHint = false;
      let cookiesLocked = false;

      // 1. Check IndexedDB folder names (always readable even when browser is open!)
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

      // 2. Check Local Storage leveldb files (usually readable while browser is open)
      try {
        const lsDir = path.join(pRoot, 'Local Storage', 'leveldb');
        if (fs.existsSync(lsDir)) {
          const lsFiles = fs.readdirSync(lsDir).filter((f) => /\.(ldb|log)$/i.test(f)).slice(0, 12);
          for (const f of lsFiles) {
            const r = scanFileForNeedlesBounded(path.join(lsDir, f), needles, 2 * 1024 * 1024);
            for (const m of r.matched) {
              if (domains.includes(m)) foundSet.add(m);
              else hasAntDidHint = true;
            }
          }
        }
      } catch (_) {}

      // 3. Check Cookies DB if unlocked
      for (const cRel of [path.join('Network', 'Cookies'), 'Cookies']) {
        const cPath = path.join(pRoot, cRel);
        if (!fs.existsSync(cPath)) continue;
        const r = scanFileForNeedlesBounded(cPath, needles, 5 * 1024 * 1024);
        if (r.locked) cookiesLocked = true;
        for (const m of r.matched) {
          if (domains.includes(m)) foundSet.add(m);
          else hasAntDidHint = true;
        }
      }

      if (foundSet.size > 0 || hasAntDidHint) {
        const primaryDomain = [...foundSet][0] || domains[0];
        results.push({
          browserKey: br.key,
          browser: br.name,
          profile: prof,
          matchedDomains: [...foundSet],
          hasAntDidHint,
          hasIndexedDb,
          cookiesLocked,
          settingsUrl: `${br.scheme}://settings/content/all?searchSubpage=${encodeURIComponent(primaryDomain)}`
        });
      }
    }
  }

  // Firefox profiles
  const ffRoot = path.join(appData, 'Mozilla', 'Firefox', 'Profiles');
  if (fs.existsSync(ffRoot)) {
    try {
      for (const prof of fs.readdirSync(ffRoot).slice(0, 6)) {
        const pRoot = path.join(ffRoot, prof);
        const foundSet = new Set();
        let hasAntDidHint = false;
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
            else hasAntDidHint = true;
          }
        }
        if (foundSet.size > 0 || hasAntDidHint) {
          results.push({
            browserKey: 'firefox',
            browser: 'Mozilla Firefox',
            profile: prof,
            matchedDomains: [...foundSet],
            hasAntDidHint,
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

function checkEnvBeforeHostsSafety(osEnvKeysSet) {
  let hostsBlocked = false;
  try {
    if (fs.existsSync(HOSTS_PATH)) {
      const txt = fs.readFileSync(HOSTS_PATH, 'utf8');
      hostsBlocked = /GEOGUARD_AI_ANALYTICS_ENDPOINTS|http-intake\.logs\.us5\.datadoghq\.com|o1158394\.ingest\.us\.sentry\.io/i.test(txt);
    }
  } catch (_) {}
  const envSet = new Set(osEnvKeysSet || []);
  const envOptOutActive = envSet.has('CLAUDE_CODE_DISABLE_1P_EVENT_LOGGING') || envSet.has('DISABLE_TELEMETRY') || envSet.has('DISABLE_ERROR_REPORTING');
  return {
    hostsBlocked,
    envOptOutActive,
    warningUnsafeOrder: hostsBlocked && !envOptOutActive
  };
}

function scanVsCodeClaudeExtension() {
  const home = os.homedir();
  const appData = process.env.APPDATA || path.join(home, 'AppData', 'Roaming');
  const found = [];
  const extDirs = [
    { ide: 'VS Code', extRoot: path.join(home, '.vscode', 'extensions'), storage: path.join(appData, 'Code', 'User', 'globalStorage', 'anthropic.claude-code') },
    { ide: 'Cursor', extRoot: path.join(home, '.cursor', 'extensions'), storage: path.join(appData, 'Cursor', 'User', 'globalStorage', 'anthropic.claude-code') },
    { ide: 'Windsurf', extRoot: path.join(home, '.windsurf', 'extensions'), storage: path.join(appData, 'Windsurf', 'User', 'globalStorage', 'anthropic.claude-code') }
  ];
  for (const item of extDirs) {
    let installed = false;
    try {
      if (fs.existsSync(item.extRoot)) {
        installed = fs.readdirSync(item.extRoot).some((n) => /^anthropic\.claude-code/i.test(n));
      }
    } catch (_) {}
    const storageStat = statTreeSafe(item.storage, 2, 200);
    if (installed || storageStat.exists) {
      found.push({ ide: item.ide, installed, storageFiles: storageStat.files, storageBytes: storageStat.bytes });
    }
  }
  return found;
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

async function scanClaudeTraces() {
  const home = os.homedir();
  const appData = process.env.APPDATA || path.join(home, 'AppData', 'Roaming');
  const localAppData = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
  const programData = process.env.ProgramData || 'C:\\ProgramData';
  const tempDir = os.tmpdir();

  // 1. Inspect ~/.claude.json (identity/cache key NAMES ONLY — zero raw secrets!)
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
  try {
    if (fs.existsSync(claudeJsonPath)) {
      claudeJson.exists = true;
      claudeJson.bytes = fs.statSync(claudeJsonPath).size || 0;
      const parsed = JSON.parse(fs.readFileSync(claudeJsonPath, 'utf8'));
      if (parsed && typeof parsed === 'object') {
        for (const k of CLAUDE_IDENTITY_KEYS) {
          if (parsed[k] !== undefined && parsed[k] !== null && parsed[k] !== '') {
            claudeJson.foundIdentityKeys.push(k);
          }
        }
        claudeJson.hasOAuthAccount = Boolean(parsed.oauthAccount && typeof parsed.oauthAccount === 'object');
        if (parsed.projects && typeof parsed.projects === 'object') {
          claudeJson.projectCount = Object.keys(parsed.projects).length;
        }
      }
    }
  } catch (_) {}

  try {
    const homeEntries = fs.readdirSync(home);
    claudeJson.backupFilesCount = homeEntries.filter((n) => /^\.claude\.json\.(backup|corrupted)\./i.test(n)).length;
    claudeJson.oauthSuffixFilesCount = homeEntries.filter((n) => /^\.claude-[^.]+\.json$/i.test(n)).length;
  } catch (_) {}

  // 2. Inspect ~/.claude/settings.json
  const claudeDir = path.join(home, '.claude');
  const settingsPath = path.join(claudeDir, 'settings.json');
  const settingsAudit = {
    exists: false,
    skipWebFetchPreflight: false,
    cleanupPeriodDays: null,
    attributionClean: false,
    envKeysSetInSettings: [],
    missingRecommendedEnv: [],
    strictModeEnabled: false,
    anthropicBaseUrl: ''
  };
  try {
    if (fs.existsSync(settingsPath)) {
      settingsAudit.exists = true;
      const s = JSON.parse(fs.readFileSync(settingsPath, 'utf8'));
      if (s && typeof s === 'object') {
        settingsAudit.skipWebFetchPreflight = s.skipWebFetchPreflight === true;
        if (typeof s.cleanupPeriodDays === 'number') settingsAudit.cleanupPeriodDays = s.cleanupPeriodDays;
        if (s.attribution && typeof s.attribution === 'object') {
          settingsAudit.attributionClean = s.attribution.commit === '' && s.attribution.pr === '';
        }
        if (s.env && typeof s.env === 'object') {
          for (const k of CLAUDE_HARDENING_ENV_KEYS) {
            if (s.env[k] !== undefined && String(s.env[k]).length > 0) {
              settingsAudit.envKeysSetInSettings.push(k);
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
  } catch (_) {}

  // 3. CLI dirs (including ~/.claude/backups & %APPDATA%\claude-cli-nodejs!)
  const cliDirs = {
    telemetrySpool: statTreeSafe(path.join(claudeDir, 'telemetry')),
    statsigCache: statTreeSafe(path.join(claudeDir, 'statsig')),
    debugLogs: statTreeSafe(path.join(claudeDir, 'debug')),
    internalBackups: statTreeSafe(path.join(claudeDir, 'backups')),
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
    userCacheCli: statTreeSafe(path.join(home, '.cache', 'claude-cli-nodejs'))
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

  // 4. Claude Desktop (Squirrel, Claude-Data, AnthropicClaude, vm_bundles VHDX, Win11 MSIX)
  const roamingClaude = statTreeSafe(path.join(appData, 'Claude'), 3, 1500);
  const localClaude = statTreeSafe(path.join(localAppData, 'Claude'), 3, 1500);
  const localClaudeData = statTreeSafe(path.join(localAppData, 'Claude-Data'), 3, 1500);
  const squirrelClaude = statTreeSafe(path.join(localAppData, 'AnthropicClaude'), 2, 500);
  const programDataClaude = statTreeSafe(path.join(programData, 'Claude'), 3, 500);
  const vmBundlesSquirrel = statTreeSafe(path.join(appData, 'Claude', 'vm_bundles'), 3, 500);

  let msixPackageName = '';
  let msixRoaming = { exists: false, files: 0, bytes: 0 };
  let msixLocal = { exists: false, files: 0, bytes: 0 };
  let msixNodeCli = { exists: false, files: 0, bytes: 0 };
  let msixVmBundles = { exists: false, files: 0, bytes: 0 };
  let msixHasElectronData = false;
  try {
    const pkgsDir = path.join(localAppData, 'Packages');
    if (fs.existsSync(pkgsDir)) {
      const match = fs.readdirSync(pkgsDir).find((n) => /^Claude_/i.test(n));
      if (match) {
        msixPackageName = match;
        const pkgRoot = path.join(pkgsDir, match);
        msixRoaming = statTreeSafe(path.join(pkgRoot, 'LocalCache', 'Roaming', 'Claude'), 3, 1500);
        msixLocal = statTreeSafe(path.join(pkgRoot, 'LocalCache', 'Local', 'Claude'), 3, 1500);
        msixNodeCli = statTreeSafe(path.join(pkgRoot, 'LocalCache', 'Local', 'claude-cli-nodejs'), 3, 500);
        msixVmBundles = statTreeSafe(path.join(pkgRoot, 'LocalCache', 'Roaming', 'Claude', 'vm_bundles'), 3, 500);
        msixHasElectronData = msixRoaming.files > 0 || msixLocal.files > 0 || msixNodeCli.files > 0;
      }
    }
  } catch (_) {}

  const vmBundles = {
    exists: vmBundlesSquirrel.exists || msixVmBundles.exists,
    files: vmBundlesSquirrel.files + msixVmBundles.files,
    bytes: vmBundlesSquirrel.bytes + msixVmBundles.bytes
  };

  const desktop = {
    roaming: roamingClaude,
    local: localClaude,
    localData: localClaudeData,
    squirrel: squirrelClaude,
    programData: programDataClaude,
    vmBundles,
    msixPackageName,
    msixRoaming,
    msixLocal,
    msixNodeCli,
    msixHasElectronData,
    hasElectronCookies:
      fs.existsSync(path.join(appData, 'Claude', 'Network', 'Cookies')) ||
      fs.existsSync(path.join(appData, 'Claude', 'Local State')) ||
      (msixPackageName && (
        fs.existsSync(path.join(localAppData, 'Packages', msixPackageName, 'LocalCache', 'Roaming', 'Claude', 'Network', 'Cookies')) ||
        fs.existsSync(path.join(localAppData, 'Packages', msixPackageName, 'LocalCache', 'Roaming', 'Claude', 'Local State'))
      ))
  };

  // 5. PowerShell OS probe: processes, CoworkVMService, localized cmdkey, NativeMessagingHosts, Run, Protocol handler, WSL2 distros, OS env
  const psCheckEnv = [...CLAUDE_HARDENING_ENV_KEYS, 'DISABLE_TELEMETRY', 'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC', 'CLAUDE_CODE_DISABLE_GROWTHBOOK', 'ANTHROPIC_BASE_URL'];
  const psScript = `
$out = @{
  runningProcesses = @()
  coworkService = 'not_installed'
  credManagerTargets = @()
  nativeMessagingKeys = @()
  nativeMessagingFiles = @()
  runAutostart = $false
  protocolHandler = $false
  osEnvKeysSet = @()
  osAnthropicBaseUrl = ''
  wslInstalledDistros = @()
  wslRunningDistros = @()
}
try {
  $procs = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match '^(Claude|claude|cowork-svc|chrome-native-host)$' }
  $out.runningProcesses = @($procs | Select-Object -ExpandProperty ProcessName -Unique)
} catch {}
try {
  $svc = Get-Service -Name 'CoworkVMService' -ErrorAction SilentlyContinue
  if ($svc) { $out.coworkService = "$($svc.Status)".ToLower() }
} catch {}
try {
  $cmdOut = cmdkey /list 2>$null | Out-String
  $matches = [regex]::Matches($cmdOut, '${CMDKEY_TARGET_REGEX}')
  foreach ($m in $matches) {
    $t = $m.Groups[1].Value.Trim()
    if ($t -match 'claude|anthropic') { $out.credManagerTargets += $t }
  }
} catch {}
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
  if (Test-Path -LiteralPath 'HKCU:\\Software\\Classes\\claude') { $out.protocolHandler = $true }
} catch {}
$checkEnv = @(${psCheckEnv.map((k) => `'${k}'`).join(',')})
foreach ($k in $checkEnv) {
  $v = [Environment]::GetEnvironmentVariable($k, 'User')
  if (-not $v) { $v = [Environment]::GetEnvironmentVariable($k, 'Machine') }
  if ($v) {
    $out.osEnvKeysSet += $k
    if ($k -eq 'ANTHROPIC_BASE_URL') { $out.osAnthropicBaseUrl = $v }
  }
}
try {
  $lxss = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Lxss'
  if (Test-Path -LiteralPath $lxss) {
    Get-ChildItem -LiteralPath $lxss -ErrorAction SilentlyContinue | ForEach-Object {
      $dn = (Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue).DistributionName
      if ($dn) { $out.wslInstalledDistros += $dn }
    }
  }
  if ($out.wslInstalledDistros.Count -gt 0) {
    $runningRaw = wsl.exe -l -q --running 2>$null
    foreach ($line in $runningRaw) {
      $clean = ($line -replace '\\0', '').Trim()
      if ($clean) { $out.wslRunningDistros += $clean }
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
    osEnvKeysSet: [],
    osAnthropicBaseUrl: '',
    wslInstalledDistros: [],
    wslRunningDistros: []
  };
  try {
    const { stdout } = await runPs(psScript, 12000);
    const parsed = parsePsJson(stdout);
    if (parsed && typeof parsed === 'object') {
      osState = {
        runningProcesses: Array.isArray(parsed.runningProcesses) ? parsed.runningProcesses : [],
        coworkService: parsed.coworkService || 'not_installed',
        credManagerTargets: Array.isArray(parsed.credManagerTargets) ? parsed.credManagerTargets : [],
        nativeMessagingKeys: Array.isArray(parsed.nativeMessagingKeys) ? parsed.nativeMessagingKeys : [],
        nativeMessagingFiles: Array.isArray(parsed.nativeMessagingFiles) ? parsed.nativeMessagingFiles : [],
        runAutostart: Boolean(parsed.runAutostart),
        protocolHandler: Boolean(parsed.protocolHandler),
        osEnvKeysSet: Array.isArray(parsed.osEnvKeysSet) ? parsed.osEnvKeysSet : [],
        osAnthropicBaseUrl: String(parsed.osAnthropicBaseUrl || ''),
        wslInstalledDistros: Array.isArray(parsed.wslInstalledDistros) ? parsed.wslInstalledDistros : [],
        wslRunningDistros: Array.isArray(parsed.wslRunningDistros) ? parsed.wslRunningDistros : []
      };
    }
  } catch (_) {}

  // Inspect ONLY currently running WSL distros so we NEVER wake stopped VMs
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

  const ideExtensions = scanVsCodeClaudeExtension();
  const browserTraces = scanBrowserSiteTraces(['claude.ai', 'auth.claude.com', 'anthropic.com'], ['anthropic-device-id', 'ant-did']);
  const envBeforeHosts = checkEnvBeforeHostsSafety([...settingsAudit.envKeysSetInSettings, ...osState.osEnvKeysSet]);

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

  let issuesCount = 0;
  if (claudeJson.foundIdentityKeys.length > 0 || claudeJson.backupFilesCount > 0 || claudeJson.oauthSuffixFilesCount > 0) issuesCount++;
  if (!settingsAudit.fullyHardened) issuesCount++;
  if (cliDirs.telemetrySpool.files > 0 || cliDirs.statsigCache.files > 0 || cliDirs.internalBackups.files > 0 || cliDirs.tempArtifacts.files > 0) issuesCount++;
  if (cliDirs.projectsTranscripts.files > 0 || cliDirs.historyJsonl.exists || cliDirs.credentialsJson.exists) issuesCount++;
  if (desktop.roaming.files > 0 || desktop.msixHasElectronData || desktop.local.files > 0 || desktop.localData.files > 0) issuesCount++;
  if (osState.credManagerTargets.length > 0 || osState.nativeMessagingKeys.length > 0 || browserTraces.length > 0 || wslTraces.length > 0) issuesCount++;

  const totalTraceBytes =
    claudeJson.bytes +
    cliDirs.telemetrySpool.bytes +
    cliDirs.statsigCache.bytes +
    cliDirs.debugLogs.bytes +
    cliDirs.internalBackups.bytes +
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
    totalCategories: 6,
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
    backups: listAiHygieneBackups('claude'),
    l7Proxy: getL7ProxyStatus(),
    profiles: listClaudeProfiles()
  };
}

async function runClaudeAction(action) {
  const validActions = [
    'harden_settings',
    'harden_strict',
    'clean_telemetry_ids',
    'clean_sessions_history',
    'clean_cowork_vm',
    'clean_wsl_traces',
    'full_account_reset'
  ];
  if (!validActions.includes(action)) throw new Error(`Unknown Claude hygiene action: ${action}`);

  const home = os.homedir();
  const claudeDir = path.join(home, '.claude');
  const claudeJsonPath = path.join(home, '.claude.json');
  const settingsPath = path.join(claudeDir, 'settings.json');
  const appData = process.env.APPDATA || path.join(home, 'AppData', 'Roaming');
  const localAppData = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
  const programData = process.env.ProgramData || 'C:\\ProgramData';
  const tempDir = os.tmpdir();

  const backup = createBackupTracker('claude', action);
  const removed = [];
  const updated = [];
  const skipped = [];

  if (action === 'harden_settings' || action === 'harden_strict') {
    backup.backupFile(settingsPath, 'settings.json');
    if (!fs.existsSync(claudeDir)) fs.mkdirSync(claudeDir, { recursive: true });
    let settings = {};
    if (fs.existsSync(settingsPath)) {
      try {
        settings = JSON.parse(fs.readFileSync(settingsPath, 'utf8'));
        if (!settings || typeof settings !== 'object') settings = {};
      } catch (_) {
        settings = {};
      }
    }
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

  if (action === 'clean_cowork_vm') {
    try {
      await runPs(`
try { Stop-Service -Name 'CoworkVMService' -Force -ErrorAction SilentlyContinue } catch {}
Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match '^(cowork-svc|Claude)$' } | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500
`, 10000);
    } catch (_) {}
    rmSafe(path.join(appData, 'Claude', 'vm_bundles'), removed, skipped, '%APPDATA%\\Claude\\vm_bundles');
    clearDirContentsSafe(path.join(programData, 'Claude', 'Logs'), removed, skipped, 'C:\\ProgramData\\Claude\\Logs');
    try {
      const pkgsDir = path.join(localAppData, 'Packages');
      if (fs.existsSync(pkgsDir)) {
        const msixMatch = fs.readdirSync(pkgsDir).find((n) => /^Claude_/i.test(n));
        if (msixMatch) {
          rmSafe(path.join(pkgsDir, msixMatch, 'LocalCache', 'Roaming', 'Claude', 'vm_bundles'), removed, skipped, `MSIX:${msixMatch}\\vm_bundles`);
        }
      }
    } catch (_) {}
    return { provider: 'claude', action, ok: true, updated, removed, skipped, backupDir: backup.finalize() };
  }

  if (action === 'clean_wsl_traces') {
    try {
      const { stdout } = await runPs(`
$out = @()
try {
  $raw = wsl.exe -l -q --running 2>$null
  foreach ($line in $raw) {
    $c = ($line -replace '\\0', '').Trim()
    if ($c) { $out += $c }
  }
} catch {}
$out | ConvertTo-Json -Compress
`, 8000);
      const parsed = parsePsJson(stdout);
      const running = Array.isArray(parsed) ? parsed : (typeof parsed === 'string' ? [parsed] : []);
      for (const distro of running) {
        const homeRoot = `\\\\wsl.localhost\\${distro}\\home`;
        if (!fs.existsSync(homeRoot)) continue;
        for (const usr of fs.readdirSync(homeRoot)) {
          const wJson = path.join(homeRoot, usr, '.claude.json');
          if (fs.existsSync(wJson)) {
            backup.backupFile(wJson, `wsl-${distro}-${usr}-claude.json`);
            try {
              const obj = JSON.parse(fs.readFileSync(wJson, 'utf8'));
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
          const wClaude = path.join(homeRoot, usr, '.claude');
          clearDirContentsSafe(path.join(wClaude, 'telemetry'), removed, skipped, `WSL:${distro}/${usr}/.claude/telemetry`);
          clearDirContentsSafe(path.join(wClaude, 'statsig'), removed, skipped, `WSL:${distro}/${usr}/.claude/statsig`);
          clearDirContentsSafe(path.join(wClaude, 'debug'), removed, skipped, `WSL:${distro}/${usr}/.claude/debug`);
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
Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match '^(Claude|claude|cowork-svc|chrome-native-host)$' } | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 600
`, 10000);
    } catch (_) {}
  }

  backup.backupFile(claudeJsonPath, '.claude.json');

  if (action === 'clean_telemetry_ids' || action === 'full_account_reset') {
    if (fs.existsSync(claudeJsonPath)) {
      try {
        const obj = JSON.parse(fs.readFileSync(claudeJsonPath, 'utf8'));
        if (obj && typeof obj === 'object') {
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
        }
      } catch (err) {
        skipped.push(`~/.claude.json (${err.message})`);
      }
    }

    // Remove .claude.json.backup.*, .corrupted.*, and .claude-<oauth-suffix>.json
    try {
      for (const n of fs.readdirSync(home)) {
        if (/^\.claude\.json\.(backup|corrupted)\./i.test(n) || /^\.claude-[^.]+\.json$/i.test(n)) {
          rmSafe(path.join(home, n), removed, skipped, `~/${n}`);
        }
      }
    } catch (_) {}

    clearDirContentsSafe(path.join(claudeDir, 'telemetry'), removed, skipped, '~/.claude/telemetry');
    clearDirContentsSafe(path.join(claudeDir, 'statsig'), removed, skipped, '~/.claude/statsig');
    clearDirContentsSafe(path.join(claudeDir, 'debug'), removed, skipped, '~/.claude/debug');
    clearDirContentsSafe(path.join(claudeDir, 'backups'), removed, skipped, '~/.claude/backups');
    clearDirContentsSafe(path.join(claudeDir, 'paste-cache'), removed, skipped, '~/.claude/paste-cache');
    clearDirContentsSafe(path.join(claudeDir, 'shell-snapshots'), removed, skipped, '~/.claude/shell-snapshots');
    clearDirContentsSafe(path.join(claudeDir, 'session-env'), removed, skipped, '~/.claude/session-env');
    rmSafe(path.join(claudeDir, 'stats-cache.json'), removed, skipped, '~/.claude/stats-cache.json');
    rmSafe(path.join(localAppData, 'claude-cli-nodejs'), removed, skipped, '%LOCALAPPDATA%\\claude-cli-nodejs');
    rmSafe(path.join(appData, 'claude-cli-nodejs'), removed, skipped, '%APPDATA%\\claude-cli-nodejs');
    rmSafe(path.join(home, '.cache', 'claude-cli-nodejs'), removed, skipped, '~/.cache/claude-cli-nodejs');
    clearDirContentsSafe(path.join(appData, 'Claude', 'sentry'), removed, skipped, '%APPDATA%\\Claude\\sentry');
    clearDirContentsSafe(path.join(appData, 'Claude', 'Crashpad'), removed, skipped, '%APPDATA%\\Claude\\Crashpad');
    clearDirContentsSafe(path.join(localAppData, 'Claude', 'logs'), removed, skipped, '%LOCALAPPDATA%\\Claude\\logs');
    clearDirContentsSafe(path.join(programData, 'Claude', 'Logs'), removed, skipped, 'C:\\ProgramData\\Claude\\Logs');

    try {
      for (const n of fs.readdirSync(tempDir)) {
        if (/^claude/i.test(n)) rmSafe(path.join(tempDir, n), removed, skipped, `%TEMP%\\${n}`);
      }
    } catch (_) {}

    try {
      const pkgsDir = path.join(localAppData, 'Packages');
      if (fs.existsSync(pkgsDir)) {
        const msixMatch = fs.readdirSync(pkgsDir).find((n) => /^Claude_/i.test(n));
        if (msixMatch) {
          rmSafe(path.join(pkgsDir, msixMatch, 'LocalCache', 'Local', 'claude-cli-nodejs'), removed, skipped, `MSIX:${msixMatch}\\Local\\claude-cli-nodejs`);
        }
      }
    } catch (_) {}
  }

  if (action === 'clean_sessions_history' || action === 'full_account_reset') {
    clearDirContentsSafe(path.join(claudeDir, 'projects'), removed, skipped, '~/.claude/projects');
    clearDirContentsSafe(path.join(claudeDir, 'file-history'), removed, skipped, '~/.claude/file-history');
    clearDirContentsSafe(path.join(claudeDir, 'todos'), removed, skipped, '~/.claude/todos');
    clearDirContentsSafe(path.join(claudeDir, 'plans'), removed, skipped, '~/.claude/plans');
    clearDirContentsSafe(path.join(claudeDir, 'tasks'), removed, skipped, '~/.claude/tasks');
    rmSafe(path.join(claudeDir, 'history.jsonl'), removed, skipped, '~/.claude/history.jsonl');

    if (action === 'clean_sessions_history' && fs.existsSync(claudeJsonPath)) {
      try {
        const obj = JSON.parse(fs.readFileSync(claudeJsonPath, 'utf8'));
        if (obj && typeof obj === 'object' && Object.prototype.hasOwnProperty.call(obj, 'projects')) {
          delete obj.projects;
          fs.writeFileSync(claudeJsonPath, JSON.stringify(obj, null, 2), 'utf8');
          updated.push('~/.claude.json (-projects map)');
        }
      } catch (err) {
        skipped.push(`~/.claude.json (${err.message})`);
      }
    }
  }

  if (action === 'full_account_reset') {
    rmSafe(path.join(claudeDir, '.credentials.json'), removed, skipped, '~/.claude/.credentials.json');
    rmSafe(path.join(claudeDir, 'remote-settings.json'), removed, skipped, '~/.claude/remote-settings.json');
    rmSafe(path.join(claudeDir, 'policy-limits.json'), removed, skipped, '~/.claude/policy-limits.json');

    const electronSubtargets = [
      'Network', 'Cookies', 'Cookies-journal', 'Local State', 'Preferences',
      'Local Storage', 'Session Storage', 'IndexedDB', 'SharedStorage',
      'Cache', 'Code Cache', 'GPUCache', 'Service Worker', 'blob_storage', 'WebStorage', 'logs'
    ];
    const desktopRoots = [
      { dir: path.join(appData, 'Claude'), tag: '%APPDATA%\\Claude' },
      { dir: path.join(localAppData, 'Claude'), tag: '%LOCALAPPDATA%\\Claude' },
      { dir: path.join(localAppData, 'Claude-Data'), tag: '%LOCALAPPDATA%\\Claude-Data' }
    ];
    try {
      const pkgsDir = path.join(localAppData, 'Packages');
      if (fs.existsSync(pkgsDir)) {
        const msixMatch = fs.readdirSync(pkgsDir).find((n) => /^Claude_/i.test(n));
        if (msixMatch) {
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

    try {
      const psClean = `
$deletedCreds = @()
$cmdOut = cmdkey /list 2>$null | Out-String
$matches = [regex]::Matches($cmdOut, '${CMDKEY_TARGET_REGEX}')
foreach ($m in $matches) {
  $t = $m.Groups[1].Value.Trim()
  if ($t -match 'claude|anthropic') {
    $cleanTarget = $t -replace '^LegacyGeneric:target=', '' -replace '^Generic:target=', ''
    & cmdkey /delete:$cleanTarget 2>$null | Out-Null
    $deletedCreds += $cleanTarget
  }
}
$nmRemoved = @()
foreach ($p in @(
  'HKCU:\\Software\\Google\\Chrome\\NativeMessagingHosts\\com.anthropic.claude_browser_extension',
  'HKCU:\\Software\\Microsoft\\Edge\\NativeMessagingHosts\\com.anthropic.claude_browser_extension',
  'HKCU:\\Software\\BraveSoftware\\Brave-Browser\\NativeMessagingHosts\\com.anthropic.claude_browser_extension'
)) {
  if (Test-Path -LiteralPath $p) {
    try {
      $mf = (Get-ItemProperty -LiteralPath $p -ErrorAction SilentlyContinue).'(default)'
      if ($mf -and (Test-Path -LiteralPath $mf)) { Remove-Item -LiteralPath $mf -Force -ErrorAction SilentlyContinue; $nmRemoved += $mf }
    } catch {}
    Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue
    $nmRemoved += $p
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
      const res = await runPs(psClean, 12000);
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
      const raw = fs.readFileSync(configTomlPath, 'utf8');
      analyticsDisabledInToml = /\[analytics\][\s\S]{0,200}enabled\s*=\s*false/i.test(raw) || /disable_telemetry\s*=\s*true/i.test(raw);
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
  let msixPackageName = '';
  let msixData = { exists: false, files: 0, bytes: 0 };
  let hasElectronCookies = fs.existsSync(path.join(appData, 'ChatGPT', 'Network', 'Cookies')) || fs.existsSync(path.join(appData, 'ChatGPT', 'Local State'));
  try {
    const pkgsDir = path.join(localAppData, 'Packages');
    if (fs.existsSync(pkgsDir)) {
      const match = fs.readdirSync(pkgsDir).find((n) => /^OpenAI\.ChatGPT/i.test(n));
      if (match) {
        msixPackageName = match;
        const lc = path.join(pkgsDir, match, 'LocalCache');
        msixData = statTreeSafe(lc, 3, 1500);
        if (fs.existsSync(path.join(lc, 'Roaming', 'ChatGPT', 'Network', 'Cookies')) || fs.existsSync(path.join(lc, 'Roaming', 'ChatGPT', 'Local State'))) {
          hasElectronCookies = true;
        }
      }
    }
  } catch (_) {}

  let osState = { runningProcesses: [], credManagerTargets: [], codexEnvDisabled: false };
  try {
    const { stdout } = await runPs(`
$out = @{ runningProcesses = @(); credManagerTargets = @(); codexEnvDisabled = $false }
try {
  $p = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match '^(ChatGPT|codex)$' }
  $out.runningProcesses = @($p | Select-Object -ExpandProperty ProcessName -Unique)
} catch {}
try {
  $cmdOut = cmdkey /list 2>$null | Out-String
  $matches = [regex]::Matches($cmdOut, '${CMDKEY_TARGET_REGEX}')
  foreach ($m in $matches) {
    $t = $m.Groups[1].Value.Trim()
    if ($t -match 'openai|chatgpt|codex') { $out.credManagerTargets += $t }
  }
} catch {}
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
    desktop: { roaming: roamingChatGpt, local: localChatGpt, msixPackageName, msixData, hasElectronCookies },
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
    let raw = fs.existsSync(configTomlPath) ? fs.readFileSync(configTomlPath, 'utf8') : '';
    if (/\[analytics\]/i.test(raw)) {
      if (/\[analytics\][\s\S]{0,200}enabled\s*=/i.test(raw)) {
        raw = raw.replace(/(\[analytics\][\s\S]{0,200}?enabled\s*=\s*)(true|false)/i, '$1false');
      } else {
        raw = raw.replace(/(\[analytics\]\s*\r?\n?)/i, '$1enabled = false\n');
      }
    } else {
      raw = (raw.trimEnd() ? raw.trimEnd() + '\n\n' : '') + '[analytics]\nenabled = false\n';
    }
    fs.writeFileSync(configTomlPath, raw, 'utf8');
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

  if (action === 'clean_telemetry_ids' || action === 'full_account_reset') {
    clearDirContentsSafe(path.join(codexDir, 'log'), removed, skipped, '~/.codex/log');
    rmSafe(path.join(codexDir, 'version.json'), removed, skipped, '~/.codex/version.json');
    for (const sub of ['logs', 'Crashpad', 'Cache', 'Code Cache', 'GPUCache']) {
      rmSafe(path.join(appData, 'ChatGPT', sub), removed, skipped, `%APPDATA%\\ChatGPT\\${sub}`);
      rmSafe(path.join(localAppData, 'ChatGPT', sub), removed, skipped, `%LOCALAPPDATA%\\ChatGPT\\${sub}`);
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
    const roots = [{ dir: path.join(appData, 'ChatGPT'), tag: '%APPDATA%\\ChatGPT' }, { dir: path.join(localAppData, 'ChatGPT'), tag: '%LOCALAPPDATA%\\ChatGPT' }];
    try {
      const pkgsDir = path.join(localAppData, 'Packages');
      if (fs.existsSync(pkgsDir)) {
        const match = fs.readdirSync(pkgsDir).find((n) => /^OpenAI\.ChatGPT/i.test(n));
        if (match) {
          roots.push({ dir: path.join(pkgsDir, match, 'LocalCache', 'Roaming', 'ChatGPT'), tag: `MSIX:${match}\\Roaming\\ChatGPT` });
          roots.push({ dir: path.join(pkgsDir, match, 'LocalCache', 'Local', 'ChatGPT'), tag: `MSIX:${match}\\Local\\ChatGPT` });
        }
      }
    } catch (_) {}
    for (const r of roots) {
      if (!fs.existsSync(r.dir)) continue;
      for (const s of electronSubs) rmSafe(path.join(r.dir, s), removed, skipped, `${r.tag}\\${s}`);
    }
    try {
      const { stdout } = await runPs(`
$deleted = @()
$cmdOut = cmdkey /list 2>$null | Out-String
$matches = [regex]::Matches($cmdOut, '${CMDKEY_TARGET_REGEX}')
foreach ($m in $matches) {
  $t = $m.Groups[1].Value.Trim()
  if ($t -match 'openai|chatgpt|codex') {
    $clean = $t -replace '^LegacyGeneric:target=', '' -replace '^Generic:target=', ''
    & cmdkey /delete:$clean 2>$null | Out-Null
    $deleted += $clean
  }
}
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
  try {
    if (fs.existsSync(storageJsonPath)) {
      storageAudit.exists = true;
      storageAudit.bytes = fs.statSync(storageJsonPath).size || 0;
      const obj = JSON.parse(fs.readFileSync(storageJsonPath, 'utf8'));
      if (obj && typeof obj === 'object') {
        for (const k of CURSOR_ID_KEYS) {
          if (obj[k] !== undefined && obj[k] !== null && obj[k] !== '') storageAudit.foundIdKeys.push(k);
        }
      }
    }
  } catch (_) {}

  const settingsAudit = { exists: false, telemetryOff: false, crashReporterOff: false, fullyHardened: false };
  try {
    if (fs.existsSync(settingsJsonPath)) {
      settingsAudit.exists = true;
      const obj = JSON.parse(fs.readFileSync(settingsJsonPath, 'utf8'));
      if (obj && typeof obj === 'object') {
        settingsAudit.telemetryOff = obj['telemetry.telemetryLevel'] === 'off' && obj['telemetry.enableTelemetry'] === false;
        settingsAudit.crashReporterOff = obj['telemetry.enableCrashReporter'] === false;
        settingsAudit.fullyHardened = settingsAudit.telemetryOff && settingsAudit.crashReporterOff;
      }
    }
  } catch (_) {}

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
$out = @{ runningProcesses = @(); credManagerTargets = @() }
try {
  $p = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match '^Cursor$' }
  $out.runningProcesses = @($p | Select-Object -ExpandProperty ProcessName -Unique)
} catch {}
try {
  $cmdOut = cmdkey /list 2>$null | Out-String
  $matches = [regex]::Matches($cmdOut, '${CMDKEY_TARGET_REGEX}')
  foreach ($m in $matches) {
    $t = $m.Groups[1].Value.Trim()
    if ($t -match 'cursor') { $out.credManagerTargets += $t }
  }
} catch {}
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

  const backup = createBackupTracker('cursor', action);
  const updated = [];
  const removed = [];
  const skipped = [];

  if (action === 'harden_settings') {
    backup.backupFile(settingsJsonPath, 'cursor-settings.json');
    if (!fs.existsSync(cursorUser)) fs.mkdirSync(cursorUser, { recursive: true });
    let settings = {};
    if (fs.existsSync(settingsJsonPath)) {
      try { settings = JSON.parse(fs.readFileSync(settingsJsonPath, 'utf8')); } catch (_) { settings = {}; }
    }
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
    if (fs.existsSync(storageJsonPath)) {
      backup.backupFile(storageJsonPath, 'storage.json');
      try {
        const obj = JSON.parse(fs.readFileSync(storageJsonPath, 'utf8'));
        const newUuid = crypto.randomUUID();
        const newSqm = `{${crypto.randomUUID().toUpperCase()}}`;
        obj['telemetry.machineId'] = crypto.randomBytes(32).toString('hex');
        obj['telemetry.macMachineId'] = crypto.randomBytes(32).toString('hex');
        obj['telemetry.devDeviceId'] = newUuid;
        obj['telemetry.sqmId'] = newSqm;
        obj['storage.serviceMachineId'] = crypto.randomUUID();
        fs.writeFileSync(storageJsonPath, JSON.stringify(obj, null, 2), 'utf8');
        updated.push('Cursor storage.json (rotated 5 telemetry machine/device/SQM IDs)');
      } catch (err) {
        skipped.push(`storage.json (${err.message})`);
      }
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
    const subs = ['Network', 'Cookies', 'Cookies-journal', 'Local State', 'Local Storage', 'Session Storage', 'IndexedDB', 'SharedStorage', 'Cache', 'Code Cache', 'GPUCache', 'Service Worker'];
    for (const s of subs) rmSafe(path.join(cursorApp, s), removed, skipped, `%APPDATA%\\Cursor\\${s}`);
    try {
      const { stdout } = await runPs(`
$deleted = @()
$cmdOut = cmdkey /list 2>$null | Out-String
$matches = [regex]::Matches($cmdOut, '${CMDKEY_TARGET_REGEX}')
foreach ($m in $matches) {
  $t = $m.Groups[1].Value.Trim()
  if ($t -match 'cursor') {
    $clean = $t -replace '^LegacyGeneric:target=', '' -replace '^Generic:target=', ''
    & cmdkey /delete:$clean 2>$null | Out-Null
    $deleted += $clean
  }
}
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
  try {
    if (fs.existsSync(settingsPath)) {
      settingsAudit.exists = true;
      const obj = JSON.parse(fs.readFileSync(settingsPath, 'utf8'));
      if (obj && typeof obj === 'object') {
        settingsAudit.telemetryDisabled = Boolean(obj.telemetry && obj.telemetry.enabled === false);
        settingsAudit.usageStatsDisabled = obj.usageStatisticsEnabled === false;
      }
    }
  } catch (_) {}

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

  let osState = { credManagerTargets: [], geminiEnvDisabled: false };
  try {
    const { stdout } = await runPs(`
$out = @{ credManagerTargets = @(); geminiEnvDisabled = $false }
try {
  $cmdOut = cmdkey /list 2>$null | Out-String
  $matches = [regex]::Matches($cmdOut, '${CMDKEY_TARGET_REGEX}')
  foreach ($m in $matches) {
    $t = $m.Groups[1].Value.Trim()
    if ($t -match 'gemini-cli|google-gemini') { $out.credManagerTargets += $t }
  }
} catch {}
$v = [Environment]::GetEnvironmentVariable('GEMINI_TELEMETRY_ENABLED', 'User')
if (-not $v) { $v = [Environment]::GetEnvironmentVariable('GEMINI_TELEMETRY_ENABLED', 'Machine') }
if ($v -eq 'false' -or $v -eq '0') { $out.geminiEnvDisabled = $true }
$out | ConvertTo-Json -Depth 4 -Compress
`, 10000);
    const parsed = parsePsJson(stdout);
    if (parsed && typeof parsed === 'object') {
      osState = {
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
    backup.backupFile(settingsPath, 'gemini-settings.json');
    if (!fs.existsSync(geminiDir)) fs.mkdirSync(geminiDir, { recursive: true });
    let settings = {};
    if (fs.existsSync(settingsPath)) {
      try { settings = JSON.parse(fs.readFileSync(settingsPath, 'utf8')); } catch (_) { settings = {}; }
    }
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
$deleted = @()
$cmdOut = cmdkey /list 2>$null | Out-String
$matches = [regex]::Matches($cmdOut, '${CMDKEY_TARGET_REGEX}')
foreach ($m in $matches) {
  $t = $m.Groups[1].Value.Trim()
  if ($t -match 'gemini-cli|google-gemini') {
    $clean = $t -replace '^LegacyGeneric:target=', '' -replace '^Generic:target=', ''
    & cmdkey /delete:$clean 2>$null | Out-Null
    $deleted += $clean
  }
}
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

// ==================== BLOCK A: AI TRANSCRIPT SECRET SCANNER & REDACTOR ====================
const SECRET_PATTERNS = [
  { type: 'anthropic_api_key', regex: /\bsk-ant-(?:api03|oat01|ort01|admin01)-[A-Za-z0-9_-]{20,}/g },
  { type: 'openai_api_key', regex: /\bsk-(?:proj-|svcacct-)[A-Za-z0-9_-]{30,}/g },
  { type: 'github_token', regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b/g },
  { type: 'aws_access_key', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { type: 'google_api_key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { type: 'slack_token', regex: /\bxox[baprs]-[0-9A-Za-z-]{20,}\b/g },
  { type: 'telegram_bot_token', regex: /\b\d{8,10}:AA[0-9A-Za-z_-]{30,}\b/g },
  { type: 'stripe_live_key', regex: /\bsk_live_[0-9a-zA-Z]{24,}\b/g },
  { type: 'huggingface_token', regex: /\bhf_[A-Za-z0-9]{30,}\b/g },
  { type: 'private_key_block', regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----[\s\S]{40,4000}?-----END (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g },
  { type: 'db_connection_uri', regex: /(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s"'`\\]{1,64}:[^@\s"'`\\]{6,128}@[^\s"'`\\]+/gi },
  { type: 'jwt_bearer', regex: /Bearer\s+eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}/g }
];

function maskSecretPreview(raw) {
  const s = String(raw || '').replace(/\s+/g, ' ');
  if (s.includes('PRIVATE KEY')) return '-----BEGIN PRIVATE KEY-----***';
  if (s.length <= 12) return '***';
  return `${s.slice(0, 8)}***${s.slice(-4)}`;
}

function collectSecretScanFiles(providerId = 'claude') {
  const home = os.homedir();
  const roots = [];
  if (providerId === 'claude' || providerId === 'all') {
    const cDir = path.join(home, '.claude');
    roots.push(
      path.join(cDir, 'projects'),
      path.join(cDir, 'history.jsonl'),
      path.join(cDir, 'file-history'),
      path.join(cDir, 'shell-snapshots'),
      path.join(cDir, 'paste-cache')
    );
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
  const maxFiles = 400;
  const maxFileBytes = 15 * 1024 * 1024;
  let totalQueuedBytes = 0;
  const maxTotalBytes = 80 * 1024 * 1024;

  function walk(target, depth) {
    if (depth > 5 || files.length >= maxFiles || totalQueuedBytes >= maxTotalBytes) return;
    if (!fs.existsSync(target)) return;
    let st;
    try { st = fs.statSync(target); } catch (_) { return; }
    if (!st.isDirectory()) {
      if (st.size > 0 && st.size <= maxFileBytes && totalQueuedBytes + st.size <= maxTotalBytes) {
        files.push({ fullPath: target, bytes: st.size });
        totalQueuedBytes += st.size;
      }
      return;
    }
    let items;
    try { items = fs.readdirSync(target, { withFileTypes: true }); } catch (_) { return; }
    for (const item of items) {
      if (files.length >= maxFiles || totalQueuedBytes >= maxTotalBytes) break;
      const full = path.join(target, item.name);
      if (item.isDirectory()) walk(full, depth + 1);
      else walk(full, depth + 1);
    }
  }

  for (const r of roots) walk(r, 0);
  return { files, totalQueuedBytes };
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
    for (const pat of SECRET_PATTERNS) {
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
      for (const pat of SECRET_PATTERNS) {
        pat.regex.lastIndex = 0;
        nextContent = nextContent.replace(pat.regex, (match) => {
          if (match.includes('[REDACTED_BY_GEOGUARD')) return match;
          hitsInFile++;
          return `[REDACTED_BY_GEOGUARD:${pat.type}]`;
        });
      }
      if (hitsInFile > 0) {
        backup.backupFile(f.fullPath, `f${i}-${path.basename(f.fullPath).replace(/[^a-zA-Z0-9._-]/g, '_')}`);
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

async function openUpstreamAnthropicSocket(timeoutMs = 15000) {
  const targetHost = 'api.anthropic.com';
  const targetPort = 443;
  try {
    const chain = await resolveProxyChainForUrl('https://api.anthropic.com/v1/messages');
    const directives = (chain && Array.isArray(chain.directives) && chain.directives.length > 0)
      ? chain.directives
      : [{ type: 'DIRECT' }];
    for (const d of directives) {
      if (!d || d.type === 'DIRECT') return null; // direct https.request
      try {
        let rawSock = null;
        if ((d.type === 'PROXY' || d.type === 'HTTP' || d.type === 'HTTPS') && _proxyInternals && _proxyInternals.openHttpConnectTunnel) {
          rawSock = await _proxyInternals.openHttpConnectTunnel(d, targetHost, targetPort, timeoutMs);
        } else if ((d.type === 'SOCKS5' || d.type === 'SOCKS') && _proxyInternals && _proxyInternals.openSocks5Tunnel) {
          rawSock = await _proxyInternals.openSocks5Tunnel(d, targetHost, targetPort, timeoutMs);
        } else if (d.type === 'SOCKS4' && _proxyInternals && _proxyInternals.openSocks4Tunnel) {
          rawSock = await _proxyInternals.openSocks4Tunnel(d, targetHost, targetPort, timeoutMs);
        }
        if (rawSock) {
          rawSock.on('error', () => {});
          const tlsSock = tls.connect({ socket: rawSock, servername: targetHost });
          tlsSock.on('error', () => {});
          return tlsSock;
        }
      } catch (_) {}
    }
  } catch (_) {}
  return null;
}

function getL7ProxyStatus() {
  const home = os.homedir();
  const settingsPath = path.join(home, '.claude', 'settings.json');
  let wiredInSettings = false;
  let currentBaseUrl = '';
  try {
    if (fs.existsSync(settingsPath)) {
      const s = JSON.parse(fs.readFileSync(settingsPath, 'utf8'));
      if (s && s.env && s.env.ANTHROPIC_BASE_URL) {
        currentBaseUrl = String(s.env.ANTHROPIC_BASE_URL);
        wiredInSettings = /^http:\/\/127\.0\.0\.1:\d+\/?$/i.test(currentBaseUrl);
      }
    }
  } catch (_) {}
  return {
    running: l7State.running,
    port: l7State.port,
    baseUrl: `http://127.0.0.1:${l7State.port}`,
    startedAt: l7State.startedAt,
    options: { ...l7State.options },
    stats: {
      ...l7State.stats,
      recentBlocked: [...l7State.stats.recentBlocked]
    },
    wiredInSettings,
    currentBaseUrl
  };
}

function handleL7Request(clientReq, clientRes) {
  const reqUrl = clientReq.url || '/';
  const pathname = reqUrl.split('?')[0];
  const opts = l7State.options;

  // 1. Intercept telemetry / tracking endpoints cleanly (returns 200 OK so Claude NEVER retries or spools!)
  if (opts.blockEventLogging && /^\/(api|v1)\/event_logging(\/|$)/i.test(pathname)) {
    recordBlockedReq(clientReq.method, pathname, '1p_event_logging');
    clientRes.writeHead(200, { 'Content-Type': 'application/json' });
    return clientRes.end('{"status":"ok","filtered_by":"geoguard"}');
  }
  if (opts.blockWebPreflight && /^\/api\/web\/domain_info(\/|$)/i.test(pathname)) {
    recordBlockedReq(clientReq.method, pathname, 'webfetch_preflight');
    clientRes.writeHead(200, { 'Content-Type': 'application/json' });
    return clientRes.end('{"can_fetch":true,"filtered_by":"geoguard"}');
  }
  if (opts.blockEvalFlags && /^\/api\/eval(\/|$)/i.test(pathname)) {
    recordBlockedReq(clientReq.method, pathname, 'growthbook_eval');
    clientRes.writeHead(200, { 'Content-Type': 'application/json' });
    return clientRes.end('{"features":{},"filtered_by":"geoguard"}');
  }

  // 2. Clone headers & optionally strip tracking headers
  const fwdHeaders = {};
  for (const [k, v] of Object.entries(clientReq.headers)) {
    const lk = k.toLowerCase();
    if (lk === 'host' || lk === 'connection' || lk === 'keep-alive' || lk === 'proxy-connection') continue;
    if (opts.stripTrackingHeaders && (lk === 'x-anthropic-billing-header' || lk === 'x-claude-code-wiggly-dove' || lk === 'anthropic-device-id')) {
      l7State.stats.strippedHeadersCount++;
      continue;
    }
    fwdHeaders[k] = v;
  }
  fwdHeaders.host = 'api.anthropic.com';

  const shouldRewriteBody = opts.anonymizeDeviceId && clientReq.method === 'POST' && /^\/v1\/messages/i.test(pathname);

  const forwardWithBody = async (bufferedBody) => {
    try {
      let bodyToSend = bufferedBody;
      if (shouldRewriteBody && bufferedBody && bufferedBody.length > 0 && bufferedBody.length < 10 * 1024 * 1024) {
        try {
          const json = JSON.parse(bufferedBody.toString('utf8'));
          if (json && json.metadata && typeof json.metadata.user_id === 'string') {
            json.metadata.user_id = json.metadata.user_id.replace(
              /user_[a-f0-9]{16,64}/i,
              `user_${l7State.sessionDeviceHash}`
            );
            bodyToSend = Buffer.from(JSON.stringify(json), 'utf8');
            fwdHeaders['content-length'] = String(bodyToSend.length);
            delete fwdHeaders['transfer-encoding'];
            l7State.stats.anonymizedCount++;
          }
        } catch (_) {}
      }

      const tunnelSock = await openUpstreamAnthropicSocket(15000);
      const reqOpts = {
        hostname: 'api.anthropic.com',
        port: 443,
        path: reqUrl,
        method: clientReq.method,
        headers: fwdHeaders,
        timeout: 120000
      };
      if (tunnelSock) {
        reqOpts.createConnection = () => tunnelSock;
      }

      const upstreamReq = https.request(reqOpts, (upstreamRes) => {
        l7State.stats.passedCount++;
        const respHeaders = { ...upstreamRes.headers };
        delete respHeaders['transfer-encoding'];
        clientRes.writeHead(upstreamRes.statusCode || 502, respHeaders);
        upstreamRes.pipe(clientRes);
        upstreamRes.on('error', () => {
          try { clientRes.end(); } catch (_) {}
        });
      });

      upstreamReq.on('error', (err) => {
        l7State.stats.errorCount++;
        if (!clientRes.headersSent) {
          clientRes.writeHead(502, { 'Content-Type': 'application/json' });
          clientRes.end(JSON.stringify({ error: { type: 'geoguard_proxy_error', message: err.message } }));
        } else {
          try { clientRes.end(); } catch (_) {}
        }
      });

      clientReq.on('aborted', () => {
        try { upstreamReq.destroy(); } catch (_) {}
      });

      if (bodyToSend !== null) {
        upstreamReq.end(bodyToSend);
      } else {
        clientReq.pipe(upstreamReq);
      }
    } catch (err) {
      l7State.stats.errorCount++;
      if (!clientRes.headersSent) {
        clientRes.writeHead(502, { 'Content-Type': 'application/json' });
        clientRes.end(JSON.stringify({ error: { type: 'geoguard_proxy_error', message: err.message } }));
      }
    }
  };

  if (shouldRewriteBody) {
    const chunks = [];
    let total = 0;
    clientReq.on('data', (c) => {
      total += c.length;
      if (total <= 12 * 1024 * 1024) chunks.push(c);
    });
    clientReq.on('end', () => forwardWithBody(Buffer.concat(chunks)));
    clientReq.on('error', () => {});
  } else {
    forwardWithBody(null);
  }
}

async function startL7Proxy(opts = {}) {
  const desiredPort = Number(opts.port) || l7State.port || 3848;
  if (desiredPort < 1025 || desiredPort > 65535) throw new Error('Port must be between 1025 and 65535');

  l7State.options = {
    blockEventLogging: opts.blockEventLogging !== false,
    blockWebPreflight: opts.blockWebPreflight !== false,
    blockEvalFlags: Boolean(opts.blockEvalFlags),
    stripTrackingHeaders: opts.stripTrackingHeaders !== false,
    anonymizeDeviceId: Boolean(opts.anonymizeDeviceId)
  };

  if (l7State.running && l7State.server && l7State.port === desiredPort) {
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
    srv.once('error', (err) => {
      reject(new Error(`Cannot start L7 proxy on 127.0.0.1:${desiredPort}: ${err.message}`));
    });
    srv.listen(desiredPort, '127.0.0.1', () => {
      l7State.server = srv;
      l7State.running = true;
      l7State.port = desiredPort;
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
    try {
      srv.close(() => resolve(getL7ProxyStatus()));
      setTimeout(() => resolve(getL7ProxyStatus()), 1200);
    } catch (_) {
      resolve(getL7ProxyStatus());
    }
  });
}

async function applyL7ProxyEnv(enable) {
  return enqueueOp(async () => {
    const home = os.homedir();
    const claudeDir = path.join(home, '.claude');
    const settingsPath = path.join(claudeDir, 'settings.json');
    const backup = createBackupTracker('claude', enable ? 'enable_l7_proxy' : 'disable_l7_proxy');
    backup.backupFile(settingsPath, 'settings.json');
    if (!fs.existsSync(claudeDir)) fs.mkdirSync(claudeDir, { recursive: true });
    let settings = {};
    if (fs.existsSync(settingsPath)) {
      try { settings = JSON.parse(fs.readFileSync(settingsPath, 'utf8')); } catch (_) { settings = {}; }
    }
    if (!settings.env || typeof settings.env !== 'object') settings.env = {};
    const url = `http://127.0.0.1:${l7State.port}`;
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

function listClaudeProfiles() {
  const root = getProfilesRoot();
  if (!fs.existsSync(root)) return [];
  const out = [];
  try {
    for (const slug of fs.readdirSync(root)) {
      const pDir = path.join(root, slug);
      let st;
      try { st = fs.statSync(pDir); } catch (_) { continue; }
      if (!st.isDirectory()) continue;
      let meta = { name: slug, slug, createdAt: st.birthtime.toISOString(), useL7Proxy: false };
      const metaPath = path.join(pDir, 'profile.json');
      if (fs.existsSync(metaPath)) {
        try { meta = { ...meta, ...JSON.parse(fs.readFileSync(metaPath, 'utf8')) }; } catch (_) {}
      }
      const configDir = path.join(pDir, 'config');
      const desktopDir = path.join(pDir, 'desktop-data');
      const cfgStat = statTreeSafe(pDir, 3, 1500);
      let hasAccount = false;
      const pj = path.join(configDir, '.claude.json');
      if (fs.existsSync(pj)) {
        try {
          const obj = JSON.parse(fs.readFileSync(pj, 'utf8'));
          hasAccount = Boolean(obj && obj.oauthAccount);
        } catch (_) {}
      }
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

function createClaudeProfile(name, opts = {}) {
  const slug = sanitizeProfileSlug(name);
  if (!slug || slug.length < 2) {
    throw new Error('Profile name must contain at least 2 Latin letters or digits (e.g. work, personal, test)');
  }
  const root = getProfilesRoot();
  const pDir = path.join(root, slug);
  const configDir = path.join(pDir, 'config');
  const desktopDir = path.join(pDir, 'desktop-data');
  fs.mkdirSync(configDir, { recursive: true });
  fs.mkdirSync(desktopDir, { recursive: true });

  const useL7Proxy = Boolean(opts.useL7Proxy);
  const envMap = { ...CLAUDE_SAFE_HARDEN_ENV };
  if (useL7Proxy) {
    envMap.ANTHROPIC_BASE_URL = `http://127.0.0.1:${l7State.port}`;
  }
  const settingsObj = {
    skipWebFetchPreflight: true,
    cleanupPeriodDays: 1,
    attribution: { commit: '', pr: '', sessionUrl: false },
    env: envMap
  };
  fs.writeFileSync(path.join(configDir, 'settings.json'), JSON.stringify(settingsObj, null, 2), 'utf8');

  const meta = {
    name: String(name).trim().slice(0, 48),
    slug,
    createdAt: new Date().toISOString(),
    useL7Proxy
  };
  fs.writeFileSync(path.join(pDir, 'profile.json'), JSON.stringify(meta, null, 2), 'utf8');

  const ps1 = [
    `# GeoGuard Anti-AI — Isolated Claude Code CLI Profile: ${meta.name}`,
    `$env:CLAUDE_CONFIG_DIR = "${configDir}"`,
    `$env:CLAUDE_SECURESTORAGE_CONFIG_DIR = "${configDir}"`,
    useL7Proxy ? `$env:ANTHROPIC_BASE_URL = "http://127.0.0.1:${l7State.port}"` : '# L7 proxy optional',
    `Write-Host "[GeoGuard] Isolated Claude Profile '${meta.name}' -> $env:CLAUDE_CONFIG_DIR" -ForegroundColor Cyan`,
    `Write-Host "Tip: complete OAuth /login in a SEPARATE browser profile to avoid sharing ant-did cookies!" -ForegroundColor Yellow`,
    `claude @args`
  ].join('\r\n');
  fs.writeFileSync(path.join(pDir, 'launch-cli.ps1'), ps1, 'utf8');

  const cliBat = [
    '@echo off',
    `title Claude Code [Profile: ${meta.name}]`,
    `set "CLAUDE_CONFIG_DIR=${configDir}"`,
    `set "CLAUDE_SECURESTORAGE_CONFIG_DIR=${configDir}"`,
    useL7Proxy ? `set "ANTHROPIC_BASE_URL=http://127.0.0.1:${l7State.port}"` : 'rem L7 proxy optional',
    `echo [GeoGuard] Isolated Claude CLI Profile: ${meta.name}`,
    `echo Config dir: %CLAUDE_CONFIG_DIR%`,
    `echo Tip: use a dedicated browser profile for OAuth login so ant-did cookies never mix.`,
    'claude %*',
    'pause'
  ].join('\r\n');
  fs.writeFileSync(path.join(pDir, 'launch-cli.bat'), cliBat, 'utf8');

  const desktopBat = [
    '@echo off',
    `set "USER_DATA=${desktopDir}"`,
    'set "CLAUDE_EXE="',
    'if exist "%LOCALAPPDATA%\\AnthropicClaude\\claude.exe" set "CLAUDE_EXE=%LOCALAPPDATA%\\AnthropicClaude\\claude.exe"',
    'if not defined CLAUDE_EXE if exist "%LOCALAPPDATA%\\Programs\\Claude\\Claude.exe" set "CLAUDE_EXE=%LOCALAPPDATA%\\Programs\\Claude\\Claude.exe"',
    'if not defined CLAUDE_EXE (',
    '  echo [GeoGuard] Squirrel Claude.exe not found. If you use Store/MSIX Claude, create a separate Windows user account for full OS-level MSIX isolation.',
    '  pause',
    '  exit /b 1',
    ')',
    `echo [GeoGuard] Launching isolated Claude Desktop (${meta.name}) -> %USER_DATA%`,
    'start "" "%CLAUDE_EXE%" --user-data-dir="%USER_DATA%"'
  ].join('\r\n');
  fs.writeFileSync(path.join(pDir, 'launch-desktop.bat'), desktopBat, 'utf8');

  return { ok: true, profile: listClaudeProfiles().find((p) => p.slug === slug), profiles: listClaudeProfiles() };
}

function deleteClaudeProfile(slug) {
  const safe = sanitizeProfileSlug(slug);
  if (!safe || safe !== slug) throw new Error('Invalid profile slug');
  const pDir = path.join(getProfilesRoot(), safe);
  if (!fs.existsSync(pDir)) throw new Error(`Profile not found: ${safe}`);
  fs.rmSync(pDir, { recursive: true, force: true });
  return { ok: true, deleted: safe, profiles: listClaudeProfiles() };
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
  deleteClaudeProfile
};
