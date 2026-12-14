const http = require('http');
const https = require('https');
const tls = require('tls');
const fs = require('fs');

// Trust Windows System Root CAs (corporate proxies, DLP, antivirus HTTPS inspection) alongside Node's bundled CAs
try {
  if (typeof tls.getCACertificates === 'function' && typeof tls.setDefaultCACertificates === 'function') {
    const mergedCas = [...new Set([...tls.getCACertificates('default'), ...tls.getCACertificates('system')])];
    if (mergedCas.length > 0) tls.setDefaultCACertificates(mergedCas);
  }
} catch (_) {}
const APP_VERSION = '1.2.2';
const GITHUB_REPO = 'Gumko/geoguard-anti-ai';
const os = require('os');
const path = require('path');
const { execFileSync, spawn } = require('child_process');
let seaMod = null;
let isSea = false;
try {
  seaMod = require('node:sea');
  isSea = seaMod.isSea();
} catch (_) {}
const { CATEGORIES, GITHUB_SOURCES } = require('./rules');
const {
  scanSystem,
  toggleRule,
  applyBatch,
  applyPreset,
  restoreAll,
  clearLocationCache,
  generateExportScript
} = require('./engine');
const {
  SPLIT_SERVICES,
  scanAiAppsAndHistory,
  scanInstalledBrowsers,
  scanNetworkDeep,
  runLiveIpLeakTest,
  runServicesCheckSuite,
  checkSingleService,
  inspectIpDeep,
  scanExifGpsFolder,
  scanExifGpsBuffers,
  proxyAwareGet
} = require('./scanners');
const {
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
} = require('./ai-hygiene');

const PORT = Number(process.env.PORT) || 3847;
const HOST = '127.0.0.1';
const PUBLIC_DIR = path.join(__dirname, 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon'
};

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store'
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    let settled = false;
    req.on('data', (chunk) => {
      if (settled) return;
      raw += chunk;
      if (raw.length > 8 * 1024 * 1024) {
        settled = true;
        req.destroy();
        reject(new Error('Payload too large'));
      }
    });
    req.on('end', () => {
      if (settled) return;
      settled = true;
      try {
        resolve(raw ? JSON.parse(raw) : {});
      } catch (err) {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

const serverErrors = [];

function sanitizeDebugText(str) {
  let s = String(str || '');
  try {
    const user = os.userInfo().username;
    if (user && user.length > 1) {
      s = s.replace(new RegExp(user.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi'), '<USER>');
    }
  } catch (_) {}
  try {
    const host = os.hostname();
    if (host && host.length > 1) {
      s = s.replace(new RegExp(host.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi'), '<PC>');
    }
  } catch (_) {}
  s = s.replace(/([A-Za-z]:\\Users\\)[^\\/\r\n]+/gi, '$1<USER>');
  s = s.replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, '<IPv4>');
  s = s.replace(/(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{0,4}|::(?:[0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F]{1,4}/g, '<IPv6>');
  s = s.replace(/\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/g, '<MAC>');
  s = s.replace(/\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b/g, '<GUID>');
  return s;
}

function recordServerError(source, err) {
  const msg = sanitizeDebugText(err && err.message ? err.message : String(err || 'Unknown error'));
  serverErrors.push({
    ts: new Date().toISOString(),
    source: sanitizeDebugText(source),
    message: msg
  });
  if (serverErrors.length > 80) serverErrors.shift();
}

// Never let an unhandled async socket/TLS/proxy error kill the local server process
process.on('uncaughtException', (err) => {
  recordServerError('uncaughtException', err);
});
process.on('unhandledRejection', (reason) => {
  recordServerError('unhandledRejection', reason instanceof Error ? reason : new Error(String(reason || 'Unhandled rejection')));
});

const server = http.createServer(async (req, res) => {
  let pathname = '/';
  try {
    const url = new URL(req.url || '/', `http://${HOST}:${PORT}`);
    pathname = url.pathname;

    if (isShuttingDown) {
      res.writeHead(503, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('Server shutting down');
    }

    // Any real request (including /api/meta probe from a relaunched instance or GET /) cancels pending shutdown
    if (pathname !== '/api/window-closing') {
      markClientAlive();
    }

    // Reject cross-origin POST requests to localhost (CSRF protection)
    if (req.method === 'POST') {
      const origin = String(req.headers.origin || '');
      if (origin && !/^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/i.test(origin)) {
        return sendJson(res, 403, { error: 'Forbidden cross-origin request' });
      }
    }

    if (pathname === '/api/meta' && req.method === 'GET') {
      return sendJson(res, 200, { version: APP_VERSION, repo: GITHUB_REPO, categories: CATEGORIES, sources: GITHUB_SOURCES, splitServices: SPLIT_SERVICES, aiHygieneProviders: AI_HYGIENE_PROVIDERS });
    }

    if (pathname === '/api/check-update' && req.method === 'GET') {
      const resp = await proxyAwareGet(`https://api.github.com/repos/${GITHUB_REPO}/releases/latest`, {
        timeout: 7000,
        headers: {
          'User-Agent': `GeoGuard-Anti-AI/${APP_VERSION}`,
          Accept: 'application/vnd.github+json'
        }
      });
      if (resp.statusCode !== 200) {
        throw new Error(`GitHub API HTTP ${resp.statusCode}`);
      }
      const j = JSON.parse(resp.body || '{}');
      const latestTag = String(j.tag_name || '').trim();
      const latestClean = latestTag.replace(/^v/i, '');
      const cmp = (a, b) => {
        const pa = String(a).split('.').map((x) => parseInt(x, 10) || 0);
        const pb = String(b).split('.').map((x) => parseInt(x, 10) || 0);
        for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
          if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) - (pb[i] || 0);
        }
        return 0;
      };
      return sendJson(res, 200, {
        currentVersion: APP_VERSION,
        latestVersion: latestClean || APP_VERSION,
        latestTag: latestTag || `v${APP_VERSION}`,
        updateAvailable: latestClean ? cmp(latestClean, APP_VERSION) > 0 : false,
        releaseUrl: j.html_url || `https://github.com/${GITHUB_REPO}/releases/latest`
      });
    }

    if (pathname === '/api/ping' && req.method === 'POST') {
      markClientAlive();
      return sendJson(res, 200, { ok: true });
    }

    if (pathname === '/api/window-closing' && req.method === 'POST') {
      scheduleShutdownIfClosed();
      return sendJson(res, 200, { ok: true });
    }

    if (pathname === '/api/scan' && req.method === 'GET') {
      const data = await scanSystem();
      return sendJson(res, 200, data);
    }

    if (pathname === '/api/ai-audit' && req.method === 'GET') {
      const data = await scanAiAppsAndHistory();
      return sendJson(res, 200, data);
    }

    if (pathname === '/api/browsers' && req.method === 'GET') {
      const browsers = await scanInstalledBrowsers();
      return sendJson(res, 200, { browsers });
    }

    if (pathname === '/api/network-deep' && req.method === 'GET') {
      const data = await scanNetworkDeep();
      return sendJson(res, 200, data);
    }

    if (pathname === '/api/live-ip-test' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const data = await runLiveIpLeakTest(body.geoName || '', body.timeZoneId || '');
      return sendJson(res, 200, data);
    }

    if (pathname === '/api/services-check' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const data = await runServicesCheckSuite(body.geoName || '', body.timeZoneId || '');
      return sendJson(res, 200, data);
    }

    if (pathname === '/api/check-service' && req.method === 'POST') {
      const body = await readJsonBody(req);
      if (!body.serviceId) return sendJson(res, 400, { error: 'Требуется serviceId' });
      const data = await checkSingleService(body.serviceId);
      return sendJson(res, 200, data);
    }

    if (pathname === '/api/ip-deep' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const data = await inspectIpDeep(body.ip || '');
      return sendJson(res, 200, data);
    }

    if (pathname === '/api/scan-exif' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const data = scanExifGpsFolder(body.folderPath || '');
      return sendJson(res, 200, data);
    }

    if (pathname === '/api/ai-hygiene' && req.method === 'GET') {
      const provider = url.searchParams.get('provider') || 'claude';
      const data = await scanAiProviderTraces(provider);
      return sendJson(res, 200, data);
    }

    if (pathname === '/api/ai-hygiene/action' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const provider = body.provider || 'claude';
      if (!body.action) return sendJson(res, 400, { error: 'Требуется action' });
      const actionResult = await runAiProviderAction(provider, body.action);
      const scan = await scanAiProviderTraces(provider);
      return sendJson(res, 200, { actionResult, scan });
    }

    if (pathname === '/api/ai-hygiene/backups' && req.method === 'GET') {
      const provider = url.searchParams.get('provider') || '';
      return sendJson(res, 200, { backups: listAiHygieneBackups(provider) });
    }

    if (pathname === '/api/ai-hygiene/restore-backup' && req.method === 'POST') {
      const body = await readJsonBody(req);
      if (!body.backupId) return sendJson(res, 400, { error: 'Требуется backupId' });
      const restoreResult = await restoreAiHygieneBackup(body.backupId);
      const provider = body.provider || 'claude';
      let scan = null;
      try { scan = await scanAiProviderTraces(provider); } catch (_) {}
      return sendJson(res, 200, { restoreResult, scan });
    }

    if (pathname === '/api/ai-hygiene/open-browser-settings' && req.method === 'POST') {
      const body = await readJsonBody(req);
      if (!body.browserKey) return sendJson(res, 400, { error: 'Требуется browserKey' });
      const data = openBrowserSiteSettings(body.browserKey, body.domain || 'claude.ai');
      return sendJson(res, 200, data);
    }

    if (pathname === '/api/ai-hygiene/secrets' && req.method === 'GET') {
      const provider = url.searchParams.get('provider') || 'claude';
      const data = scanAiSecrets(provider);
      return sendJson(res, 200, data);
    }

    if (pathname === '/api/ai-hygiene/secrets/redact' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const provider = body.provider || 'claude';
      const redactResult = await redactAiSecrets(provider);
      const rescan = scanAiSecrets(provider);
      return sendJson(res, 200, { redactResult, rescan, backups: listAiHygieneBackups(provider) });
    }

    if (pathname === '/api/ai-hygiene/proxy' && req.method === 'GET') {
      return sendJson(res, 200, getL7ProxyStatus());
    }

    if (pathname === '/api/ai-hygiene/proxy' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const cmd = String(body.command || 'status');
      if (cmd === 'start') {
        const status = await startL7Proxy(body);
        return sendJson(res, 200, status);
      }
      if (cmd === 'stop') {
        const status = await stopL7Proxy();
        return sendJson(res, 200, status);
      }
      if (cmd === 'apply_env') {
        const result = await applyL7ProxyEnv(true, body.port);
        return sendJson(res, 200, result);
      }
      if (cmd === 'remove_env') {
        const result = await applyL7ProxyEnv(false);
        return sendJson(res, 200, result);
      }
      return sendJson(res, 400, { error: 'Unknown proxy command' });
    }

    if (pathname === '/api/ai-hygiene/profiles' && req.method === 'GET') {
      return sendJson(res, 200, { profiles: listClaudeProfiles() });
    }

    if (pathname === '/api/ai-hygiene/profiles' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const cmd = String(body.command || 'create');
      if (cmd === 'create') {
        const result = await createClaudeProfile(body.name || '', { useL7Proxy: Boolean(body.useL7Proxy), port: body.port });
        return sendJson(res, 200, result);
      }
      if (cmd === 'delete') {
        const result = await deleteClaudeProfile(body.slug || '');
        return sendJson(res, 200, result);
      }
      return sendJson(res, 400, { error: 'Unknown profile command' });
    }

    if (pathname === '/api/scan-exif-files' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const data = scanExifGpsBuffers(body.files || []);
      return sendJson(res, 200, data);
    }

    if (pathname === '/api/toggle' && req.method === 'POST') {
      const body = await readJsonBody(req);
      if (!body.ruleId || typeof body.protect !== 'boolean') {
        return sendJson(res, 400, { error: 'Требуются ruleId и protect (boolean)' });
      }
      const data = await toggleRule(body.ruleId, body.protect);
      return sendJson(res, 200, data);
    }

    if (pathname === '/api/batch-toggle' && req.method === 'POST') {
      const body = await readJsonBody(req);
      if (!Array.isArray(body.ruleIds) || body.ruleIds.length === 0 || typeof body.protect !== 'boolean') {
        return sendJson(res, 400, { error: 'Требуются ruleIds (непустой массив) и protect (boolean)' });
      }
      const data = await applyBatch(body.ruleIds, body.protect);
      return sendJson(res, 200, data);
    }

    if (pathname === '/api/preset' && req.method === 'POST') {
      const body = await readJsonBody(req);
      if (!['minimal', 'balanced', 'paranoid'].includes(body.preset)) {
        return sendJson(res, 400, { error: 'Неизвестный пресет' });
      }
      const result = await applyPreset(body.preset);
      return sendJson(res, 200, result);
    }

    if (pathname === '/api/restore-all' && req.method === 'POST') {
      const result = await restoreAll();
      return sendJson(res, 200, result);
    }

    if (pathname === '/api/clear-cache' && req.method === 'POST') {
      const data = await clearLocationCache();
      return sendJson(res, 200, data);
    }

    if (pathname === '/api/debug-report' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const clientErrors = Array.isArray(body.clientErrors)
        ? body.clientErrors.slice(-80).map((e) => ({
            ts: e && e.ts ? String(e.ts) : new Date().toISOString(),
            source: sanitizeDebugText(e && e.source ? e.source : 'client'),
            message: sanitizeDebugText(e && e.message ? e.message : '')
          }))
        : [];
      const osBuild = parseInt((os.release().split('.')[2] || '0'), 10);
      let isAdmin = false;
      try {
        execFileSync('net.exe', ['session'], { stdio: 'ignore', windowsHide: true });
        isAdmin = true;
      } catch (_) {}

      const report = {
        app: 'GeoGuard Anti-AI',
        version: APP_VERSION,
        generatedAt: new Date().toISOString(),
        runtime: {
          mode: isSea ? 'portable-exe' : 'node',
          nodeVersion: process.version,
          platform: os.platform(),
          arch: os.arch(),
          osRelease: os.release(),
          osBuild,
          isAdmin
        },
        ui: {
          lang: String(body.lang || 'en'),
          activeTab: String(body.activeTab || 'system'),
          viewport: String(body.viewport || ''),
          browsers: Array.isArray(body.browsers)
            ? body.browsers.map((b) => ({ key: b.key, installed: !!b.installed }))
            : [],
          ruleSummary: Array.isArray(body.rules)
            ? body.rules.map((r) => ({
                id: r.id,
                applicable: r.applicable !== false,
                status: r.status
              }))
            : []
        },
        serverErrors,
        clientErrors
      };
      return sendJson(res, 200, report);
    }

    if (pathname === '/api/export-ps1' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const ids = Array.isArray(body.ruleIds) ? body.ruleIds : [];
      const script = generateExportScript(ids);
      res.writeHead(200, {
        'Content-Type': 'text/plain; charset=utf-8',
        'Content-Disposition': 'attachment; filename="GeoGuard-Anti-AI.ps1"'
      });
      return res.end(script);
    }

    const relPath = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
    const safePath = path.normalize(relPath).replace(/^(\.\.[/\\])+/, '');

    if (isSea && seaMod) {
      const assetKey = 'public/' + safePath.replace(/\\/g, '/');
      if (!seaMod.getAssetKeys().includes(assetKey)) {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        return res.end('Not Found');
      }
      const ext = path.extname(assetKey).toLowerCase();
      res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
      return res.end(Buffer.from(seaMod.getAsset(assetKey)));
    }

    const fullPath = path.join(PUBLIC_DIR, safePath);

    if (!fullPath.startsWith(PUBLIC_DIR + path.sep) || !fs.existsSync(fullPath) || fs.statSync(fullPath).isDirectory()) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('Not Found');
    }

    const ext = path.extname(fullPath).toLowerCase();
    res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
    fs.createReadStream(fullPath).pipe(res);
  } catch (err) {
    recordServerError(pathname, err);
    sendJson(res, 500, { error: err.message || 'Внутренняя ошибка сервера' });
  }
});

function ensureAdminIfPortable() {
  if (!isSea || process.argv.includes('--no-elevate') || process.argv.includes('--elevated')) return;
  let isAdmin = false;
  try {
    execFileSync('net.exe', ['session'], { stdio: 'ignore', windowsHide: true });
    isAdmin = true;
  } catch (_) {}
  if (!isAdmin) {
    try {
      const exeEsc = process.execPath.replace(/'/g, "''");
      execFileSync('powershell.exe', [
        '-NoProfile',
        '-Command',
        `Start-Process -FilePath '${exeEsc}' -ArgumentList '--elevated' -Verb RunAs`
      ], { stdio: 'ignore', windowsHide: true });
      process.exit(0);
    } catch (_) {
      // User declined UAC — continue in standard user mode
    }
  }
}

function openPortableBrowser(port = PORT) {
  if (!isSea || process.argv.includes('--no-browser')) return;
  const appUrl = `http://${HOST}:${port}`;
  const edgeCandidates = [
    path.join(process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)', 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
    path.join(process.env.ProgramFiles || 'C:\\Program Files', 'Microsoft', 'Edge', 'Application', 'msedge.exe')
  ];
  const edgePath = edgeCandidates.find((p) => fs.existsSync(p));
  try {
    if (edgePath) {
      spawn(edgePath, [`--app=${appUrl}`], { detached: true, stdio: 'ignore', windowsHide: true }).unref();
    } else {
      spawn('cmd.exe', ['/c', 'start', '', appUrl], { detached: true, stdio: 'ignore', windowsHide: true }).unref();
    }
  } catch (_) {}
}

function isGeoGuardRunningOnPort(port) {
  return new Promise((resolve) => {
    const req = http.get(`http://${HOST}:${port}/api/meta`, { timeout: 800 }, (res) => {
      let body = '';
      res.on('data', (c) => { body += c; });
      res.on('end', () => resolve(res.statusCode === 200 && body.includes('"categories"')));
    });
    req.on('error', () => resolve(false));
    req.on('timeout', () => { req.destroy(); resolve(false); });
  });
}

let hasSeenClient = false;
let lastPingAt = Date.now();
let shutdownTimer = null;
let isShuttingDown = false;

function markClientAlive() {
  if (isShuttingDown) return;
  hasSeenClient = true;
  lastPingAt = Date.now();
  if (shutdownTimer) {
    clearTimeout(shutdownTimer);
    shutdownTimer = null;
  }
}

function scheduleShutdownIfClosed() {
  if (!isSea || process.argv.includes('--no-browser')) return;
  if (shutdownTimer) clearTimeout(shutdownTimer);
  shutdownTimer = setTimeout(() => {
    if (Date.now() - lastPingAt >= 3500) {
      isShuttingDown = true;
      stopL7Proxy().catch(() => {});
      server.close(() => process.exit(0));
      setTimeout(() => process.exit(0), 500);
    }
  }, 4000);
}

// Note: Edge/Chrome throttle setInterval in minimized windows, so rely on pagehide/beforeunload
// and only use a generous 30-minute watchdog for crash recovery.
if (isSea && !process.argv.includes('--no-browser')) {
  setInterval(() => {
    if (hasSeenClient && !getL7ProxyStatus().running && Date.now() - lastPingAt > 1800000) {
      isShuttingDown = true;
      stopL7Proxy().catch(() => {});
      server.close(() => process.exit(0));
      setTimeout(() => process.exit(0), 500);
    }
  }, 60000).unref();
}

ensureAdminIfPortable();

const MAX_PORT = PORT + 20;
let candidatePort = PORT;
let usedEphemeral = false;
let retriedSamePort = false;

server.on('error', async (err) => {
  if (err && err.code === 'EADDRINUSE') {
    if (isSea && (await isGeoGuardRunningOnPort(candidatePort))) {
      openPortableBrowser(candidatePort);
      setTimeout(() => process.exit(0), 400);
      return;
    }
    // If the previous instance was mid-shutdown, wait briefly and retry the same port once
    if (!retriedSamePort) {
      retriedSamePort = true;
      setTimeout(() => server.listen(candidatePort, HOST), 450);
      return;
    }
    retriedSamePort = false;
    if (candidatePort < MAX_PORT) {
      candidatePort++;
      server.listen(candidatePort, HOST);
      return;
    }
    if (!usedEphemeral) {
      usedEphemeral = true;
      server.listen(0, HOST);
      return;
    }
  }
  throw err;
});

server.listen(candidatePort, HOST, () => {
  const actualPort = server.address() && typeof server.address() === 'object' ? server.address().port : candidatePort;
  console.log(`GeoGuard Anti-AI запущен: http://${HOST}:${actualPort}`);
  openPortableBrowser(actualPort);
});
