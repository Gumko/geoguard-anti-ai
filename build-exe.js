const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const ROOT = __dirname;
const DIST = path.join(ROOT, 'dist');
const PUBLIC_DIR = path.join(ROOT, 'public');
const PKG_VERSION = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version || '1.0.0';
const WIN_FILE_VERSION = PKG_VERSION.split('.').concat(['0', '0', '0', '0']).slice(0, 4).join('.');

if (!fs.existsSync(DIST)) {
  fs.mkdirSync(DIST, { recursive: true });
}

// 1. Bundle zero-dependency CommonJS modules into a single file for Node.js SEA
const moduleFiles = ['./rules', './engine', './scanners', './ai-hygiene'];
const wrappedModules = moduleFiles.map((id) => {
  const filePath = path.join(ROOT, id.replace('./', '') + '.js');
  const code = fs.readFileSync(filePath, 'utf8');
  return `${JSON.stringify(id)}: function(require, module, exports, __filename, __dirname) {\n${code}\n}`;
}).join(',\n');

const entryCode = fs.readFileSync(path.join(ROOT, 'server.js'), 'utf8')
  .replace(/const APP_VERSION = '[^']+';/, `const APP_VERSION = '${PKG_VERSION}';`);

const bundle = `
(function() {
  const __nativeRequire = require;
  const __factories = {
${wrappedModules}
  };
  const __cache = {};
  function __localRequire(id) {
    if (Object.prototype.hasOwnProperty.call(__factories, id)) {
      if (!__cache[id]) {
        const mod = { exports: {} };
        __cache[id] = mod;
        __factories[id](__localRequire, mod, mod.exports, __filename, __dirname);
      }
      return __cache[id].exports;
    }
    return __nativeRequire(id);
  }
  ${entryCode.replace(/\brequire\(/g, '__localRequire(')}
})();
`;

const bundlePath = path.join(DIST, 'geoguard-bundle.cjs');
fs.writeFileSync(bundlePath, bundle, 'utf8');

// 2. Collect all public/* assets for SEA
const assets = {};
function walkPublic(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkPublic(full);
    } else {
      const rel = path.relative(ROOT, full).replace(/\\/g, '/');
      assets[rel] = rel;
    }
  }
}
walkPublic(PUBLIC_DIR);

const seaConfigPath = path.join(DIST, 'sea-config.json');
const blobPath = path.join(DIST, 'sea-prep.blob');
fs.writeFileSync(
  seaConfigPath,
  JSON.stringify(
    {
      main: 'dist/geoguard-bundle.cjs',
      output: 'dist/sea-prep.blob',
      disableExperimentalSEAWarning: true,
      useSnapshot: false,
      useCodeCache: false,
      assets
    },
    null,
    2
  ),
  'utf8'
);

console.log('1/4 Generating SEA blob...');
execFileSync(process.execPath, ['--experimental-sea-config', seaConfigPath], {
  cwd: ROOT,
  stdio: 'inherit'
});

const exePath = path.join(DIST, 'GeoGuard-Anti-AI.exe');
console.log('2/4 Copying Node.js runtime and stripping Authenticode signature...');
fs.copyFileSync(process.execPath, exePath);

// Strip Authenticode Certificate Table from copied node.exe before postject (per Node.js SEA docs)
{
  let buf = fs.readFileSync(exePath);
  const peOff = buf.readUInt32LE(0x3c);
  if (buf.toString('ascii', peOff, peOff + 4) === 'PE\0\0') {
    const optOff = peOff + 24;
    const magic = buf.readUInt16LE(optOff);
    const dataDirOff = optOff + (magic === 0x20b ? 112 : 96); // PE32+ vs PE32
    const certDirOff = dataDirOff + 4 * 8; // IMAGE_DIRECTORY_ENTRY_SECURITY (index 4)
    const certFileOff = buf.readUInt32LE(certDirOff);
    const certSize = buf.readUInt32LE(certDirOff + 4);
    if (certFileOff > 0 && certSize > 0) {
      buf.writeUInt32LE(0, certDirOff);
      buf.writeUInt32LE(0, certDirOff + 4);
      buf.writeUInt32LE(0, optOff + 64); // Clear PE CheckSum
      if (certFileOff + certSize === buf.length) {
        buf = buf.subarray(0, certFileOff);
      }
      fs.writeFileSync(exePath, buf);
      console.log('   Removed Authenticode signature from Node.js binary');
    }
  }
}

// Use pre-rendered multi-size public/logo.ico if present (instant & CI-safe), otherwise render via Edge headless
const prebuiltIco = path.join(PUBLIC_DIR, 'logo.ico');
const logoIcoPath = fs.existsSync(prebuiltIco) ? prebuiltIco : path.join(DIST, 'logo-app.ico');
const edgeCandidates = [
  path.join(process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)', 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
  path.join(process.env.ProgramFiles || 'C:\\Program Files', 'Microsoft', 'Edge', 'Application', 'msedge.exe')
];
const edgePath = edgeCandidates.find((p) => fs.existsSync(p));
if (!fs.existsSync(logoIcoPath) && edgePath) {
  const sizes = [16, 32, 48, 256];
  const svgB64 = fs.readFileSync(path.join(PUBLIC_DIR, 'logo.svg')).toString('base64');
  const pngBuffers = [];

  for (const sz of sizes) {
    const logoHtmlPath = path.join(DIST, `logo-render-${sz}.html`);
    const logoPngPath = path.join(DIST, `logo-${sz}.png`);
    fs.writeFileSync(
      logoHtmlPath,
      `<!DOCTYPE html><html><body style="margin:0;padding:0;width:${sz}px;height:${sz}px;overflow:hidden;background:transparent;"><img src="data:image/svg+xml;base64,${svgB64}" width="${sz}" height="${sz}" style="display:block;" /></body></html>`,
      'utf8'
    );
    try {
      execFileSync(
        edgePath,
        [
          '--headless',
          '--no-first-run',
          '--no-sandbox',
          '--disable-gpu',
          '--hide-scrollbars',
          '--force-device-scale-factor=1',
          '--default-background-color=00000000',
          `--window-size=${sz},${sz}`,
          `--screenshot=${logoPngPath}`,
          `file:///${logoHtmlPath.replace(/\\/g, '/')}`
        ],
        { cwd: ROOT, stdio: 'ignore', timeout: 15000 }
      );
    } catch (_) {}
    if (fs.existsSync(logoPngPath)) {
      pngBuffers.push({ sz, buf: fs.readFileSync(logoPngPath) });
    }
    try { fs.unlinkSync(logoHtmlPath); } catch (_) {}
    try { fs.unlinkSync(logoPngPath); } catch (_) {}
  }

  if (pngBuffers.length > 0) {
    console.log(`   Rendered icon PNG sizes: ${pngBuffers.map((p) => `${p.sz}x${p.sz}`).join(', ')}`);
    const header = Buffer.alloc(6);
    header.writeUInt16LE(0, 0); // Reserved
    header.writeUInt16LE(1, 2); // Type: ICO
    header.writeUInt16LE(pngBuffers.length, 4);

    let offset = 6 + pngBuffers.length * 16;
    const entries = [];
    for (const item of pngBuffers) {
      const entry = Buffer.alloc(16);
      entry.writeUInt8(item.sz >= 256 ? 0 : item.sz, 0);
      entry.writeUInt8(item.sz >= 256 ? 0 : item.sz, 1);
      entry.writeUInt8(0, 2);
      entry.writeUInt8(0, 3);
      entry.writeUInt16LE(1, 4);
      entry.writeUInt16LE(32, 6);
      entry.writeUInt32LE(item.buf.length, 8);
      entry.writeUInt32LE(offset, 12);
      offset += item.buf.length;
      entries.push(entry);
    }
    fs.writeFileSync(logoIcoPath, Buffer.concat([header, ...entries, ...pngBuffers.map((p) => p.buf)]));
  }
}

function execNpxWithRetry(npxArgs, label, maxAttempts = 3) {
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      execFileSync('cmd.exe', ['/c', 'npx.cmd', '--yes', ...npxArgs], {
        cwd: ROOT,
        stdio: 'inherit'
      });
      return;
    } catch (err) {
      if (attempt >= maxAttempts) throw err;
      console.warn(`   [${label}] Attempt ${attempt}/${maxAttempts} failed (${err.message}), retrying in 4s...`);
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 4000);
    }
  }
}

console.log('3/4 Injecting SEA blob with postject...');
execNpxWithRetry(
  [
    'postject',
    exePath,
    'NODE_SEA_BLOB',
    blobPath,
    '--sentinel-fuse',
    'NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2',
    '--overwrite'
  ],
  'postject'
);

if (fs.existsSync(logoIcoPath)) {
  console.log('4/4 Applying custom icon & version metadata with resedit-cli...');
  execNpxWithRetry(
    [
      'resedit-cli',
      '--in', exePath,
      '--out', exePath,
      '--ignore-signed',
      '--delete-allicon',
      '--icon', `1,${logoIcoPath}`,
      '--product-name', 'GeoGuard Anti-AI',
      '--file-description', 'GeoGuard Anti-AI',
      '--product-version', WIN_FILE_VERSION,
      '--file-version', WIN_FILE_VERSION,
      '--original-filename', 'GeoGuard-Anti-AI.exe'
    ],
    'resedit-cli'
  );
}

const sizeMb = (fs.statSync(exePath).size / (1024 * 1024)).toFixed(1);

// Flip PE Subsystem from CUI (3) -> GUI (2) so no console/cmd window appears!
const exeBuf = fs.readFileSync(exePath);
const peOffset = exeBuf.readUInt32LE(0x3c);
if (exeBuf.toString('ascii', peOffset, peOffset + 4) === 'PE\0\0') {
  const subOffset = peOffset + 24 + 68;
  if (exeBuf.readUInt16LE(subOffset) === 3) {
    exeBuf.writeUInt16LE(2, subOffset);
    fs.writeFileSync(exePath, exeBuf);
    console.log('   PE Subsystem set to Windows GUI (no console window)');
  }
}

console.log(`\nDone! Portable executable created: ${exePath} (${sizeMb} MB)`);
