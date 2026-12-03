const { execFile, execFileSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const { RULES } = require('./rules');

let isSea = false;
try { isSea = require('node:sea').isSea(); } catch (_) {}
const APP_ROOT = isSea ? path.dirname(process.execPath) : __dirname;

const HOSTS_PATH = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'drivers', 'etc', 'hosts');
const PRIMARY_BACKUP_DIR = path.join(APP_ROOT, 'backups');
const FALLBACK_BACKUP_DIR = path.join(os.homedir(), '.geoguard', 'backups');
let activeBackupDir = PRIMARY_BACKUP_DIR;

function getBackupFile() {
  return path.join(activeBackupDir, 'original-state.json');
}

function ensureBackupDir() {
  try {
    if (!fs.existsSync(activeBackupDir)) {
      fs.mkdirSync(activeBackupDir, { recursive: true });
    }
    const probe = path.join(activeBackupDir, '.write_test');
    fs.writeFileSync(probe, '1', 'utf8');
    fs.unlinkSync(probe);
  } catch (_) {
    activeBackupDir = FALLBACK_BACKUP_DIR;
    if (!fs.existsSync(activeBackupDir)) {
      fs.mkdirSync(activeBackupDir, { recursive: true });
    }
  }
}

function loadBackup() {
  try {
    const f = getBackupFile();
    if (fs.existsSync(f)) {
      return JSON.parse(fs.readFileSync(f, 'utf8'));
    }
    const fb = path.join(FALLBACK_BACKUP_DIR, 'original-state.json');
    if (fs.existsSync(fb)) {
      activeBackupDir = FALLBACK_BACKUP_DIR;
      return JSON.parse(fs.readFileSync(fb, 'utf8'));
    }
  } catch (_) {}
  return { createdAt: null, rules: {} };
}

function saveBackup(data) {
  ensureBackupDir();
  fs.writeFileSync(getBackupFile(), JSON.stringify(data, null, 2), 'utf8');
}

function getInstalledBrowsersMap() {
  const pf = process.env.ProgramFiles || 'C:\\Program Files';
  const pf86 = process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)';
  const local = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
  const checkPaths = {
    chrome: [
      path.join(pf, 'Google', 'Chrome', 'Application', 'chrome.exe'),
      path.join(pf86, 'Google', 'Chrome', 'Application', 'chrome.exe'),
      path.join(local, 'Google', 'Chrome', 'Application', 'chrome.exe')
    ],
    edge: [
      path.join(pf86, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
      path.join(pf, 'Microsoft', 'Edge', 'Application', 'msedge.exe')
    ],
    brave: [
      path.join(pf, 'BraveSoftware', 'Brave-Browser', 'Application', 'brave.exe'),
      path.join(local, 'BraveSoftware', 'Brave-Browser', 'Application', 'brave.exe')
    ],
    firefox: [
      path.join(pf, 'Mozilla Firefox', 'firefox.exe'),
      path.join(pf86, 'Mozilla Firefox', 'firefox.exe')
    ]
  };
  const map = {};
  for (const [key, list] of Object.entries(checkPaths)) {
    map[key] = list.some((p) => fs.existsSync(p));
  }
  return map;
}

function getCheckBrowserKey(check) {
  if (!check || check.type !== 'registry' || !check.path) return null;
  const p = check.path;
  if (/Policies\\Google\\Chrome/i.test(p)) return 'chrome';
  if (/Policies\\Microsoft\\Edge/i.test(p)) return 'edge';
  if (/Policies\\BraveSoftware\\Brave/i.test(p)) return 'brave';
  if (/Policies\\Mozilla\\Firefox/i.test(p)) return 'firefox';
  return null;
}

function isWindows10() {
  const build = parseInt((os.release().split('.')[2] || '0'), 10);
  return build > 0 && build < 22000;
}

function filterApplicableChecks(rule, browsersMap, win10 = isWindows10()) {
  if (win10) {
    if (rule.id === 'windows_ai_recall' || rule.id === 'windows_ai_clicktodo_apps') return [];
    if (rule.id === 'widgets_weather_feed') {
      return [
        { type: 'registry', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Feeds', name: 'EnableFeeds', valueType: 'DWord', protectedValue: 0, defaultValue: 1 }
      ];
    }
  }
  return rule.checks.filter((c) => {
    const bk = getCheckBrowserKey(c);
    if (bk && browsersMap && browsersMap[bk] === false) return false;
    if (win10 && rule.id === 'windows_doh_enforce' && c.name === 'EnableAutoDoh') return false;
    return true;
  });
}

/**
 * Executes a PowerShell script.
 * Uses fileless -EncodedCommand (UTF-16LE Base64) when within Windows command-line limits
 * to avoid AV/Smart App Control blocks on temp .ps1 files, falling back to a temp .ps1 for large scripts.
 */
function runPowerShell(script, timeoutMs = 30000) {
  return new Promise((resolve, reject) => {
    const wrapped = `$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
${script}
`;
    const b64 = Buffer.from(wrapped, 'utf16le').toString('base64');
    let tmpFile = null;
    let args;
    if (b64.length <= 26000) {
      args = ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', b64];
    } else {
      tmpFile = path.join(os.tmpdir(), `geoguard_${crypto.randomBytes(6).toString('hex')}.ps1`);
      fs.writeFileSync(tmpFile, '\uFEFF' + wrapped, 'utf8');
      args = ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', tmpFile];
    }

    execFile(
      'powershell.exe',
      args,
      { timeout: timeoutMs, maxBuffer: 8 * 1024 * 1024, windowsHide: true },
      (err, stdout, stderr) => {
        if (tmpFile) {
          try { fs.unlinkSync(tmpFile); } catch (_) {}
        }
        const rawStderr = String(stderr || '');
        const clixmlErrors = [...rawStderr.matchAll(/<S S="Error">([\s\S]*?)<\/S>/g)]
          .map((m) => m[1].replace(/_x000D__x000A_/g, '\n').trim())
          .filter(Boolean);
        const strippedStderr = rawStderr
          .replace(/#< CLIXML[\s\S]*?<\/Objs>/g, '')
          .trim();
        const cleanStderr = strippedStderr || clixmlErrors.join('\n');
        const cleanStdout = String(stdout || '').trim();
        if (err && !cleanStdout) {
          if (err.killed || err.signal === 'SIGTERM') {
            return reject(new Error(`PowerShell timeout after ${Math.round(timeoutMs / 1000)}s`));
          }
          const detail = cleanStderr || `PowerShell exited with code ${err.code ?? 'unknown'}`;
          return reject(new Error(detail));
        }
        resolve({ stdout: cleanStdout, stderr: cleanStderr, code: err ? err.code : 0 });
      }
    );
  });
}

function psEscape(str) {
  return String(str).replace(/'/g, "''");
}

function readHostsFile() {
  try {
    return fs.readFileSync(HOSTS_PATH, 'utf8');
  } catch (_) {
    return '';
  }
}

let psOpQueue = Promise.resolve();
let activeScanPromise = null;

/**
 * Evaluates all rules + live diagnostics in a single fast PowerShell call (coalesced)
 */
function scanSystem() {
  if (activeScanPromise) return activeScanPromise;
  activeScanPromise = scanSystemInternal().finally(() => {
    activeScanPromise = null;
  });
  return activeScanPromise;
}

async function scanSystemInternal() {
  const browsersMap = getInstalledBrowsersMap();
  const win10 = isWindows10();
  const regQueries = [];
  const svcNames = new Set();
  const taskQueries = [];
  const fwNames = new Set();

  for (const rule of RULES) {
    const activeChecks = filterApplicableChecks(rule, browsersMap, win10);
    for (const c of activeChecks) {
      if (c.type === 'registry') {
        regQueries.push({ ruleId: rule.id, path: c.path, name: c.name });
      } else if (c.type === 'service') {
        svcNames.add(c.name);
      } else if (c.type === 'task') {
        taskQueries.push({ taskPath: c.taskPath, taskName: c.taskName });
      } else if (c.type === 'firewall') {
        fwNames.add(c.ruleName);
      }
    }
  }

  const regJson = JSON.stringify(regQueries);
  const svcJson = JSON.stringify(Array.from(svcNames));
  const taskJson = JSON.stringify(taskQueries);
  const fwJson = JSON.stringify(Array.from(fwNames));

  const script = `
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

$regList = '${psEscape(regJson)}' | ConvertFrom-Json
$regResults = @{}
foreach ($item in $regList) {
  $key = "$($item.path)|$($item.name)"
  if (-not $regResults.ContainsKey($key)) {
    try {
      if (Test-Path -LiteralPath $item.path) {
        $props = Get-ItemProperty -LiteralPath $item.path -Name $item.name -ErrorAction Stop
        $val = $props.$($item.name)
        $regResults[$key] = @{ exists = $true; value = $val }
      } else {
        $regResults[$key] = @{ exists = $false; value = $null }
      }
    } catch {
      $regResults[$key] = @{ exists = $false; value = $null }
    }
  }
}

$svcList = '${psEscape(svcJson)}' | ConvertFrom-Json
$svcResults = @{}
$startMap = @{ 2 = 'Automatic'; 3 = 'Manual'; 4 = 'Disabled' }
foreach ($sName in $svcList) {
  try {
    $svc = Get-Service -Name $sName -ErrorAction Stop
    $startVal = $null
    try {
      $regSvc = Get-ItemProperty -LiteralPath "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\$sName" -Name 'Start' -ErrorAction Stop
      $startVal = $startMap[[int]$regSvc.Start]
    } catch {}
    $svcResults[$sName] = @{
      exists = $true
      status = $svc.Status.ToString()
      startType = if ($startVal) { $startVal } else { $svc.StartType.ToString() }
    }
  } catch {
    $svcResults[$sName] = @{ exists = $false; status = 'NotFound'; startType = 'NotFound' }
  }
}

$taskList = '${psEscape(taskJson)}' | ConvertFrom-Json
$taskResults = @{}
foreach ($t in $taskList) {
  $tKey = "$($t.taskPath)$($t.taskName)"
  try {
    $task = Get-ScheduledTask -TaskPath $t.taskPath -TaskName $t.taskName -ErrorAction Stop
    $taskResults[$tKey] = @{ exists = $true; state = $task.State.ToString() }
  } catch {
    $taskResults[$tKey] = @{ exists = $false; state = 'NotFound' }
  }
}

# Live diagnostics
$tz = (Get-TimeZone)
$geoName = ''
$geoNation = ''
try {
  $geoProps = Get-ItemProperty -LiteralPath 'HKCU:\\Control Panel\\International\\Geo' -ErrorAction Stop
  $geoName = $geoProps.Name
  $geoNation = $geoProps.Nation
} catch {}

$osCaption = ''
$osBuild = ''
try {
  $osReg = Get-ItemProperty -LiteralPath 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion' -ErrorAction Stop
  $prodName = "$($osReg.ProductName)"
  if ([int]$osReg.CurrentBuildNumber -ge 22000) {
    $prodName = $prodName -replace 'Windows 10', 'Windows 11'
  }
  $osCaption = "$prodName $($osReg.DisplayVersion)".Trim()
  $osBuild = "$($osReg.CurrentBuildNumber).$($osReg.UBR)"
} catch {}

$wifiAdapters = @()
try {
  $adapters = Get-NetAdapter -ErrorAction Stop | Where-Object { $_.InterfaceDescription -match 'Wi-Fi|Wireless|802\\.11|WLAN' -or $_.Name -match 'Wi-Fi|WLAN|Беспровод' }
  foreach ($a in $adapters) {
    $wifiAdapters += @{
      name = $a.Name
      description = $a.InterfaceDescription
      status = $a.Status
    }
  }
} catch {}

$cachePath = Join-Path $env:ProgramData 'Microsoft\\Windows\\LfSvc\\Cache'
$cacheCount = 0
$cacheSize = 0
try {
  if (Test-Path -LiteralPath $cachePath) {
    $files = Get-ChildItem -LiteralPath $cachePath -File -ErrorAction Stop
    $cacheCount = @($files).Count
    $cacheSize = ($files | Measure-Object -Property Length -Sum).Sum
    if (-not $cacheSize) { $cacheSize = 0 }
  }
} catch {}

$allowedApps = @()
try {
  $consentRoot = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location'
  if (Test-Path -LiteralPath $consentRoot) {
    $subkeys = Get-ChildItem -LiteralPath $consentRoot -ErrorAction Stop
    foreach ($sk in $subkeys) {
      if ($sk.PSChildName -eq 'NonPackaged') {
        $npKeys = Get-ChildItem -LiteralPath $sk.PSPath -ErrorAction SilentlyContinue
        foreach ($np in $npKeys) {
          $p = Get-ItemProperty -LiteralPath $np.PSPath -ErrorAction SilentlyContinue
          if ($p.LastUsedTimeStart -and $p.LastUsedTimeStart -gt 0) {
            $cleanName = $np.PSChildName -replace '#', '\\'
            $allowedApps += @{ name = $cleanName; type = 'Win32'; access = 'Used' }
          }
        }
      } else {
        $p = Get-ItemProperty -LiteralPath $sk.PSPath -ErrorAction SilentlyContinue
        if ($p.Value -eq 'Allow') {
          $allowedApps += @{ name = $sk.PSChildName; type = 'Store/UWP'; access = 'Allow' }
        }
      }
    }
  }
} catch {}

$fwList = '${psEscape(fwJson)}' | ConvertFrom-Json
$fwResults = @{}
foreach ($fName in $fwList) {
  try {
    $rule = Get-NetFirewallRule -DisplayName $fName -ErrorAction Stop | Select-Object -First 1
    $fwResults[$fName] = @{ exists = $true; enabled = ($rule.Enabled.ToString() -eq 'True') }
  } catch {
    $fwResults[$fName] = @{ exists = $false; enabled = $false }
  }
}

$result = @{
  isAdmin = $isAdmin
  registry = $regResults
  services = $svcResults
  tasks = $taskResults
  firewall = $fwResults
  diagnostics = @{
    osCaption = $osCaption
    osBuild = $osBuild
    timeZoneId = $tz.Id
    timeZoneDisplay = $tz.DisplayName
    geoName = $geoName
    geoNation = $geoNation
    wifiAdapters = $wifiAdapters
    lfsvcCache = @{
      path = $cachePath
      fileCount = $cacheCount
      totalBytes = $cacheSize
    }
    locationApps = $allowedApps
  }
}

$result | ConvertTo-Json -Depth 6 -Compress
`;

  const { stdout } = await runPowerShell(script, 45000);
  if (!stdout) {
    throw new Error('PowerShell не вернул данные сканирования');
  }

  // Find JSON start in case of any profile/warning noise
  const jsonStart = stdout.indexOf('{');
  const parsed = JSON.parse(jsonStart >= 0 ? stdout.slice(jsonStart) : stdout);
  const hostsContent = readHostsFile();

  // Evaluate each rule (filtering checks to installed browsers & OS version)
  const evaluatedRules = RULES.map((rule) => {
    const activeChecks = filterApplicableChecks(rule, browsersMap, win10);
    const applicable = rule.browserKey ? browsersMap[rule.browserKey] !== false : activeChecks.length > 0;
    const checkDetails = activeChecks.map((c) => {
      if (c.type === 'registry') {
        const key = `${c.path}|${c.name}`;
        const found = parsed.registry[key] || { exists: false, value: null };
        const isProtected = c.bitmask
          ? (found.exists && ((Number(found.value) & Number(c.protectedValue)) === Number(c.protectedValue)))
          : (found.exists && String(found.value).toLowerCase() === String(c.protectedValue).toLowerCase());
        return {
          type: 'registry',
          target: `${c.path} -> ${c.name}`,
          currentValue: found.exists ? found.value : 'Не задано',
          expectedValue: c.bitmask ? `${c.protectedValue} (бит ${c.protectedValue}, или 255)` : c.protectedValue,
          protected: isProtected
        };
      }

      if (c.type === 'service') {
        const svc = parsed.services[c.name] || { exists: false, status: 'NotFound', startType: 'NotFound' };
        const isProtected =
          !svc.exists ||
          (svc.startType === c.protectedStartType && svc.status !== 'Running');
        return {
          type: 'service',
          target: `Служба: ${c.name}`,
          currentValue: svc.exists ? `${svc.startType} (${svc.status})` : 'Не найдена',
          expectedValue: `${c.protectedStartType} (Stopped)`,
          protected: isProtected
        };
      }

      if (c.type === 'task') {
        const tKey = `${c.taskPath}${c.taskName}`;
        const t = parsed.tasks[tKey] || { exists: false, state: 'NotFound' };
        const isProtected = !t.exists || t.state === 'Disabled';
        return {
          type: 'task',
          target: `Задача: ${tKey}`,
          currentValue: t.exists ? t.state : 'Не найдена',
          expectedValue: 'Disabled',
          protected: isProtected
        };
      }

      if (c.type === 'firewall') {
        const fw = (parsed.firewall && parsed.firewall[c.ruleName]) || { exists: false, enabled: false };
        const isProtected = fw.exists && fw.enabled;
        return {
          type: 'firewall',
          target: `Брандмауэр: ${c.ruleName} (${c.protocol} порт ${c.remotePort})`,
          currentValue: isProtected ? 'Заблокировано (Правило активно)' : 'Не заблокировано',
          expectedValue: 'Блокировать исходящие',
          protected: isProtected
        };
      }

      if (c.type === 'hosts') {
        const blockedCount = c.domains.filter((d) => {
          const rx = new RegExp(`^\\s*(0\\.0\\.0\\.0|127\\.0\\.0\\.1)\\s+${d.replace(/\./g, '\\.')}(\\s|#|$)`, 'im');
          return rx.test(hostsContent);
        }).length;
        const isProtected = blockedCount === c.domains.length;
        return {
          type: 'hosts',
          target: `Hosts (${c.domains.length} доменов)`,
          currentValue: `Заблокировано ${blockedCount} из ${c.domains.length}`,
          expectedValue: `Все ${c.domains.length} заблокированы`,
          protected: isProtected
        };
      }

      return { type: c.type, target: '', currentValue: '', expectedValue: '', protected: false };
    });

    const protectedCount = checkDetails.filter((d) => d.protected).length;
    let status = 'vulnerable';
    if (checkDetails.length > 0 && protectedCount === checkDetails.length) {
      status = 'protected';
    } else if (protectedCount > 0) {
      status = 'partial';
    }

    return {
      ...rule,
      applicable,
      status,
      enabled: status === 'protected',
      checkDetails
    };
  });

  // Compute score (0 = max risk, 100 = fully protected) across applicable rules only
  let totalWeight = 0;
  let protectedWeight = 0;
  for (const r of evaluatedRules) {
    if (r.applicable === false) continue;
    totalWeight += r.riskWeight;
    if (r.status === 'protected') {
      protectedWeight += r.riskWeight;
    } else if (r.status === 'partial') {
      protectedWeight += r.riskWeight * 0.5;
    }
  }
  const protectionScore = totalWeight > 0 ? Math.round((protectedWeight / totalWeight) * 100) : 0;

  const backup = loadBackup();

  return {
    scannedAt: new Date().toISOString(),
    isAdmin: !!parsed.isAdmin,
    protectionScore,
    riskScore: 100 - protectionScore,
    hasBackup: Object.keys(backup.rules || {}).length > 0,
    backedUpRulesCount: Object.keys(backup.rules || {}).length,
    diagnostics: parsed.diagnostics,
    rules: evaluatedRules
  };
}

/**
 * Generates PowerShell snippet to apply (enable=true -> protect) or revert (enable=false -> default) a rule
 */
function buildRulePowerShell(rule, protect, originalSnapshot = null) {
  const lines = [];
  lines.push(`# === ${rule.title} (${protect ? 'ЗАЩИТА ВКЛ' : 'ОТКАТ / СТАНДАРТ'}) ===`);

  for (const c of rule.checks) {
    if (c.type === 'registry') {
      const p = psEscape(c.path);
      const n = psEscape(c.name);
      if (protect) {
        if (c.bitmask) {
          lines.push(`if (-not (Test-Path -LiteralPath '${p}')) { New-Item -Path '${p}' -Force | Out-Null }`);
          lines.push(`$curMask = 0; try { $curMask = [int](Get-ItemProperty -LiteralPath '${p}' -Name '${n}' -ErrorAction Stop).'${n}' } catch {}`);
          lines.push(`New-ItemProperty -LiteralPath '${p}' -Name '${n}' -Value ($curMask -bor ${c.protectedValue}) -PropertyType DWord -Force | Out-Null`);
        } else {
          const valExpr = c.valueType === 'String' ? `'${psEscape(c.protectedValue)}'` : `${c.protectedValue}`;
          lines.push(`if (-not (Test-Path -LiteralPath '${p}')) { New-Item -Path '${p}' -Force | Out-Null }`);
          lines.push(`New-ItemProperty -LiteralPath '${p}' -Name '${n}' -Value ${valExpr} -PropertyType ${c.valueType} -Force | Out-Null`);
        }
      } else if (c.bitmask) {
        lines.push(`if (Test-Path -LiteralPath '${p}') { $curMask = 0; try { $curMask = [int](Get-ItemProperty -LiteralPath '${p}' -Name '${n}' -ErrorAction Stop).'${n}' } catch {}; $newMask = $curMask -band (-bnot ${c.protectedValue}); if ($newMask -eq 0) { if ($null -ne (Get-ItemProperty -LiteralPath '${p}' -Name '${n}' -ErrorAction SilentlyContinue)) { Remove-ItemProperty -LiteralPath '${p}' -Name '${n}' -ErrorAction Stop } } else { New-ItemProperty -LiteralPath '${p}' -Name '${n}' -Value $newMask -PropertyType DWord -Force | Out-Null } }`);
      } else {
        const origKey = `${c.path}|${c.name}`;
        const orig = originalSnapshot && originalSnapshot.registry ? originalSnapshot.registry[origKey] : null;
        const origSameAsProtected = orig && orig.exists && String(orig.value).toLowerCase() === String(c.protectedValue).toLowerCase();
        if (orig && !origSameAsProtected) {
          if (!orig.exists) {
            lines.push(`if ((Test-Path -LiteralPath '${p}') -and ($null -ne (Get-ItemProperty -LiteralPath '${p}' -Name '${n}' -ErrorAction SilentlyContinue))) { Remove-ItemProperty -LiteralPath '${p}' -Name '${n}' -ErrorAction Stop }`);
          } else {
            const valExpr = c.valueType === 'String' ? `'${psEscape(orig.value)}'` : `${orig.value}`;
            lines.push(`if (-not (Test-Path -LiteralPath '${p}')) { New-Item -Path '${p}' -Force | Out-Null }`);
            lines.push(`New-ItemProperty -LiteralPath '${p}' -Name '${n}' -Value ${valExpr} -PropertyType ${c.valueType} -Force | Out-Null`);
          }
        } else if (c.defaultValue === null) {
          lines.push(`if ((Test-Path -LiteralPath '${p}') -and ($null -ne (Get-ItemProperty -LiteralPath '${p}' -Name '${n}' -ErrorAction SilentlyContinue))) { Remove-ItemProperty -LiteralPath '${p}' -Name '${n}' -ErrorAction Stop }`);
        } else {
          const valExpr = c.valueType === 'String' ? `'${psEscape(c.defaultValue)}'` : `${c.defaultValue}`;
          lines.push(`if (-not (Test-Path -LiteralPath '${p}')) { New-Item -Path '${p}' -Force | Out-Null }`);
          lines.push(`New-ItemProperty -LiteralPath '${p}' -Name '${n}' -Value ${valExpr} -PropertyType ${c.valueType} -Force | Out-Null`);
        }
      }
    } else if (c.type === 'service') {
      const s = psEscape(c.name);
      if (protect) {
        lines.push(`Stop-Service -Name '${s}' -Force -ErrorAction SilentlyContinue`);
        lines.push(`Set-Service -Name '${s}' -StartupType ${c.protectedStartType} -ErrorAction SilentlyContinue`);
        lines.push(`if (Test-Path -LiteralPath 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\${s}') { Set-ItemProperty -LiteralPath 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\${s}' -Name 'Start' -Value 4 -ErrorAction Stop }`);
      } else {
        const orig = originalSnapshot && originalSnapshot.services ? originalSnapshot.services[c.name] : null;
        const origSameAsProtected = orig && orig.startType && orig.startType.toLowerCase() === String(c.protectedStartType).toLowerCase();
        const targetStart = (orig && orig.startType && orig.startType !== 'NotFound' && !origSameAsProtected) ? orig.startType : c.defaultStartType;
        const startNum = targetStart === 'Automatic' ? 2 : (targetStart === 'Disabled' ? 4 : 3);
        const scStart = targetStart === 'Automatic' ? 'auto' : (targetStart === 'Disabled' ? 'disabled' : 'demand');
        lines.push(`& sc.exe config "${s}" start= ${scStart} | Out-Null`);
        lines.push(`Set-Service -Name '${s}' -StartupType ${targetStart} -ErrorAction SilentlyContinue`);
        lines.push(`if (Test-Path -LiteralPath 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\${s}') { Set-ItemProperty -LiteralPath 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\${s}' -Name 'Start' -Value ${startNum} -ErrorAction Stop }`);
        if ((orig && orig.status === 'Running') || targetStart === 'Automatic') {
          lines.push(`& sc.exe start "${s}" | Out-Null`);
        }
      }
    } else if (c.type === 'firewall') {
      const fn = psEscape(c.ruleName);
      if (protect) {
        lines.push(`if (Get-NetFirewallRule -DisplayName '${fn}' -ErrorAction SilentlyContinue) { Remove-NetFirewallRule -DisplayName '${fn}' -ErrorAction Stop }`);
        lines.push(`New-NetFirewallRule -DisplayName '${fn}' -Direction Outbound -Action Block -Protocol ${c.protocol} -RemotePort ${c.remotePort} -Profile Any | Out-Null`);
      } else {
        lines.push(`if (Get-NetFirewallRule -DisplayName '${fn}' -ErrorAction SilentlyContinue) { Remove-NetFirewallRule -DisplayName '${fn}' -ErrorAction Stop }`);
      }
    } else if (c.type === 'task') {
      const tp = psEscape(c.taskPath);
      const tn = psEscape(c.taskName);
      if (protect) {
        lines.push(`if (Get-ScheduledTask -TaskPath '${tp}' -TaskName '${tn}' -ErrorAction SilentlyContinue) { Disable-ScheduledTask -TaskPath '${tp}' -TaskName '${tn}' -ErrorAction Stop | Out-Null }`);
      } else {
        lines.push(`if (Get-ScheduledTask -TaskPath '${tp}' -TaskName '${tn}' -ErrorAction SilentlyContinue) { Enable-ScheduledTask -TaskPath '${tp}' -TaskName '${tn}' -ErrorAction Stop | Out-Null }`);
      }
    }
  }

  return lines.join('\n');
}

function updateHostsForRule(rule, protect) {
  const hostsChecks = rule.checks.filter((c) => c.type === 'hosts');
  if (hostsChecks.length === 0) return;

  let content = fs.existsSync(HOSTS_PATH) ? fs.readFileSync(HOSTS_PATH, 'utf8') : '';
  const escRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  for (const c of hostsChecks) {
    const startTag = `# BEGIN ${c.marker}`;
    const endTag = `# END ${c.marker}`;
    const blockRegex = new RegExp(`\\r?\\n?${escRe(startTag)}[\\s\\S]*?${escRe(endTag)}\\r?\\n?`, 'g');
    content = content.replace(blockRegex, '\r\n');

    if (protect) {
      const entries = c.domains.map((d) => `0.0.0.0 ${d}`).join('\r\n');
      const block = `\r\n${startTag}\r\n${entries}\r\n${endTag}\r\n`;
      content = content.trimEnd() + '\r\n' + block;
    }
  }
  content = content.replace(/(\r?\n){3,}/g, '\r\n\r\n').trimEnd() + '\r\n';

  try {
    execFileSync('attrib.exe', ['-R', HOSTS_PATH], { windowsHide: true, stdio: 'ignore' });
  } catch (_) {}

  fs.writeFileSync(HOSTS_PATH, content, 'utf8');
}

/**
 * Saves original state of a rule before first modification
 */
async function snapshotRuleIfNeeded(rule) {
  const backup = loadBackup();
  if (backup.rules[rule.id]) {
    return backup.rules[rule.id];
  }

  const regQueries = rule.checks.filter((c) => c.type === 'registry');
  const svcQueries = rule.checks.filter((c) => c.type === 'service');

  const script = `
$regOut = @{}
${regQueries.map((c) => {
  const p = psEscape(c.path);
  const n = psEscape(c.name);
  const k = psEscape(`${c.path}|${c.name}`);
  return `
try {
  if (Test-Path -LiteralPath '${p}') {
    $v = (Get-ItemProperty -LiteralPath '${p}' -Name '${n}' -ErrorAction Stop).'${n}'
    $regOut['${k}'] = @{ exists = $true; value = $v }
  } else {
    $regOut['${k}'] = @{ exists = $false; value = $null }
  }
} catch {
  $regOut['${k}'] = @{ exists = $false; value = $null }
}`;
}).join('\n')}

$svcOut = @{}
$startMap = @{ 2 = 'Automatic'; 3 = 'Manual'; 4 = 'Disabled' }
${svcQueries.map((c) => {
  const s = psEscape(c.name);
  return `
try {
  $sv = Get-Service -Name '${s}' -ErrorAction Stop
  $st = (Get-ItemProperty -LiteralPath 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\${s}' -Name 'Start' -ErrorAction Stop).Start
  $svcOut['${s}'] = @{ exists = $true; status = $sv.Status.ToString(); startType = $startMap[[int]$st] }
} catch {
  $svcOut['${s}'] = @{ exists = $false; status = 'NotFound'; startType = 'NotFound' }
}`;
}).join('\n')}

@{ registry = $regOut; services = $svcOut } | ConvertTo-Json -Depth 5 -Compress
`;

  try {
    const { stdout } = await runPowerShell(script, 15000);
    const jsonStart = stdout.indexOf('{');
    const snap = JSON.parse(jsonStart >= 0 ? stdout.slice(jsonStart) : stdout);
    if (!backup.createdAt) backup.createdAt = new Date().toISOString();
    backup.rules[rule.id] = snap;
    saveBackup(backup);
    return snap;
  } catch (_) {
    return null;
  }
}

function mapPowerShellAccessError(rawMsg, ruleId) {
  const flatErr = String(rawMsg || '').replace(/\r?\n\s*/g, '');
  if (/Access|Denied|Отказано|Unauthorized|несанкционирован|not allowed/i.test(flatErr)) {
    if (ruleId === 'defender_cloud_spynet') {
      return new Error('Windows Defender Tamper Protection («Защита от подделки») блокирует изменение этого ключа. Временно отключите «Защита от подделки» в «Безопасность Windows → Защита от вирусов и угроз» или пропустите этот пункт.');
    }
    if (ruleId === 'widgets_weather_feed') {
      return new Error('Windows 11 (драйвер защиты UCPD) блокирует программное изменение TaskbarDa на этой сборке. Измените вручную: «Параметры Windows → Персонализация → Панель задач → Виджеты».');
    }
    return new Error('Windows заблокировала запись в этот ключ (требуются права администратора или ключ защищён TrustedInstaller/Tamper Protection).');
  }
  return new Error(rawMsg || 'Ошибка выполнения PowerShell');
}

/**
 * Applies a single rule toggle without rescanning the whole system
 */
async function applySingleRule(ruleId, protect) {
  const baseRule = RULES.find((r) => r.id === ruleId);
  if (!baseRule) {
    throw new Error(`Правило "${ruleId}" не найдено`);
  }

  const browsersMap = getInstalledBrowsersMap();
  const activeChecks = filterApplicableChecks(baseRule, browsersMap, isWindows10());
  if (activeChecks.length === 0) {
    return;
  }
  const rule = { ...baseRule, checks: activeChecks };

  const origSnap = await snapshotRuleIfNeeded(rule);

  const hasHosts = rule.checks.some((c) => c.type === 'hosts');
  if (hasHosts) {
    try {
      updateHostsForRule(rule, protect);
    } catch (err) {
      let isAdminNow = false;
      try {
        execFileSync('net', ['session'], { windowsHide: true, stdio: 'ignore' });
        isAdminNow = true;
      } catch (_) {}
      if (isAdminNow) {
        throw new Error(`Файл hosts заблокирован антивирусом или защитой системы (Windows Defender / Kaspersky / ESET / Avast — защита файла hosts), несмотря на права администратора. Временно отключите защиту файла hosts в антивирусе или пропустите этот пункт. (${err.code || err.message})`);
      }
      throw new Error(`Нет прав для изменения файла hosts. Запустите GeoGuard от имени администратора. (${err.message})`);
    }
  }

  const nonHosts = rule.checks.filter((c) => c.type !== 'hosts');
  if (nonHosts.length > 0) {
    const psScript = `
$ErrorActionPreference = 'Stop'
try {
${buildRulePowerShell(rule, protect, origSnap)}
Write-Output 'OK'
} catch {
  [Console]::Error.WriteLine($_.Exception.Message)
  exit 1
}
`;
    let res;
    try {
      res = await runPowerShell(psScript, 35000);
    } catch (psErr) {
      throw mapPowerShellAccessError(psErr.message, rule.id);
    }
    if (!res.stdout.includes('OK')) {
      throw mapPowerShellAccessError(res.stderr || 'Команда PowerShell не подтвердила выполнение (OK)', rule.id);
    }
  }
}

function enqueuePsOp(fn) {
  const run = psOpQueue.then(fn);
  psOpQueue = run.catch(() => {});
  return run;
}

/**
 * Applies a single rule toggle (protect = true/false)
 */
function toggleRule(ruleId, protect) {
  return enqueuePsOp(async () => {
    await applySingleRule(ruleId, protect);
    return await scanSystem();
  });
}

/**
 * Applies multiple selected rules at once
 */
function applyBatch(ruleIds, protect) {
  return enqueuePsOp(async () => {
    const uniqueIds = Array.from(new Set(ruleIds || []));
    const errors = [];
    let appliedCount = 0;

    for (const ruleId of uniqueIds) {
      try {
        await applySingleRule(ruleId, protect);
        appliedCount++;
      } catch (err) {
        const rule = RULES.find((r) => r.id === ruleId);
        errors.push({ ruleId, title: rule ? rule.title : ruleId, error: err.message });
      }
    }

    const state = await scanSystem();
    return { state, errors, appliedCount };
  });
}

/**
 * Applies multiple rules (e.g. Preset)
 */
function applyPreset(presetName) {
  return enqueuePsOp(async () => {
    const targetRules = RULES.filter((r) => r.preset.includes(presetName));
    const errors = [];

    for (const rule of targetRules) {
      try {
        await applySingleRule(rule.id, true);
      } catch (err) {
        errors.push({ ruleId: rule.id, title: rule.title, error: err.message });
      }
    }

    const state = await scanSystem();
    return { state, errors };
  });
}

/**
 * Restores all rules that were backed up
 */
function restoreAll() {
  return enqueuePsOp(async () => {
    const backup = loadBackup();
    const ruleIds = Object.keys(backup.rules || {});
    const errors = [];

    for (const ruleId of ruleIds) {
      try {
        await applySingleRule(ruleId, false);
        delete backup.rules[ruleId];
      } catch (err) {
        errors.push({ ruleId, error: err.message });
      }
    }
    saveBackup(backup);

    const state = await scanSystem();
    return { state, errors, restoredCount: ruleIds.length - errors.length };
  });
}

/**
 * Clears Windows Geolocation Wi-Fi BSSID Cache (%ProgramData%\Microsoft\Windows\LfSvc\Cache)
 */
function clearLocationCache() {
  return enqueuePsOp(async () => {
    const script = `
$cachePath = Join-Path $env:ProgramData 'Microsoft\\Windows\\LfSvc\\Cache'
if (Test-Path -LiteralPath $cachePath) {
  Stop-Service -Name 'lfsvc' -Force -ErrorAction SilentlyContinue
  Get-ChildItem -LiteralPath $cachePath -File -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction Stop
  Write-Output 'CLEARED'
} else {
  Write-Output 'EMPTY'
}
`;
    const res = await runPowerShell(script, 15000);
    if (!res.stdout.includes('CLEARED') && !res.stdout.includes('EMPTY') && res.stderr) {
      throw new Error('Для очистки кэша LfSvc\\Cache требуются права администратора.');
    }
    return await scanSystem();
  });
}

/**
 * Generates an exportable standalone .ps1 script for selected rule IDs
 */
function generateExportScript(ruleIds) {
  const browsersMap = getInstalledBrowsersMap();
  const win10 = isWindows10();
  const selected = RULES.filter((r) => ruleIds.includes(r.id))
    .map((r) => ({ ...r, checks: filterApplicableChecks(r, browsersMap, win10) }))
    .filter((r) => r.checks.length > 0);
  const header = `# =====================================================================
# GeoGuard Anti-AI — Скрипт защиты от утечек геолокации Windows
# Сгенерировано: ${new Date().toLocaleString('ru-RU')}
# Выбрано правил: ${selected.length}
# Запускайте в PowerShell от имени Администратора!
# =====================================================================

#Requires -RunAsAdministrator
$ErrorActionPreference = 'Continue'
Write-Host "Применение настроек GeoGuard Anti-AI..." -ForegroundColor Cyan
`;

  const body = selected.map((rule) => {
    let chunk = buildRulePowerShell(rule, true, null);
    const hostsChecks = rule.checks.filter((c) => c.type === 'hosts');
    if (hostsChecks.length > 0) {
      const domains = hostsChecks.flatMap((c) => c.domains);
      chunk += `\n# Блокировка доменов в hosts:\n$hostsPath = "$env:SystemRoot\\System32\\drivers\\etc\\hosts"\n$hostsText = Get-Content -Path $hostsPath -Raw\n`;
      for (const d of domains) {
        chunk += `if ($hostsText -notmatch '${d.replace(/\./g, '\\.')}') { Add-Content -Path $hostsPath -Value "0.0.0.0 ${d}" }\n`;
      }
    }
    return chunk;
  }).join('\n\n');

  const footer = `\nWrite-Host "Готово! Применено правил: ${selected.length}" -ForegroundColor Green\n`;
  return header + '\n' + body + footer;
}

module.exports = {
  scanSystem,
  toggleRule,
  applyBatch,
  applyPreset,
  restoreAll,
  clearLocationCache,
  generateExportScript
};
