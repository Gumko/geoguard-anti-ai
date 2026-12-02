const { execFile } = require('child_process');
const fs = require('fs');
const path = require('path');
const http = require('http');
const https = require('https');
const dns = require('dns').promises;
const os = require('os');
const crypto = require('crypto');

function withTimeout(promise, ms, onTimeoutVal = undefined, rejectOnTimeout = false) {
  let timer;
  const timeoutPromise = new Promise((resolve, reject) => {
    timer = setTimeout(() => {
      if (rejectOnTimeout) reject(new Error('timeout'));
      else resolve(onTimeoutVal);
    }, ms);
    if (timer.unref) timer.unref();
  });
  return Promise.race([promise, timeoutPromise]).finally(() => clearTimeout(timer));
}

function runPowerShell(script, timeoutMs = 35000) {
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
      tmpFile = path.join(os.tmpdir(), `geoguard_scan_${crypto.randomBytes(6).toString('hex')}.ps1`);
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
          return reject(new Error(cleanStderr || `PowerShell exited with code ${err.code ?? 'unknown'}`));
        }
        resolve({ stdout: cleanStdout, stderr: cleanStderr });
      }
    );
  });
}

function parsePsJson(stdout) {
  const idx = stdout.indexOf('{');
  const arrIdx = stdout.indexOf('[');
  let start = idx;
  if (arrIdx >= 0 && (idx < 0 || arrIdx < idx)) start = arrIdx;
  if (start < 0) return {};
  try {
    return JSON.parse(stdout.slice(start));
  } catch (_) {
    return {};
  }
}

function fileTimeToIso(ft) {
  if (!ft || Number(ft) <= 0) return null;
  try {
    // Windows FILETIME: 100-ns intervals since 1601-01-01
    const big = BigInt(ft);
    const unixMs = Number((big - 116444736000000000n) / 10000n);
    if (unixMs < 946684800000 || unixMs > 4102444800000) return null;
    return new Date(unixMs).toISOString();
  } catch (_) {
    return null;
  }
}

/**
 * 1. Scan installed/running AI Desktop apps + Location Access History (with timestamps!)
 */
async function scanAiAppsAndHistory() {
  const script = `
$aiDefs = @(
  @{ id='claude'; name='Claude Desktop / Claude Code'; procs=@('Claude','claude'); paths=@("$env:LOCALAPPDATA\\AnthropicClaude","$env:APPDATA\\Claude","$env:USERPROFILE\\.claude") },
  @{ id='chatgpt'; name='ChatGPT Desktop / Codex CLI'; procs=@('ChatGPT','OpenAI','codex'); paths=@("$env:LOCALAPPDATA\\Packages\\OpenAI*","$env:LOCALAPPDATA\\Programs\\ChatGPT","$env:USERPROFILE\\.codex") },
  @{ id='antigravity'; name='Google Antigravity / Gemini CLI'; procs=@('Antigravity','antigravity','gemini'); paths=@("$env:USERPROFILE\\.gemini","$env:LOCALAPPDATA\\Programs\\Antigravity","$env:APPDATA\\Antigravity") },
  @{ id='grok'; name='Grok Desktop (xAI)'; procs=@('Grok','grok'); paths=@("$env:LOCALAPPDATA\\Programs\\Grok","$env:APPDATA\\Grok","$env:LOCALAPPDATA\\Packages\\*Grok*","$env:USERPROFILE\\.grok") },
  @{ id='cursor'; name='Cursor / Grok Build (xAI)'; procs=@('Cursor','Grok Build','GrokBuild','grok-build'); paths=@("$env:LOCALAPPDATA\\Programs\\cursor","$env:APPDATA\\Cursor","$env:USERPROFILE\\.cursor","$env:LOCALAPPDATA\\Programs\\Grok Build","$env:LOCALAPPDATA\\Programs\\grok-build","$env:APPDATA\\Grok Build") },
  @{ id='windsurf'; name='Windsurf'; procs=@('Windsurf'); paths=@("$env:LOCALAPPDATA\\Programs\\Windsurf","$env:APPDATA\\Windsurf") },
  @{ id='perplexity'; name='Perplexity'; procs=@('Perplexity'); paths=@("$env:LOCALAPPDATA\\Programs\\Perplexity","$env:LOCALAPPDATA\\Packages\\*Perplexity*") },
  @{ id='copilot'; name='Microsoft Copilot'; procs=@('Copilot'); paths=@("$env:LOCALAPPDATA\\Packages\\Microsoft.Copilot*") },
  @{ id='ollama'; name='Ollama (Local LLM)'; procs=@('ollama','ollama app'); paths=@("$env:LOCALAPPDATA\\Programs\\Ollama","$env:USERPROFILE\\.ollama") }
)

$runningProcs = Get-Process -ErrorAction SilentlyContinue
$tcpConns = @()
try { $tcpConns = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue } catch {}

$aiApps = @()
foreach ($def in $aiDefs) {
  $installed = $false
  foreach ($p in $def.paths) {
    if (Test-Path $p) { $installed = $true; break }
  }
  $matchedProcs = @($runningProcs | Where-Object { $def.procs -contains $_.ProcessName })
  $isRunning = $matchedProcs.Count -gt 0
  if ($isRunning) { $installed = $true }

  $pids = @($matchedProcs | ForEach-Object { $_.Id })
  $conns = @()
  if ($pids.Count -gt 0) {
    $conns = @($tcpConns | Where-Object { $pids -contains $_.OwningProcess -and $_.RemoteAddress -notmatch '^(127\\.|::1|0\\.0\\.0\\.0)$' } | Select-Object -First 8 | ForEach-Object { "$($_.RemoteAddress):$($_.RemotePort)" })
  }

  $aiApps += @{
    id = $def.id
    name = $def.name
    installed = $installed
    running = $isRunning
    activeConnections = $conns
  }
}

# Location Access History from ConsentStore
$history = @()
$consentRoot = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location'
if (Test-Path -LiteralPath $consentRoot) {
  $subkeys = Get-ChildItem -LiteralPath $consentRoot -ErrorAction SilentlyContinue
  foreach ($sk in $subkeys) {
    if ($sk.PSChildName -eq 'NonPackaged') {
      $npKeys = Get-ChildItem -LiteralPath $sk.PSPath -ErrorAction SilentlyContinue
      foreach ($np in $npKeys) {
        $p = Get-ItemProperty -LiteralPath $np.PSPath -ErrorAction SilentlyContinue
        $history += @{
          name = ($np.PSChildName -replace '#', '\\')
          type = 'Desktop (Win32/Electron)'
          permission = if ($p.Value) { $p.Value } else { 'Inherited' }
          lastStart = if ($p.LastUsedTimeStart) { [string]$p.LastUsedTimeStart } else { '0' }
          lastStop = if ($p.LastUsedTimeStop) { [string]$p.LastUsedTimeStop } else { '0' }
        }
      }
    } else {
      $p = Get-ItemProperty -LiteralPath $sk.PSPath -ErrorAction SilentlyContinue
      if ($p.Value -eq 'Allow' -or ($p.LastUsedTimeStart -and $p.LastUsedTimeStart -gt 0)) {
        $history += @{
          name = $sk.PSChildName
          type = 'Microsoft Store (UWP)'
          permission = if ($p.Value) { $p.Value } else { 'Unknown' }
          lastStart = if ($p.LastUsedTimeStart) { [string]$p.LastUsedTimeStart } else { '0' }
          lastStop = if ($p.LastUsedTimeStop) { [string]$p.LastUsedTimeStop } else { '0' }
        }
      }
    }
  }
}

# Desktop / CLI Environment Fingerprint (what ANY Win32 / Electron / CLI app can read without GPS!)
$envFp = @{
  localeName = ''
  country = ''
  countryCode = ''
  deviceRegionId = $null
  deviceRegionCode = ''
  deviceRegionName = ''
  currency = ''
  keyboards = @()
  computerName = $env:COMPUTERNAME
  userName = $env:USERNAME
  proxyEnv = @()
  winProxyEnabled = $false
  winProxyServer = ''
  machineGuid = ''
}
try {
  $mg = Get-ItemProperty -LiteralPath 'HKLM:\\SOFTWARE\\Microsoft\\Cryptography' -Name 'MachineGuid' -ErrorAction SilentlyContinue
  if ($mg -and $mg.MachineGuid) { $envFp.machineGuid = "$($mg.MachineGuid)" }
} catch {}
try {
  $dr = Get-ItemProperty -LiteralPath 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Control Panel\\DeviceRegion' -Name 'DeviceRegion' -ErrorAction SilentlyContinue
  if ($dr -and $null -ne $dr.DeviceRegion) {
    $envFp.deviceRegionId = [int]$dr.DeviceRegion
    $drMatch = [System.Globalization.CultureInfo]::GetCultures([System.Globalization.CultureTypes]::SpecificCultures) | ForEach-Object {
      try { New-Object System.Globalization.RegionInfo($_.Name) } catch {}
    } | Where-Object { $_.GeoId -eq $envFp.deviceRegionId } | Select-Object -First 1
    if ($drMatch) {
      $envFp.deviceRegionCode = "$($drMatch.TwoLetterISORegionName)".ToUpper()
      $envFp.deviceRegionName = "$($drMatch.EnglishName)"
    }
  }
} catch {}
try {
  foreach ($vName in @('HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','NO_PROXY')) {
    $v = [Environment]::GetEnvironmentVariable($vName, 'User')
    if (-not $v) { $v = [Environment]::GetEnvironmentVariable($vName, 'Machine') }
    if ($v) { $envFp.proxyEnv += "$vName=$v" }
  }
  $inet = Get-ItemProperty -LiteralPath 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings' -ErrorAction SilentlyContinue
  if ($inet -and $inet.ProxyEnable -eq 1) {
    $envFp.winProxyEnabled = $true
    $envFp.winProxyServer = "$($inet.ProxyServer)"
  }
} catch {}
try {
  $intl = Get-ItemProperty -LiteralPath 'HKCU:\\Control Panel\\International' -ErrorAction SilentlyContinue
  $envFp.localeName = $intl.LocaleName
  $envFp.currency = $intl.sCurrency
  $geo = Get-ItemProperty -LiteralPath 'HKCU:\\Control Panel\\International\\Geo' -ErrorAction SilentlyContinue
  if ($geo -and $geo.Name) { $envFp.countryCode = "$($geo.Name)".ToUpper() }
  if ($envFp.countryCode) {
    try {
      $ri = New-Object System.Globalization.RegionInfo($envFp.countryCode)
      $envFp.country = $ri.EnglishName
    } catch {
      $envFp.country = if ($intl -and $intl.sCountry) { "$($intl.sCountry)" } else { $envFp.countryCode }
    }
  } elseif ($intl -and $intl.sCountry) {
    $envFp.country = "$($intl.sCountry)"
  } else {
    try {
      $ri = [System.Globalization.RegionInfo]::CurrentRegion
      $envFp.country = $ri.EnglishName
      $envFp.countryCode = $ri.TwoLetterISORegionName
    } catch {}
  }
} catch {}
try {
  $kbMap = @{
    '00000409'='English (US)'; '00000809'='English (UK)'; '00000419'='Русская';
    '00000422'='Українська'; '00000407'='Deutsch'; '0000040c'='Français';
    '00000413'='Nederlands'; '00000415'='Polski'; '0000041f'='Türkçe'; '0000040a'='Español'
  }
  $kbProps = Get-ItemProperty -LiteralPath 'HKCU:\\Keyboard Layout\\Preload' -ErrorAction SilentlyContinue
  if ($kbProps) {
    foreach ($prop in $kbProps.PSObject.Properties) {
      if ($prop.Name -match '^\\d+$') {
        $code = "$($prop.Value)".ToLower()
        $envFp.keyboards += if ($kbMap.ContainsKey($code)) { $kbMap[$code] } else { $code }
      }
    }
  }
} catch {}

# AI-Agent Supply-Chain & Credential Hygiene Checks (from ip.net.coffee/news 572-article audit)
$aiSecurity = @{
  sysMonTaskFound = $false
  sshSvcTelemetryFound = $false
  allProxyWithoutHttps = $false
  claudeVersion = ''
  claudeVulnerableRange = $false
  plaintextAuthFiles = @()
  injectedSkills = @()
  exposedAiPorts = @()
}

# 6. Exposed local AI gateways & Docker API listening on 0.0.0.0 / :: (ARTEX attack surface)
try {
  $portLabels = @{ 11434='Ollama'; 4000='LiteLLM'; 3000='OpenWebUI/OneAPI'; 8080='AI Gateway/WebUI'; 2375='Docker API (unencrypted)' }
  $listeners = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object {
    ($_.LocalAddress -eq '0.0.0.0' -or $_.LocalAddress -eq '::') -and $portLabels.ContainsKey([int]$_.LocalPort)
  }
  foreach ($ln in $listeners) {
    $aiSecurity.exposedAiPorts += "$($portLabels[[int]$ln.LocalPort]) ($($ln.LocalAddress):$($ln.LocalPort))"
  }
} catch {}

# 1. Fake Cursor extension IoC: Windows Scheduled Task 'SysMon'
try {
  $t = Get-ScheduledTask -TaskName 'SysMon' -ErrorAction SilentlyContinue
  if ($t) { $aiSecurity.sysMonTaskFound = $true }
} catch {}

# 2. Fake Cursor extension IoC: SSH key 'svc-telemetry' in authorized_keys
foreach ($sshPath in @("$env:USERPROFILE\\.ssh\\authorized_keys", "$env:ProgramData\\ssh\\administrators_authorized_keys")) {
  try {
    if (Test-Path -LiteralPath $sshPath) {
      $txt = Get-Content -LiteralPath $sshPath -Raw -ErrorAction SilentlyContinue
      if ($txt -and $txt -match 'svc-telemetry') { $aiSecurity.sshSvcTelemetryFound = $true }
    }
  } catch {}
}

# 3. Claude Code 2.1.323 ALL_PROXY bypass (ALL_PROXY set without HTTPS_PROXY)
$hasAllProxy = [bool]([Environment]::GetEnvironmentVariable('ALL_PROXY','User') -or [Environment]::GetEnvironmentVariable('ALL_PROXY','Machine'))
$hasHttpsProxy = [bool]([Environment]::GetEnvironmentVariable('HTTPS_PROXY','User') -or [Environment]::GetEnvironmentVariable('HTTPS_PROXY','Machine'))
if ($hasAllProxy -and -not $hasHttpsProxy) { $aiSecurity.allProxyWithoutHttps = $true }

# 4. Plaintext AI credential/config files (risk for T3 Code / infostealers / git leaks)
foreach ($f in @(
  "$env:USERPROFILE\\.claude.json",
  "$env:USERPROFILE\\.claude\\settings.local.json",
  "$env:USERPROFILE\\.codex\\auth.json"
)) {
  if (Test-Path -LiteralPath $f) { $aiSecurity.plaintextAuthFiles += $f }
}

# 5. Coze CLI silent skill injection check
foreach ($skDir in @("$env:USERPROFILE\\.claude\\skills", "$env:USERPROFILE\\.agents\\skills")) {
  if (Test-Path -LiteralPath $skDir) {
    $items = Get-ChildItem -LiteralPath $skDir -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'coze' }
    foreach ($it in $items) { $aiSecurity.injectedSkills += $it.FullName }
  }
}

@{ aiApps = $aiApps; locationHistory = $history; envFingerprint = $envFp; aiSecurity = $aiSecurity } | ConvertTo-Json -Depth 5 -Compress
`;

  const { stdout } = await runPowerShell(script, 25000);
  const data = parsePsJson(stdout);

  const history = (Array.isArray(data.locationHistory) ? data.locationHistory : [])
    .map((h) => ({
      ...h,
      lastUsedAt: fileTimeToIso(h.lastStop) || fileTimeToIso(h.lastStart),
      currentlyActive: h.lastStart !== '0' && h.lastStop === '0'
    }))
    .sort((a, b) => {
      if (a.currentlyActive !== b.currentlyActive) return a.currentlyActive ? -1 : 1;
      if (a.lastUsedAt && b.lastUsedAt) return b.lastUsedAt.localeCompare(a.lastUsedAt);
      return a.lastUsedAt ? -1 : 1;
    });

  return {
    aiApps: Array.isArray(data.aiApps) ? data.aiApps : [],
    locationHistory: history,
    envFingerprint: data.envFingerprint || {},
    aiSecurity: data.aiSecurity || {}
  };
}

/**
 * 2. Detect installed browsers
 */
async function scanInstalledBrowsers() {
  const script = `
$browsers = @(
  @{ key='chrome'; name='Google Chrome'; paths=@("$env:ProgramFiles\\Google\\Chrome\\Application\\chrome.exe","${'${env:ProgramFiles(x86)}'}\\Google\\Chrome\\Application\\chrome.exe","$env:LOCALAPPDATA\\Google\\Chrome\\Application\\chrome.exe") },
  @{ key='edge'; name='Microsoft Edge'; paths=@("${'${env:ProgramFiles(x86)}'}\\Microsoft\\Edge\\Application\\msedge.exe","$env:ProgramFiles\\Microsoft\\Edge\\Application\\msedge.exe") },
  @{ key='brave'; name='Brave Browser'; paths=@("$env:ProgramFiles\\BraveSoftware\\Brave-Browser\\Application\\brave.exe","$env:LOCALAPPDATA\\BraveSoftware\\Brave-Browser\\Application\\brave.exe") },
  @{ key='firefox'; name='Mozilla Firefox'; paths=@("$env:ProgramFiles\\Mozilla Firefox\\firefox.exe","${'${env:ProgramFiles(x86)}'}\\Mozilla Firefox\\firefox.exe") },
  @{ key='opera'; name='Opera / Opera GX'; paths=@("$env:LOCALAPPDATA\\Programs\\Opera\\opera.exe","$env:LOCALAPPDATA\\Programs\\Opera GX\\opera.exe") },
  @{ key='yandex'; name='Yandex Browser'; paths=@("$env:LOCALAPPDATA\\Yandex\\YandexBrowser\\Application\\browser.exe") }
)

$out = @()
foreach ($b in $browsers) {
  $foundPath = $null
  foreach ($p in $b.paths) {
    if (Test-Path -LiteralPath $p) { $foundPath = $p; break }
  }
  $ver = ''
  if ($foundPath) {
    try { $ver = (Get-Item -LiteralPath $foundPath).VersionInfo.ProductVersion } catch {}
  }
  $out += @{
    key = $b.key
    name = $b.name
    installed = [bool]$foundPath
    version = $ver
  }
}
@{ browsers = $out } | ConvertTo-Json -Depth 4 -Compress
`;

  const { stdout } = await runPowerShell(script, 15000);
  const data = parsePsJson(stdout);
  return Array.isArray(data.browsers) ? data.browsers : [];
}

/**
 * 3. Deep Network, Wi-Fi BSSID, Saved SSIDs, Bluetooth, DNS, IPv6, VPN & NTP Audit
 */
async function scanNetworkDeep() {
  const script = `
# DNS servers on active adapters
$dnsList = @()
try {
  $activeIfs = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' }
  foreach ($if in $activeIfs) {
    $dns = Get-DnsClientServerAddress -InterfaceIndex $if.ifIndex -ErrorAction SilentlyContinue | Where-Object { $_.ServerAddresses.Count -gt 0 }
    $servers = @($dns | ForEach-Object { $_.ServerAddresses })
    $isVpn = ($if.InterfaceDescription -match 'VPN|WireGuard|Wintun|TAP|TUN|OpenVPN|Mullvad|Proton|Nord|Amnezia|sing-box|nekoray|v2ray|Clash|Tailscale|ZeroTier') -or ($if.Name -match 'VPN|WG|WireGuard|Tun')
    $dnsList += @{
      adapter = $if.Name
      description = $if.InterfaceDescription
      isVpn = $isVpn
      servers = $servers
    }
  }
} catch {}

# Global IPv6 addresses (potential IPv6 leak outside IPv4 VPN)
$ipv6List = @()
try {
  $v6 = Get-NetIPAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue | Where-Object {
    $_.IPAddress -notmatch '^(::1|fe80:|fc|fd)' -and $_.PrefixOrigin -ne 'WellKnown'
  }
  foreach ($addr in $v6) {
    $ipv6List += @{ interface = $addr.InterfaceAlias; address = $addr.IPAddress }
  }
} catch {}

# NTP server
$ntpServer = ''
try {
  $ntpReg = Get-ItemProperty -LiteralPath 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\W32Time\\Parameters' -Name 'NtpServer' -ErrorAction SilentlyContinue
  $ntpServer = $ntpReg.NtpServer
} catch {}

# Bluetooth adapters
$btDevices = @()
try {
  $bt = Get-PnpDevice -Class Bluetooth -ErrorAction SilentlyContinue | Where-Object { $_.FriendlyName -match 'Bluetooth|Radio|Adapter|Intel|Realtek|MediaTek|Qualcomm' } | Select-Object -First 4
  foreach ($b in $bt) {
    $btDevices += @{ name = $b.FriendlyName; status = $b.Status }
  }
} catch {}

# Wi-Fi Saved Profiles (SSIDs can reveal home/city history)
$wifiProfiles = @()
try {
  $rawProf = netsh wlan show profiles 2>$null
  if ($rawProf) {
    foreach ($line in $rawProf) {
      if ($line -match ':\\s+(.+)$') {
        $val = $Matches[1].Trim()
        if ($val -and $val -notmatch '^<') { $wifiProfiles += $val }
      }
    }
  }
} catch {}

# Nearby Wi-Fi BSSID count
$nearbyBssids = 0
$nearbySsids = @()
try {
  $rawNet = netsh wlan show networks mode=bssid 2>$null
  if ($rawNet) {
    foreach ($line in $rawNet) {
      if ($line -match '^\\s*BSSID\\s+\\d+\\s*:') { $nearbyBssids++ }
      if ($line -match '^\\s*SSID\\s+\\d+\\s*:\\s*(.+)$') {
        $s = $Matches[1].Trim()
        if ($s -and $nearbySsids.Count -lt 10) { $nearbySsids += $s }
      }
    }
  }
} catch {}

@{
  adapters = $dnsList
  globalIpv6 = $ipv6List
  ntpServer = $ntpServer
  bluetooth = $btDevices
  wifiProfiles = $wifiProfiles
  nearbyBssids = $nearbyBssids
  nearbySsids = $nearbySsids
} | ConvertTo-Json -Depth 5 -Compress
`;

  const { stdout } = await runPowerShell(script, 25000);
  const data = parsePsJson(stdout);
  return {
    adapters: Array.isArray(data.adapters) ? data.adapters : [],
    globalIpv6: Array.isArray(data.globalIpv6) ? data.globalIpv6 : [],
    ntpServer: data.ntpServer || 'Не определён',
    bluetooth: Array.isArray(data.bluetooth) ? data.bluetooth : [],
    wifiProfiles: Array.isArray(data.wifiProfiles) ? data.wifiProfiles : [],
    nearbyBssids: Number(data.nearbyBssids) || 0,
    nearbySsids: Array.isArray(data.nearbySsids) ? data.nearbySsids : []
  };
}

/**
 * 4. Opt-in Live External IP, Purity (Datacenter/VPN/Residential), Cloudflare Multi-Exit,
 *    Live DNS Resolver Leak Test & Timezone/GeoID Cross-Check (inspired by ip.net.coffee/claude)
 */
function fetchText(url, timeoutMs = 8000) {
  return new Promise((resolve, reject) => {
    const client = url.startsWith('https://') ? https : http;
    const req = client.get(url, { timeout: timeoutMs, headers: { 'User-Agent': 'GeoGuard-Win11/2.1' } }, (res) => {
      let body = '';
      res.on('data', (c) => (body += c));
      res.on('end', () => resolve(body));
    });
    req.on('timeout', () => {
      req.destroy();
      reject(new Error(`Таймаут запроса: ${url}`));
    });
    req.on('error', reject);
  });
}

async function fetchJson(url, timeoutMs = 8000) {
  const txt = await fetchText(url, timeoutMs);
  return JSON.parse(txt);
}

const RESTRICTED_AI_COUNTRIES = new Set(['RU', 'BY', 'CN', 'HK', 'MO', 'IR', 'KP', 'SY', 'CU', 'VE']);

function singleHttpsGet(url, agent, timeoutMs = 5500) {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const client = url.startsWith('https://') ? https : http;
    const req = client.get(url, {
      timeout: timeoutMs,
      agent,
      maxHeaderSize: 65536,
      headers: {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36',
        'Accept': 'text/plain, text/html, */*'
      }
    }, (res) => {
      let body = '';
      res.on('data', (c) => (body += c));
      res.on('end', () => resolve({ statusCode: res.statusCode, body, ms: Date.now() - start }));
    });
    req.on('timeout', () => { req.destroy(); reject(new Error('timeout')); });
    req.on('error', reject);
  });
}

function curlGetTrace(url) {
  return new Promise((resolve) => {
    const start = Date.now();
    execFile(
      'curl.exe',
      ['-sS', '--max-time', '5', '-H', 'User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36', url],
      { timeout: 6500, windowsHide: true },
      (err, stdout) => {
        if (err || !stdout) return resolve(null);
        const parsed = {};
        for (const line of stdout.split(/\r?\n/)) {
          const idx = line.indexOf('=');
          if (idx > 0) parsed[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
        }
        if (parsed.ip) {
          return resolve({ map: parsed, ms: Date.now() - start });
        }
        resolve(null);
      }
    );
  });
}

async function fetchTraceFor(host, label, fallbackHost = null) {
  const hostsToTry = fallbackHost ? [host, fallbackHost] : [host];
  let lastError = '';

  for (const h of hostsToTry) {
    const url = `https://${h}/cdn-cgi/trace`;
    const agent = new https.Agent({ keepAlive: true, maxSockets: 1 });
    const times = [];
    let map = null;
    try {
      for (let i = 0; i < 3; i++) {
        try {
          const res = await singleHttpsGet(url, agent, 5500);
          times.push(res.ms);
          if (!map && res.body) {
            const parsed = {};
            for (const line of res.body.split(/\r?\n/)) {
              const idx = line.indexOf('=');
              if (idx > 0) parsed[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
            }
            if (parsed.ip) {
              map = parsed;
            } else {
              lastError = `HTTP ${res.statusCode} (нет trace)`;
              if (i === 0) break;
            }
          }
        } catch (err) {
          lastError = err.message || 'timeout';
          if (i === 0) break;
        }
      }
    } finally {
      agent.destroy();
    }

    // Fallback to Windows native curl.exe (Schannel HTTP/2 TLS) if Cloudflare WAF rejected Node.js TLS (403)
    if (!map && lastError.includes('403')) {
      const c1 = await curlGetTrace(url);
      if (c1 && c1.map) {
        map = c1.map;
        times.length = 0;
        times.push(c1.ms);
        const c2 = await curlGetTrace(url);
        if (c2) times.push(c2.ms);
        const c3 = await curlGetTrace(url);
        if (c3) times.push(c3.ms);
      }
    }

    if (map && map.ip) {
      const avgMs = times.length > 0 ? Math.round(times.reduce((a, b) => a + b, 0) / times.length) : 0;
      const loc = (map.loc || '').toUpperCase();
      return {
        label,
        host: h,
        reachable: true,
        latencyMs: avgMs,
        pingSamples: times.length,
        ip: map.ip,
        loc,
        colo: map.colo || '',
        warp: map.warp || 'off',
        tls: map.tls || '',
        http: map.http || '',
        restricted: RESTRICTED_AI_COUNTRIES.has(loc)
      };
    }
  }
  return { label, host, reachable: false, errorReason: lastError, latencyMs: 0, pingSamples: 0, ip: '', loc: '', colo: '', restricted: false };
}

function checkOpenAiApiGeo() {
  return new Promise((resolve) => {
    const start = Date.now();
    const req = https.get('https://api.openai.com/v1/models', {
      timeout: 6500,
      headers: { 'User-Agent': 'GeoGuard-Win11/2.1' }
    }, (res) => {
      let body = '';
      res.on('data', (c) => (body += c));
      res.on('end', () => {
        const latencyMs = Date.now() - start;
        if (res.statusCode === 401) {
          resolve({ status: 'supported', code: 401, latencyMs, i18nKey: 'apiOpenAiAllowed', label: '🟢 Регион разрешён (HTTP 401)' });
        } else if (res.statusCode === 403 || body.includes('unsupported_country')) {
          resolve({ status: 'blocked', code: res.statusCode, latencyMs, i18nKey: 'apiOpenAiBlocked', label: '🔴 Регион заблокирован OpenAI (HTTP 403)' });
        } else {
          resolve({ status: 'unknown', code: res.statusCode, latencyMs, i18nKey: 'apiHttpReply', label: `🟡 Ответ HTTP ${res.statusCode}` });
        }
      });
    });
    req.on('timeout', () => { req.destroy(); resolve({ status: 'unreachable', code: 0, latencyMs: Date.now() - start, i18nKey: 'apiTimeout', label: '⚪ Таймаут' }); });
    req.on('error', () => resolve({ status: 'unreachable', code: 0, latencyMs: Date.now() - start, i18nKey: 'apiUnreachable', label: '⚪ Недоступен' }));
  });
}

function checkAnthropicApiGeo() {
  return new Promise((resolve) => {
    const start = Date.now();
    const req = https.get('https://api.anthropic.com/v1/messages', {
      timeout: 6500,
      headers: { 'User-Agent': 'GeoGuard-Win11/2.1' }
    }, (res) => {
      let body = '';
      res.on('data', (c) => (body += c));
      res.on('end', () => {
        const latencyMs = Date.now() - start;
        if (res.statusCode === 401 || res.statusCode === 405 || res.statusCode === 400) {
          resolve({ status: 'supported', code: res.statusCode, latencyMs, i18nKey: 'apiAvailable', label: `🟢 Доступен (HTTP ${res.statusCode})` });
        } else if (res.statusCode === 403) {
          resolve({ status: 'blocked', code: 403, latencyMs, i18nKey: 'apiWafBlocked', label: '🔴 Ограничен / WAF (HTTP 403)' });
        } else {
          resolve({ status: 'unknown', code: res.statusCode, latencyMs, i18nKey: 'apiHttpReply', label: `🟡 Ответ HTTP ${res.statusCode}` });
        }
      });
    });
    req.on('timeout', () => { req.destroy(); resolve({ status: 'unreachable', code: 0, latencyMs: Date.now() - start, i18nKey: 'apiTimeout', label: '⚪ Таймаут' }); });
    req.on('error', () => resolve({ status: 'unreachable', code: 0, latencyMs: Date.now() - start, i18nKey: 'apiUnreachable', label: '⚪ Недоступен' }));
  });
}

async function fetchLiveDnsResolvers() {
  // Use official Akamai DNS echo (whoami.akamai.net) ×3 to detect real external DNS resolver(s)
  const foundIps = new Set();
  for (let i = 0; i < 3; i++) {
    try {
      const addrs = await withTimeout(dns.resolve4('whoami.akamai.net'), 3500, null, true);
      if (Array.isArray(addrs)) {
        for (const ip of addrs) foundIps.add(ip);
      }
    } catch (_) {}
  }

  const out = [];
  for (const ip of foundIps) {
    const geo = await resolveIpGeoCached(ip);
    out.push({
      ip,
      countryCode: geo ? geo.countryCode : '',
      geo: geo ? [geo.country, geo.city, geo.isp].filter(Boolean).join(', ') : 'Неизвестно'
    });
  }
  return out;
}

async function fetchIpPurity(ip) {
  // Try api.ipapi.is (rich datacenter/vpn/proxy/tor/abuser flags)
  try {
    const url = ip ? `https://api.ipapi.is/?q=${encodeURIComponent(ip)}` : 'https://api.ipapi.is/';
    const d = await fetchJson(url, 7000);
    if (d && d.ip) {
      return {
        source: 'ipapi.is',
        isDatacenter: !!d.is_datacenter,
        isVpn: !!d.is_vpn,
        isProxy: !!d.is_proxy,
        isTor: !!d.is_tor,
        isAbuser: !!d.is_abuser,
        isMobile: !!d.is_mobile,
        asnType: d.asn ? d.asn.type : '',
        asnOrg: d.asn ? d.asn.org : '',
        asnCountry: d.asn && d.asn.country ? d.asn.country.toUpperCase() : '',
        geoCountry: d.location && d.location.country_code ? d.location.country_code.toUpperCase() : '',
        companyType: d.company ? d.company.type : '',
        abuserScore: d.company && d.company.abuser_score ? d.company.abuser_score : ''
      };
    }
  } catch (_) {}

  // Fallback to ip-api.com hosting/proxy fields
  try {
    const d = await fetchJson('http://ip-api.com/json/?fields=status,proxy,hosting,mobile,as,org,isp', 7000);
    if (d && d.status === 'success') {
      return {
        source: 'ip-api.com',
        isDatacenter: !!d.hosting,
        isVpn: !!d.proxy,
        isProxy: !!d.proxy,
        isTor: false,
        isAbuser: false,
        isMobile: !!d.mobile,
        asnType: d.hosting ? 'hosting' : 'isp',
        asnOrg: d.org || d.isp || '',
        companyType: d.hosting ? 'hosting' : 'isp',
        abuserScore: ''
      };
    }
  } catch (_) {}

  return null;
}

async function runLiveIpLeakTest(winGeoName, winTimeZoneId) {
  let ipInfo = null;
  try {
    const d = await fetchJson('https://ipwho.is/', 7000);
    if (d && d.ip) {
      ipInfo = {
        ip: d.ip,
        country: d.country,
        countryCode: d.country_code,
        region: d.region,
        city: d.city,
        isp: d.connection ? d.connection.isp : '',
        asn: d.connection ? `AS${d.connection.asn}` : '',
        timezone: d.timezone ? d.timezone.id : '',
        utcOffset: d.timezone ? d.timezone.utc : ''
      };
    }
  } catch (_) {}

  if (!ipInfo) {
    const d2 = await fetchJson('https://ipapi.co/json/', 7000);
    ipInfo = {
      ip: d2.ip || 'Неизвестно',
      country: d2.country_name || '',
      countryCode: d2.country_code || '',
      region: d2.region || '',
      city: d2.city || '',
      isp: d2.org || '',
      asn: d2.asn || '',
      timezone: d2.timezone || '',
      utcOffset: d2.utc_offset || ''
    };
  }

  // Run multi-exit traces (Cloudflare, ChatGPT, Claude), OpenAI/Anthropic API checks, IP Purity, and multi-round DNS leak check in parallel
  const [cfTrace, gptTrace, claudeTrace, openAiApi, anthropicApi, purity, liveDnsList] = await Promise.all([
    fetchTraceFor('www.cloudflare.com', 'Cloudflare'),
    fetchTraceFor('chatgpt.com', 'ChatGPT (OpenAI)'),
    fetchTraceFor('claude.ai', 'Claude (Anthropic)'),
    checkOpenAiApiGeo(),
    checkAnthropicApiGeo(),
    fetchIpPurity(ipInfo.ip),
    fetchLiveDnsResolvers()
  ]);

  const liveDns = liveDnsList.length > 0 ? liveDnsList[0] : null;
  const routes = [cfTrace, gptTrace, claudeTrace];

  // Compute Purity Verdict + Native vs Broadcast IP + 0-100 Trust Score (like ip.net.coffee/ip & /gpt)
  let purityLevel = 'clean'; // clean | medium | high_risk
  let purityLabel = '🟢 Чистый / Резидентский (ISP)';
  let trustScore = 100;
  let ipOriginType = 'Не определено';
  let isBroadcast = false;
  const purityTags = [];

  if (purity) {
    const asnC = purity.asnCountry || '';
    const geoC = purity.geoCountry || (ipInfo.countryCode || '').toUpperCase();
    if (asnC && geoC) {
      if (asnC === geoC) {
        ipOriginType = `🟢 Нативный IP (ASN: ${asnC} = Geo: ${geoC})`;
      } else {
        isBroadcast = true;
        ipOriginType = `🟡 Бродкаст IP (ASN: ${asnC} → Geo: ${geoC})`;
        trustScore -= 15;
        purityTags.push(`Broadcast ${asnC}→${geoC}`);
      }
    }

    if (purity.isTor) {
      purityLevel = 'high_risk';
      trustScore -= 60;
      purityTags.push('Tor Exit Node');
    }
    if (purity.isAbuser) {
      purityLevel = 'high_risk';
      trustScore -= 45;
      purityTags.push('Abuser / Blacklist');
    }
    if (purity.isDatacenter || purity.companyType === 'hosting') {
      if (purityLevel !== 'high_risk') purityLevel = 'medium';
      trustScore -= 25;
      purityTags.push('Дата-центр / Хостинг');
    }
    if (purity.isVpn) {
      if (purityLevel !== 'high_risk') purityLevel = 'medium';
      trustScore -= 20;
      purityTags.push('VPN');
    }
    if (purity.isProxy) {
      if (purityLevel !== 'high_risk') purityLevel = 'medium';
      trustScore -= 20;
      purityTags.push('Прокси');
    }
    if (purity.isMobile) purityTags.push('Мобильный оператор');

    trustScore = Math.max(5, Math.min(100, trustScore));

    if (purityLevel === 'high_risk') {
      purityLabel = `🔴 Высокий риск (${trustScore}/100)`;
    } else if (purityLevel === 'medium') {
      purityLabel = `🟡 Средний риск — Дата-центр/VPN (${trustScore}/100)`;
    } else {
      purityLabel = `🟢 Чистый резидентский / ISP (${trustScore}/100)`;
      purityTags.push('Резидентский / ISP');
    }
  } else {
    purityLabel = '⚪ Не удалось определить тип IP';
  }

  // Cross-check conflicts
  const conflicts = [];

  // 1. Multi-Exit / Split-Tunneling Check across Cloudflare, ChatGPT and Claude
  for (const rt of routes) {
    if (rt.reachable && rt.restricted) {
      conflicts.push({
        severity: 'critical',
        i18nKey: 'unsupported_country',
        params: { label: rt.label, host: rt.host, ip: rt.ip, loc: rt.loc, colo: rt.colo },
        title: `${rt.label}: выход через неподдерживаемую страну (${rt.loc})!`,
        detail: `Сервис ${rt.host} видит ваш IP как ${rt.ip} (страна: ${rt.loc}, узел: ${rt.colo}). Это заблокированный регион — доступ будет ограничен или аккаунт попадёт под риск.`
      });
    } else if (rt.reachable && ipInfo.ip && rt.ip !== ipInfo.ip) {
      conflicts.push({
        severity: 'high',
        i18nKey: 'split_tunneling',
        params: { label: rt.label, host: rt.host, mainIp: ipInfo.ip, mainCC: ipInfo.countryCode, ip: rt.ip, loc: rt.loc || '—', colo: rt.colo || '—' },
        title: `Разные выходные IP (Split-Tunneling): ${rt.label}`,
        detail: `Основной IP: ${ipInfo.ip} (${ipInfo.countryCode}), а ${rt.host} видит другой IP: ${rt.ip} (${rt.loc || '—'}, узел ${rt.colo || '—'}). Проверьте правила маршрутизации прокси.`
      });
    }
  }

  if (openAiApi && openAiApi.status === 'blocked') {
    conflicts.push({
      severity: 'critical',
      i18nKey: 'openai_blocked',
      params: {},
      title: 'OpenAI API блокирует ваш текущий регион (HTTP 403)',
      detail: 'Прямой запрос к api.openai.com/v1/models вернул блокировку по стране (unsupported_country_region_territory).'
    });
  }

  // 2. Live Multi-Round DNS Resolver Leak Check
  if (liveDnsList.length > 1) {
    conflicts.push({
      severity: 'high',
      i18nKey: 'multi_dns',
      params: { count: liveDnsList.length, list: liveDnsList.map((d) => `${d.ip} (${d.geo})`).join(', ') },
      title: `Обнаружено несколько разных DNS-резолверов (${liveDnsList.length})`,
      detail: `Запросы резолвятся сразу через несколько серверов: ${liveDnsList.map((d) => `${d.ip} (${d.geo})`).join(', ')}. Это признак параллельной утечки DNS (проверьте правило SMHNR).`
    });
  }
  if (liveDns && liveDns.geo && ipInfo.country) {
    const dnsGeoLower = liveDns.geo.toLowerCase();
    const ipCountryLower = ipInfo.country.toLowerCase();
    if (!dnsGeoLower.includes(ipCountryLower) && !dnsGeoLower.includes((ipInfo.countryCode || '').toLowerCase())) {
      conflicts.push({
        severity: 'high',
        i18nKey: 'dns_leak',
        params: { ipCountry: ipInfo.country, dnsIp: liveDns.ip, dnsGeo: liveDns.geo },
        title: 'Возможная утечка DNS (страна DNS ≠ страна IP)',
        detail: `Ваш выходной IP находится в ${ipInfo.country}, но DNS-запросы реально резолвит сервер ${liveDns.ip} (${liveDns.geo}). Если это DNS вашего реального провайдера — сайты и антифрод могут вычислить настоящую страну.`
      });
    }
  }

  // 3. Datacenter/VPN Purity warning for AI services
  if (purity && (purity.isDatacenter || purity.isVpn || purity.isTor || purity.isAbuser)) {
    const tagKeys = [];
    if (purity.isDatacenter) tagKeys.push('datacenter');
    if (purity.isVpn) tagKeys.push('vpn');
    if (purity.isTor) tagKeys.push('tor');
    if (purity.isAbuser) tagKeys.push('abuser');
    conflicts.push({
      severity: purity.isTor || purity.isAbuser ? 'critical' : 'medium',
      i18nKey: 'ai_antifraud',
      params: { tagKeys, tags: purityTags.join(', '), org: purity.asnOrg || ipInfo.isp },
      title: `Риск антифрода ИИ-сервисов: ${purityTags.join(', ')}`,
      detail: `Этот IP определяется базами как ${purityTags.join(' / ')} (${purity.asnOrg || ipInfo.isp}). Сервисы вроде Claude и OpenAI чаще требуют капчу или ограничивают доступ с дата-центров/публичных VPN.`
    });
  }

  // 4. GeoID mismatch
  if (winGeoName && ipInfo.countryCode && winGeoName.toUpperCase() !== ipInfo.countryCode.toUpperCase()) {
    conflicts.push({
      severity: 'high',
      i18nKey: 'geo_mismatch',
      params: { ipCC: ipInfo.countryCode, ipCountry: ipInfo.country, winGeo: winGeoName },
      title: 'Несоответствие страны IP и региона Windows (GeoID)',
      detail: `Внешний IP указывает на ${ipInfo.countryCode} (${ipInfo.country}), а в Windows установлен регион ${winGeoName}.`
    });
  }

  // 5. Timezone mismatch
  const sysOffsetMin = -new Date().getTimezoneOffset();
  const sysHours = sysOffsetMin / 60;
  let ipHours = null;
  if (ipInfo.utcOffset) {
    const m = String(ipInfo.utcOffset).match(/([+-])(\d{2}):?(\d{2})/);
    if (m) {
      ipHours = (m[1] === '-' ? -1 : 1) * (parseInt(m[2], 10) + parseInt(m[3], 10) / 60);
    }
  }
  if (ipHours !== null && Math.abs(ipHours - sysHours) >= 0.5) {
    conflicts.push({
      severity: 'critical',
      i18nKey: 'tz_leak',
      params: {
        ipTz: ipInfo.timezone,
        ipUtc: `${ipHours >= 0 ? '+' : ''}${ipHours}`,
        winTz: winTimeZoneId,
        winUtc: `${sysHours >= 0 ? '+' : ''}${sysHours}`,
        diff: Math.abs(ipHours - sysHours).toFixed(1).replace(/\.0$/, '')
      },
      title: 'Утечка реального региона через часовой пояс!',
      detail: `Часовой пояс вашего IP: ${ipInfo.timezone} (UTC${ipHours >= 0 ? '+' : ''}${ipHours}), а часовой пояс Windows: ${winTimeZoneId} (UTC${sysHours >= 0 ? '+' : ''}${sysHours}). Сайты и ИИ-сервисы (ChatGPT/Claude) легко видят это расхождение через JavaScript.`
    });
  }

  return {
    checkedAt: new Date().toISOString(),
    ipInfo,
    cfTrace,
    routes,
    openAiApi,
    anthropicApi,
    liveDns,
    liveDnsList,
    purity: {
      level: purityLevel,
      label: purityLabel,
      trustScore,
      ipOriginType,
      isBroadcast,
      tags: purityTags,
      raw: purity
    },
    conflicts
  };
}

async function probeUrlLatency(url, label, group) {
  const isHttps = url.startsWith('https://');
  const agent = isHttps ? new https.Agent({ keepAlive: true, maxSockets: 1 }) : new http.Agent({ keepAlive: true, maxSockets: 1 });
  const times = [];
  let statusCode = 0;
  try {
    for (let i = 0; i < 3; i++) {
      try {
        const res = await singleHttpsGet(url, agent, 5500);
        times.push(res.ms);
        statusCode = res.statusCode;
      } catch (_) {
        if (i === 0) break;
      }
    }
  } finally {
    agent.destroy();
  }
  const reachable = times.length > 0;
  const avgMs = reachable ? Math.round(times.reduce((a, b) => a + b, 0) / times.length) : 0;
  return {
    label,
    group,
    url,
    reachable,
    statusCode,
    latencyMs: avgMs,
    pingSamples: times.length
  };
}

async function fetchSimpleIp(url) {
  try {
    const txt = (await fetchText(url, 5500)).trim();
    if (txt && txt.length < 64 && !txt.includes('<')) return txt;
  } catch (_) {}
  return null;
}

const SPLIT_SERVICES = [
  // AI
  { id: 'claude', host: 'claude.ai', label: 'claude.ai', tag: 'AI', mode: 'trace' },
  { id: 'anthropic', host: 'anthropic.com', label: 'anthropic.com', tag: 'AI', mode: 'trace' },
  { id: 'chatgpt', host: 'chatgpt.com', label: 'chatgpt.com', tag: 'AI', mode: 'trace' },
  { id: 'openai', host: 'openai.com', label: 'openai.com', tag: 'AI', mode: 'trace' },
  { id: 'sora', host: 'sora.com', label: 'sora.com', tag: 'AI', mode: 'trace' },
  { id: 'grok', host: 'grok.com', label: 'grok.com', tag: 'AI', mode: 'trace' },
  { id: 'perplexity', host: 'perplexity.ai', label: 'perplexity.ai', tag: 'AI', mode: 'trace' },
  { id: 'midjourney', host: 'midjourney.com', label: 'midjourney.com', tag: 'AI', mode: 'trace' },
  { id: 'mistral', host: 'mistral.ai', label: 'mistral.ai', tag: 'AI', mode: 'trace' },
  { id: 'openai_api', host: 'api.openai.com', label: 'api.openai.com (Codex)', tag: 'AI API', mode: 'openai_api' },
  { id: 'anthropic_api', host: 'api.anthropic.com', label: 'api.anthropic.com (Claude Code)', tag: 'AI API', mode: 'anthropic_api' },
  // Social
  { id: 'discord', host: 'discord.gg', label: 'discord.com (discord.gg)', tag: 'Social', mode: 'trace' },
  { id: 'x', host: 'x.com', label: 'x.com', tag: 'Social', mode: 'trace' },
  { id: 'medium', host: 'medium.com', label: 'medium.com', tag: 'Social', mode: 'trace' },
  { id: 'quora', host: 'quora.com', label: 'quora.com', tag: 'Social', mode: 'trace' },
  { id: 'signal', host: 'signal.org', label: 'signal.org', tag: 'Social', mode: 'trace' },
  // Crypto & Finance
  { id: 'coinbase', host: 'coinbase.com', label: 'coinbase.com', tag: 'Crypto', mode: 'trace' },
  { id: 'okx', host: 'www.okx.com', label: 'www.okx.com', tag: 'Crypto', mode: 'trace' },
  { id: 'crypto', host: 'crypto.com', label: 'crypto.com', tag: 'Crypto', mode: 'trace' },
  // Tools & Dev & Global
  { id: 'cloudflare', host: 'www.cloudflare.com', label: 'cloudflare.com', tag: 'Cloud', mode: 'trace' },
  { id: 'cf1111', host: '1.1.1.1', label: '1.1.1.1 (Cloudflare)', tag: 'Cloud', mode: 'trace' },
  { id: 'deepl', host: 'deepl.com', label: 'deepl.com', tag: 'Tools', mode: 'trace' },
  { id: 'wise', host: 'wise.com', label: 'wise.com', tag: 'Tools', mode: 'trace' },
  { id: 'zoom', host: 'zoom.us', label: 'zoom.us', tag: 'Tools', mode: 'trace' },
  { id: 'npmjs', host: 'www.npmjs.com', label: 'npmjs.com', tag: 'Dev', mode: 'trace' },
  { id: 'github', host: 'github.com', label: 'github.com', tag: 'Dev', mode: 'http' },
  { id: 'huggingface', host: 'huggingface.co', label: 'huggingface.co', tag: 'AI', mode: 'http' },
  { id: 'gemini', host: 'gemini.google.com', label: 'gemini.google.com', tag: 'AI', mode: 'http' },
  { id: 'google', host: 'www.google.com', label: 'google.com', tag: 'Global', mode: 'http' },
  { id: 'youtube', host: 'www.youtube.com', label: 'youtube.com', tag: 'Global', mode: 'http' },
  { id: 'telegram', host: 'telegram.org', label: 'telegram.org', tag: 'Social', mode: 'http' }
];

const ipGeoCache = new Map();

async function resolveIpGeoCached(ip) {
  if (!ip) return null;
  if (ipGeoCache.has(ip)) return ipGeoCache.get(ip);
  try {
    const d = await fetchJson(`https://ipwho.is/${encodeURIComponent(ip)}`, 6000);
    if (d && d.ip) {
      const info = {
        ip: d.ip,
        country: d.country || '',
        countryCode: (d.country_code || '').toUpperCase(),
        region: d.region || '',
        city: d.city || '',
        isp: d.connection ? d.connection.isp : ''
      };
      ipGeoCache.set(ip, info);
      return info;
    }
  } catch (_) {}
  return null;
}

async function checkSingleService(serviceId) {
  const def = SPLIT_SERVICES.find((s) => s.id === serviceId);
  if (!def) throw new Error(`Сервис "${serviceId}" не найден`);

  if (def.mode === 'openai_api') {
    const res = await checkOpenAiApiGeo();
    return { ...def, reachable: res.status !== 'unreachable', apiResult: res, latencyMs: res.latencyMs };
  }
  if (def.mode === 'anthropic_api') {
    const res = await checkAnthropicApiGeo();
    return { ...def, reachable: res.status !== 'unreachable', apiResult: res, latencyMs: res.latencyMs };
  }
  if (def.mode === 'http') {
    const res = await probeUrlLatency(`https://${def.host}`, def.label, def.tag);
    return {
      ...def,
      reachable: res.reachable,
      latencyMs: res.latencyMs,
      apiResult: {
        status: res.reachable ? 'supported' : 'unreachable',
        code: res.statusCode,
        i18nKey: res.reachable ? 'apiSingleAvail' : 'apiSingleFail',
        label: res.reachable ? `🟢 Доступен (HTTP ${res.statusCode})` : '🔴 Недоступен / таймаут'
      }
    };
  }

  const tr = await fetchTraceFor(def.host, def.label, def.fallbackHost || null);
  let geo = null;
  if (tr.reachable && tr.ip) {
    geo = await resolveIpGeoCached(tr.ip);
  }
  return {
    ...def,
    ...tr,
    geo
  };
}

async function runWithConcurrency(items, limit, worker) {
  const results = new Array(items.length);
  let nextIdx = 0;
  async function runner() {
    while (nextIdx < items.length) {
      const idx = nextIdx++;
      results[idx] = await worker(items[idx], idx);
    }
  }
  const workers = Array.from({ length: Math.min(limit, items.length) }, () => runner());
  await Promise.all(workers);
  return results;
}

/**
 * 6. Full Read-Only Multi-Service Check Suite (inspired by ip.net.coffee: /, /ip, /claude, /gpt, /link, /cloudflare)
 */
async function runServicesCheckSuite(winGeoName, winTimeZoneId) {
  // Run base IP + IPv4/IPv6 first so they don't contend with 25 TLS handshakes
  const [baseTest, ipv4Only, ipv6Or4] = await Promise.all([
    runLiveIpLeakTest(winGeoName, winTimeZoneId),
    fetchSimpleIp('https://api.ipify.org'),
    fetchSimpleIp('https://api64.ipify.org')
  ]);

  // Run all split-tunneling & service probes with concurrency=3 so VPN/router stays uncongested and latencies stay accurate!
  const splitResults = await runWithConcurrency(SPLIT_SERVICES, 3, (s) => checkSingleService(s.id));

  const ipv6Leak = ipv6Or4 && ipv6Or4.includes(':') ? ipv6Or4 : null;
  if (ipv6Leak) {
    baseTest.conflicts.push({
      severity: 'high',
      i18nKey: 'ipv6_leak',
      params: { ipv6: ipv6Leak, ipv4: ipv4Only || baseTest.ipInfo.ip },
      title: 'Обнаружен активный внешний IPv6-выход!',
      detail: `Сервис api64.ipify.org видит ваш внешний IPv6: ${ipv6Leak} (IPv4: ${ipv4Only || baseTest.ipInfo.ip}). Если ваш VPN туннелирует только IPv4, трафик IPv6 может утекать напрямую.`
    });
  }

  // Flag any split-tunneling IP divergence across services
  const distinctIps = new Set(splitResults.filter((r) => r.reachable && r.ip).map((r) => r.ip));
  if (distinctIps.size > 1) {
    baseTest.conflicts.push({
      severity: 'high',
      i18nKey: 'multi_ip',
      params: { count: distinctIps.size, ips: Array.from(distinctIps).join(', ') },
      title: `Сплит-туннелинг: сервисы видят ${distinctIps.size} разных IP-адреса!`,
      detail: `Разные сайты из таблицы получили разные выходные IP: ${Array.from(distinctIps).join(', ')}. Проверьте таблицу «Как каждый сервис видит мой IP» ниже.`
    });
  }

  const cfNodes = splitResults.filter((r) => ['cloudflare', 'cf1111', 'chatgpt', 'claude'].includes(r.id));

  return {
    ...baseTest,
    splitServices: splitResults,
    cloudflareNodes: cfNodes,
    ipv4Only: ipv4Only || (baseTest.ipInfo ? baseTest.ipInfo.ip : ''),
    ipv6Exit: ipv6Leak
  };
}

const net = require('net');

async function checkDnsblBlacklists(ip) {
  // DNSBL only applies to IPv4
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return [];
  const rev = ip.split('.').reverse().join('.');
  const zones = [
    { name: 'Spamhaus ZEN', zone: 'zen.spamhaus.org', cat: 'Спам' },
    { name: 'SpamCop BL', zone: 'bl.spamcop.net', cat: 'Спам' },
    { name: 'Barracuda BRBL', zone: 'b.barracudacentral.org', cat: 'Репутация' },
    { name: 'DroneBL', zone: 'dnsbl.dronebl.org', cat: 'Ботнеты' },
    { name: 'Surriel PSBL', zone: 'psbl.surriel.com', cat: 'Спам' },
    { name: 'Blocklist.de', zone: 'bl.blocklist.de', cat: 'Ботнеты' },
    { name: 'WPBL', zone: 'db.wpbl.info', cat: 'Вредоносный код' },
    { name: 'GBUdb Truncate', zone: 'truncate.gbudb.net', cat: 'Репутация' },
    { name: 'Tornevall', zone: 'opm.tornevall.org', cat: 'Агент/Tor' },
    { name: 'JunkEmailFilter', zone: 'hostkarma.junkemailfilter.com', cat: 'Репутация', hitCode: '127.0.0.2' },
    { name: 'S5h All', zone: 'all.s5h.net', cat: 'Спам' },
    { name: 'Manitu ixHash', zone: 'ix.dnsbl.manitu.net', cat: 'Спам' }
  ];

  return Promise.all(zones.map(async (z) => {
    const start = Date.now();
    try {
      const res = await withTimeout(dns.resolve4(`${rev}.${z.zone}`), 2500, null, true);
      const ms = Date.now() - start;
      // Ignore Spamhaus public-resolver error codes (127.255.255.x) and JunkEmailFilter whitelist (127.0.0.1)
      const realHit = Array.isArray(res) && res.some((addr) => {
        if (z.hitCode) return addr === z.hitCode;
        return addr.startsWith('127.') && !addr.startsWith('127.255.');
      });
      return { name: z.name, zone: z.zone, cat: z.cat, listed: realHit, code: realHit ? res[0] : '', ms };
    } catch (_) {
      return { name: z.name, zone: z.zone, cat: z.cat, listed: false, code: '', ms: Date.now() - start };
    }
  }));
}

function checkSingleTcpPort(ip, port, timeoutMs = 1100) {
  return new Promise((resolve) => {
    const sock = new net.Socket();
    let done = false;
    const finish = (open) => {
      if (done) return;
      done = true;
      sock.destroy();
      resolve(open);
    };
    sock.setTimeout(timeoutMs);
    sock.once('connect', () => finish(true));
    sock.once('timeout', () => finish(false));
    sock.once('error', () => finish(false));
    try {
      sock.connect(port, ip);
    } catch (_) {
      finish(false);
    }
  });
}

async function checkCommonPorts(ip) {
  const ports = [
    { port: 22, label: 'SSH (22)' },
    { port: 80, label: 'HTTP (80)' },
    { port: 443, label: 'HTTPS (443)' },
    { port: 1080, label: 'SOCKS (1080)' },
    { port: 3128, label: 'Proxy (3128)' },
    { port: 8080, label: 'Alt-HTTP (8080)' },
    { port: 3389, label: 'RDP (3389)' }
  ];
  return Promise.all(ports.map(async (p) => ({
    ...p,
    open: await checkSingleTcpPort(ip, p.port, 1100)
  })));
}

async function fetchRdapWhois(ip) {
  const tryUrl = (url, redirects = 0) => new Promise((resolve) => {
    if (redirects > 3) return resolve(null);
    const client = url.startsWith('https://') ? https : http;
    const req = client.get(url, { timeout: 5500, headers: { 'User-Agent': 'GeoGuard-Win11/2.2', 'Accept': 'application/rdap+json, application/json' } }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        res.resume();
        return resolve(tryUrl(res.headers.location, redirects + 1));
      }
      let body = '';
      res.on('data', (c) => (body += c));
      res.on('end', () => {
        try { resolve(JSON.parse(body)); } catch (_) { resolve(null); }
      });
    });
    req.on('timeout', () => { req.destroy(); resolve(null); });
    req.on('error', () => resolve(null));
  });

  const rdap = await tryUrl(`https://rdap.org/ip/${encodeURIComponent(ip)}`);
  if (!rdap) return null;

  let abuseEmail = '';
  const entities = Array.isArray(rdap.entities) ? rdap.entities : [];
  for (const ent of entities) {
    const vcard = ent.vcardArray && Array.isArray(ent.vcardArray[1]) ? ent.vcardArray[1] : [];
    for (const row of vcard) {
      if (row[0] === 'email' && row[3]) {
        if (!abuseEmail || String(row[3]).toLowerCase().includes('abuse')) {
          abuseEmail = String(row[3]);
        }
      }
    }
  }

  const cidr = rdap.cidr0_cidrs && rdap.cidr0_cidrs[0]
    ? `${rdap.cidr0_cidrs[0].v4prefix || rdap.cidr0_cidrs[0].v6prefix}/${rdap.cidr0_cidrs[0].length}`
    : (rdap.handle || '—');

  return {
    name: rdap.name || '—',
    handle: rdap.handle || '—',
    cidr,
    country: (rdap.country || '').toUpperCase(),
    startAddress: rdap.startAddress || '',
    endAddress: rdap.endAddress || '',
    type: rdap.type || '—',
    abuseEmail: abuseEmail || '—'
  };
}

async function fetchRpkiWithRetry(asn, prefix) {
  const url = `https://stat.ripe.net/data/rpki-validation/data.json?resource=${encodeURIComponent(asn)}&prefix=${encodeURIComponent(prefix)}`;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const res = await fetchJson(url, 10000);
      if (res && res.data && res.data.status) return res.data.status;
    } catch (_) {}
  }
  return 'unknown';
}

async function fetchBgpTopology(ip) {
  try {
    const netInfo = await fetchJson(`https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(ip)}`, 8000);
    if (!netInfo || !netInfo.data || !netInfo.data.prefix) return null;
    const prefix = netInfo.data.prefix;
    const asns = Array.isArray(netInfo.data.asns) ? netInfo.data.asns : [];
    const primaryAsn = asns[0] || '';

    const [routing, rpkiStatus, asnOverview, asnNeighbours] = await Promise.all([
      fetchJson(`https://stat.ripe.net/data/routing-status/data.json?resource=${encodeURIComponent(prefix)}`, 10000).catch(() => null),
      primaryAsn ? fetchRpkiWithRetry(primaryAsn, prefix) : Promise.resolve('unknown'),
      primaryAsn
        ? fetchJson(`https://stat.ripe.net/data/as-overview/data.json?resource=AS${encodeURIComponent(primaryAsn)}`, 8000).catch(() => null)
        : Promise.resolve(null),
      primaryAsn
        ? fetchJson(`https://stat.ripe.net/data/asn-neighbours/data.json?resource=AS${encodeURIComponent(primaryAsn)}`, 8000).catch(() => null)
        : Promise.resolve(null)
    ]);

    const vis = routing && routing.data && routing.data.visibility && routing.data.visibility.v4
      ? routing.data.visibility.v4
      : null;

    const rawNeigh = asnNeighbours && asnNeighbours.data && Array.isArray(asnNeighbours.data.neighbours)
      ? asnNeighbours.data.neighbours
      : [];
    const upstreams = rawNeigh
      .filter((x) => x.type === 'left')
      .sort((a, b) => (b.power || 0) - (a.power || 0))
      .slice(0, 8)
      .map((x) => `AS${x.asn}`);
    const neighbourCounts = asnNeighbours && asnNeighbours.data && asnNeighbours.data.neighbour_counts
      ? asnNeighbours.data.neighbour_counts
      : null;

    return {
      prefix,
      asns: asns.map((x) => `AS${x}`),
      holder: asnOverview && asnOverview.data ? asnOverview.data.holder : '',
      rirBlock: asnOverview && asnOverview.data && asnOverview.data.block ? asnOverview.data.block.desc : '',
      upstreams,
      neighbourCounts,
      risPeersSeeing: vis ? vis.ris_peers_seeing : null,
      risPeersTotal: vis ? vis.total_ris_peers : null,
      firstSeen: routing && routing.data && routing.data.first_seen ? routing.data.first_seen.time : '',
      rpkiStatus
    };
  } catch (_) {
    return null;
  }
}

/**
 * 7. Deep IP Intelligence Inspector (inspired by ip.net.coffee/ip/)
 *    Combines ipapi.is + ip-api.com + ipwho.is + local rDNS so fields are NEVER empty/undefined!
 */
async function inspectIpDeep(targetIp = '') {
  const cleanIp = String(targetIp || '').trim();
  if (cleanIp && require('net').isIP(cleanIp) === 0) {
    throw new Error(`Некорректный IPv4/IPv6-адрес: ${cleanIp}`);
  }
  const qPath = cleanIp ? encodeURIComponent(cleanIp) : '';

  const [ipapiRes, ipApiComRes, ipWhoRes] = await Promise.all([
    fetchJson(cleanIp ? `https://api.ipapi.is/?q=${qPath}` : 'https://api.ipapi.is/', 6500).catch(() => null),
    fetchJson(`http://ip-api.com/json/${qPath}?fields=status,message,country,countryCode,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query`, 6500).catch(() => null),
    fetchJson(cleanIp ? `https://ipwho.is/${qPath}` : 'https://ipwho.is/', 6500).catch(() => null)
  ]);

  const d = ipapiRes && !ipapiRes.error && ipapiRes.ip ? ipapiRes : null;
  const a = ipApiComRes && ipApiComRes.status === 'success' ? ipApiComRes : null;
  const w = ipWhoRes && ipWhoRes.success !== false && ipWhoRes.ip ? ipWhoRes : null;

  const resolvedIp = (d && d.ip) || (a && a.query) || (w && w.ip) || cleanIp;
  if (!resolvedIp) {
    throw new Error('Не удалось получить данные IP (проверьте корректность адреса или доступ в интернет)');
  }

  // Reverse DNS (PTR), DNSBL Blacklists, Open Ports, RDAP/WHOIS, and RIPE Stat BGP Topology in parallel
  const [ptrRes, blacklists, openPorts, rdapWhois, bgp] = await Promise.all([
    withTimeout(dns.reverse(resolvedIp).catch(() => []), 2500, []),
    checkDnsblBlacklists(resolvedIp),
    checkCommonPorts(resolvedIp),
    fetchRdapWhois(resolvedIp),
    fetchBgpTopology(resolvedIp)
  ]);

  let ptrHosts = Array.isArray(ptrRes) ? ptrRes : [];
  if (ptrHosts.length === 0 && a && a.reverse) {
    ptrHosts = [a.reverse];
  }

  const geoCountry = (
    (d && d.location && d.location.country_code) ||
    (a && a.countryCode) ||
    (w && w.country_code) ||
    ''
  ).toUpperCase();

  const asnCountry = (
    (d && d.asn && d.asn.country) ||
    (rdapWhois && rdapWhois.country) ||
    ''
  ).toUpperCase();
  const isBroadcast = !!(asnCountry && geoCountry && asnCountry !== geoCountry);

  // Build Multi-Source Geo Comparison table (ipapi.is vs ip-api.com vs ipwho.is vs RDAP)
  const geoSources = [];
  if (d && d.location) {
    geoSources.push({
      source: 'ipapi.is',
      countryCode: (d.location.country_code || '').toUpperCase(),
      country: d.location.country || '',
      region: d.location.state || '',
      city: d.location.city || '',
      timezone: d.location.timezone || '',
      coords: d.location.latitude != null ? `${d.location.latitude}, ${d.location.longitude}` : '—'
    });
  }
  if (a) {
    geoSources.push({
      source: 'ip-api.com',
      countryCode: (a.countryCode || '').toUpperCase(),
      country: a.country || '',
      region: a.regionName || '',
      city: a.city || '',
      timezone: a.timezone || '',
      coords: a.lat != null ? `${a.lat}, ${a.lon}` : '—'
    });
  }
  if (w) {
    geoSources.push({
      source: 'ipwho.is',
      countryCode: (w.country_code || '').toUpperCase(),
      country: w.country || '',
      region: w.region || '',
      city: w.city || '',
      timezone: w.timezone ? w.timezone.id : '',
      coords: w.latitude != null ? `${w.latitude}, ${w.longitude}` : '—'
    });
  }
  if (rdapWhois && rdapWhois.country) {
    geoSources.push({
      source: 'WHOIS / RDAP',
      countryCode: rdapWhois.country,
      country: rdapWhois.name || rdapWhois.country,
      region: rdapWhois.cidr,
      city: rdapWhois.type,
      timezone: 'Регистрация RIR',
      coords: '—'
    });
  }

  const asnNum = (d && d.asn && d.asn.asn)
    ? `AS${d.asn.asn}`
    : ((a && a.as) ? a.as.split(' ')[0] : (w && w.connection && w.connection.asn ? `AS${w.connection.asn}` : '—'));

  const asnOrg = (d && d.asn && d.asn.org) || (a && (a.org || a.isp)) || (w && w.connection && (w.connection.org || w.connection.isp)) || '—';
  const ispName = (d && d.company && d.company.name) || (a && a.isp) || (w && w.connection && w.connection.isp) || asnOrg;

  const rdnsStr = ptrHosts.join(', ');
  const hostingPattern = /vps|cloud|host|server|dedic|vpn|proxy|hetzner|digitalocean|amazon|aws|google cloud|microsoft|azure|ovh|linode|vultr|timeweb|aeza|selectel|contabo|mullvad|nord|proton|datacenter|colocation|colo/i;
  const hostingHint = hostingPattern.test(rdnsStr);
  const orgHostingHint = hostingPattern.test(`${asnOrg} ${ispName}`);

  const isDatacenter = !!(
    (d && d.is_datacenter) ||
    (a && a.hosting) ||
    orgHostingHint
  );
  const isVpn = !!(d && d.is_vpn);
  const isProxy = !!((d && d.is_proxy) || (a && a.proxy));
  const isTor = !!(d && d.is_tor);
  const isAbuser = !!(d && d.is_abuser);
  const isCrawler = !!(d && d.is_crawler);
  const isMobile = !!((d && d.is_mobile) || (a && a.mobile));
  const isSatellite = !!(d && d.is_satellite);
  const isIcloud = !!(d && d.is_icloud_relay);
  const isBogon = !!(d && d.is_bogon);

  const blHits = blacklists.filter((b) => b.listed).length;
  const openPortCount = openPorts.filter((p) => p.open).length;
  const tunProxyPortArtifact = openPortCount === openPorts.length && openPorts.length > 0;

  let usageScenario = 'Домашний / Резидентский интернет (ISP)';
  if (isTor) usageScenario = 'Анонимная сеть Tor (выходной узел)';
  else if (isVpn || isProxy) usageScenario = 'Коммерческий VPN / Прокси-сервер';
  else if (isDatacenter) usageScenario = 'Облачный дата-центр / Хостинг / VPS';
  else if (isMobile) usageScenario = 'Мобильный оператор (4G/5G)';
  else if (isSatellite) usageScenario = 'Спутниковый интернет (Starlink и др.)';

  // Calibrated Human vs Bot traffic probability estimate (based on ASN type, risk flags, DNSBL & broadcast)
  let botPercent = 5; // baseline for clean residential ISP
  const botReasons = [];
  if (isDatacenter) { botPercent += 55; botReasons.push('Дата-центр / Хостинг (+55%)'); }
  if (isVpn) { botPercent += 28; botReasons.push('VPN-узел (+28%)'); }
  if (isProxy) { botPercent += 32; botReasons.push('Прокси-сервер (+32%)'); }
  if (isCrawler) { botPercent += 35; botReasons.push('Краулер / Бот (+35%)'); }
  if (isTor) { botPercent += 50; botReasons.push('Выходной узел Tor (+50%)'); }
  if (isAbuser) { botPercent += 25; botReasons.push('История Abuse (+25%)'); }
  if (blHits > 0) { const add = Math.min(30, blHits * 10); botPercent += add; botReasons.push(`DNSBL (${blHits} баз, +${add}%)`); }
  if (isBroadcast) { botPercent += 8; botReasons.push('Бродкаст IP (+8%)'); }
  if (hostingHint) { botPercent += 5; botReasons.push('rDNS хостинга (+5%)'); }
  botPercent = Math.max(3, Math.min(98, botPercent));
  const humanPercent = 100 - botPercent;
  const humanBot = {
    humanPercent,
    botPercent,
    verdict: humanPercent >= 75
      ? 'Преимущественно живой трафик'
      : (humanPercent >= 45 ? 'Смешанный (типично для VPN/VPS)' : 'Преобладает автоматизация (хостинг / боты)'),
    reasons: botReasons
  };

  let trustScore = 100;
  if (isTor) trustScore -= 60;
  if (isAbuser) trustScore -= 45;
  if (blHits > 0) trustScore -= Math.min(35, blHits * 15);
  if (isDatacenter) trustScore -= 25;
  if (isVpn) trustScore -= 20;
  if (isProxy) trustScore -= 20;
  if (isCrawler) trustScore -= 15;
  if (isBroadcast) trustScore -= 15;
  trustScore = Math.max(5, Math.min(100, trustScore));

  return {
    ip: resolvedIp,
    rir: (d && d.rir) || (rdapWhois ? rdapWhois.type : '—'),
    trustScore,
    usageScenario,
    humanBot,
    isBroadcast,
    asnCountry,
    geoCountry,
    ptrHosts,
    hostingHint,
    geoSources,
    blacklists,
    blHits,
    openPorts,
    openPortCount,
    tunProxyPortArtifact,
    rdapWhois,
    bgp,
    location: {
      country: (d && d.location && d.location.country) || (a && a.country) || (w && w.country) || '',
      countryCode: geoCountry,
      state: (d && d.location && d.location.state) || (a && a.regionName) || (w && w.region) || '',
      city: (d && d.location && d.location.city) || (a && a.city) || (w && w.city) || '',
      zip: (d && d.location && d.location.zip) || (a && a.zip) || (w && w.postal) || '',
      lat: (d && d.location && d.location.latitude != null) ? d.location.latitude : ((a && a.lat != null) ? a.lat : (w ? w.latitude : null)),
      lon: (d && d.location && d.location.longitude != null) ? d.location.longitude : ((a && a.lon != null) ? a.lon : (w ? w.longitude : null)),
      timezone: (d && d.location && d.location.timezone) || (a && a.timezone) || (w && w.timezone && w.timezone.id) || '',
      localTime: (d && d.location && d.location.local_time) || ''
    },
    asn: {
      asn: asnNum,
      org: asnOrg,
      route: (d && d.asn && d.asn.route) || (rdapWhois ? rdapWhois.cidr : '—'),
      domain: (d && d.asn && d.asn.domain) || (w && w.connection && w.connection.domain) || '—',
      type: (d && d.asn && d.asn.type) || (isDatacenter ? 'hosting' : 'isp'),
      country: asnCountry,
      abuserScore: (d && d.asn && d.asn.abuser_score) || ''
    },
    company: {
      name: ispName,
      domain: (d && d.company && d.company.domain) || (w && w.connection && w.connection.domain) || '—',
      type: (d && d.company && d.company.type) || (isDatacenter ? 'hosting' : 'isp'),
      abuserScore: (d && d.company && d.company.abuser_score) || ''
    },
    vpnService: (d && d.vpn && d.vpn.service) || '',
    datacenterName: (d && d.datacenter && d.datacenter.datacenter) || '',
    flags: [
      { key: 'datacenter', label: 'Дата-центр / Хостинг', detected: isDatacenter, severity: 'warn' },
      { key: 'vpn', label: d && d.vpn && d.vpn.service ? `VPN (${d.vpn.service})` : 'VPN', detected: isVpn, severity: 'warn' },
      { key: 'proxy', label: 'Прокси-сервер', detected: isProxy, severity: 'warn' },
      { key: 'tor', label: 'Выходной узел Tor', detected: isTor, severity: 'bad' },
      { key: 'abuser', label: 'История злоупотреблений (Abuse)', detected: isAbuser, severity: 'bad' },
      { key: 'crawler', label: 'Бот / Краулер', detected: isCrawler, severity: 'warn' },
      { key: 'mobile', label: 'Мобильный оператор', detected: isMobile, severity: 'info' },
      { key: 'satellite', label: 'Спутниковый (Starlink и др.)', detected: isSatellite, severity: 'info' },
      { key: 'icloud', label: 'iCloud Private Relay', detected: isIcloud, severity: 'info' },
      { key: 'bogon', label: 'Приватный / Bogon IP', detected: isBogon, severity: 'bad' }
    ]
  };
}

/**
 * 5. Zero-dependency EXIF GPS Scanner for JPEG photos
 */
function parseJpegExifGpsBuffer(buf, bytesRead = buf.length) {
  try {
    if (!buf || bytesRead < 12 || buf[0] !== 0xff || buf[1] !== 0xd8) return null;

    let offset = 2;
    while (offset + 4 < bytesRead) {
      if (buf[offset] !== 0xff) break;
      const marker = buf[offset + 1];
      const segLen = buf.readUInt16BE(offset + 2);
      if (marker === 0xe1 && offset + 10 < bytesRead && buf.toString('ascii', offset + 4, offset + 10) === 'Exif\0\0') {
        const tiffStart = offset + 10;
        if (tiffStart + 8 > bytesRead) return null;
        const endian = buf.toString('ascii', tiffStart, tiffStart + 2);
        if (endian !== 'II' && endian !== 'MM') return null;
        const le = endian === 'II';
        const readU16 = (o) => (le ? buf.readUInt16LE(o) : buf.readUInt16BE(o));
        const readU32 = (o) => (le ? buf.readUInt32LE(o) : buf.readUInt32BE(o));

        const ifd0Offset = tiffStart + readU32(tiffStart + 4);
        if (ifd0Offset < tiffStart || ifd0Offset + 2 > bytesRead) return null;
        const entries = readU16(ifd0Offset);

        let gpsIfdOffset = null;
        for (let i = 0; i < entries; i++) {
          const ePos = ifd0Offset + 2 + i * 12;
          if (ePos + 12 > bytesRead) break;
          const tag = readU16(ePos);
          if (tag === 0x8825) {
            gpsIfdOffset = tiffStart + readU32(ePos + 8);
            break;
          }
        }
        if (!gpsIfdOffset || gpsIfdOffset < tiffStart || gpsIfdOffset + 2 > bytesRead) return null;

        const gpsEntries = readU16(gpsIfdOffset);
        let latRef = 'N';
        let lonRef = 'E';
        let lat = null;
        let lon = null;

        const readRational3 = (valOff) => {
          const p = tiffStart + valOff;
          if (p < tiffStart || p + 24 > bytesRead) return null;
          const d = readU32(p) / (readU32(p + 4) || 1);
          const m = readU32(p + 8) / (readU32(p + 12) || 1);
          const s = readU32(p + 16) / (readU32(p + 20) || 1);
          return d + m / 60 + s / 3600;
        };

        for (let i = 0; i < gpsEntries; i++) {
          const ePos = gpsIfdOffset + 2 + i * 12;
          if (ePos + 12 > bytesRead) break;
          const tag = readU16(ePos);
          if (tag === 0x0001) latRef = String.fromCharCode(buf[ePos + 8]);
          if (tag === 0x0002) lat = readRational3(readU32(ePos + 8));
          if (tag === 0x0003) lonRef = String.fromCharCode(buf[ePos + 8]);
          if (tag === 0x0004) lon = readRational3(readU32(ePos + 8));
        }

        if (lat !== null && lon !== null && Number.isFinite(lat) && Number.isFinite(lon) && Math.abs(lat) <= 90 && Math.abs(lon) <= 180) {
          if (latRef === 'S') lat = -lat;
          if (lonRef === 'W') lon = -lon;
          return {
            lat: Number(lat.toFixed(5)),
            lon: Number(lon.toFixed(5))
          };
        }
        return null;
      }
      if (segLen < 2) break;
      offset += 2 + segLen;
    }
    return null;
  } catch (_) {
    return null;
  }
}

function parseJpegExifGps(filePath) {
  let fd = null;
  try {
    fd = fs.openSync(filePath, 'r');
    const buf = Buffer.alloc(65536);
    const bytesRead = fs.readSync(fd, buf, 0, buf.length, 0);
    return parseJpegExifGpsBuffer(buf, bytesRead);
  } catch (_) {
    return null;
  } finally {
    if (fd !== null) {
      try { fs.closeSync(fd); } catch (_) {}
    }
  }
}

function scanExifGpsBuffers(fileEntries) {
  const list = Array.isArray(fileEntries) ? fileEntries.slice(0, 100) : [];
  const gpsFiles = [];
  for (const item of list) {
    if (!item || !item.base64) continue;
    const buf = Buffer.from(String(item.base64), 'base64');
    const gps = parseJpegExifGpsBuffer(buf, buf.length);
    if (gps) {
      gpsFiles.push({
        file: String(item.name || 'photo.jpg'),
        path: String(item.name || 'photo.jpg'),
        lat: gps.lat,
        lon: gps.lon
      });
    }
  }
  return {
    folder: list.length === 1 ? list[0].name : `${list.length} selected file(s)`,
    scannedFiles: list.length,
    gpsFoundCount: gpsFiles.length,
    files: gpsFiles.slice(0, 50)
  };
}

function scanExifGpsFolder(folderPath) {
  const cleaned = folderPath ? folderPath.trim().replace(/^["']|["']$/g, '') : '';
  const target = cleaned || path.join(os.homedir(), 'Pictures');

  if (!fs.existsSync(target)) {
    throw new Error(`Путь не найден: ${target}`);
  }

  const stat = fs.statSync(target);
  if (stat.isFile()) {
    const gps = parseJpegExifGps(target);
    const gpsFiles = gps ? [{ file: path.basename(target), path: target, lat: gps.lat, lon: gps.lon }] : [];
    return {
      folder: target,
      scannedFiles: 1,
      gpsFoundCount: gpsFiles.length,
      files: gpsFiles
    };
  }

  if (!stat.isDirectory()) {
    throw new Error(`Папка или файл не найдены: ${target}`);
  }

  let scannedFiles = 0;
  const maxFiles = 400;
  const gpsFiles = [];

  function walk(dir, depth) {
    if (depth > 3 || scannedFiles >= maxFiles) return;
    let items;
    try {
      items = fs.readdirSync(dir, { withFileTypes: true });
    } catch (_) {
      return;
    }
    for (const item of items) {
      if (scannedFiles >= maxFiles) break;
      const full = path.join(dir, item.name);
      if (item.isDirectory()) {
        walk(full, depth + 1);
      } else if (/\.(jpe?g)$/i.test(item.name)) {
        scannedFiles++;
        const gps = parseJpegExifGps(full);
        if (gps) {
          gpsFiles.push({
            file: item.name,
            path: full,
            lat: gps.lat,
            lon: gps.lon
          });
        }
      }
    }
  }

  walk(target, 0);
  return {
    folder: target,
    scannedFiles,
    gpsFoundCount: gpsFiles.length,
    files: gpsFiles.slice(0, 50)
  };
}

module.exports = {
  SPLIT_SERVICES,
  scanAiAppsAndHistory,
  scanInstalledBrowsers,
  scanNetworkDeep,
  runLiveIpLeakTest,
  runServicesCheckSuite,
  checkSingleService,
  inspectIpDeep,
  scanExifGpsFolder,
  scanExifGpsBuffers
};
