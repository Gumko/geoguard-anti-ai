const state = {
  categories: [],
  sources: [],
  splitDefs: [],
  splitResults: {},
  splitBusy: new Set(),
  scan: null,
  aiAudit: null,
  browsers: [],
  networkDeep: null,
  aiHygiene: null,
  aiHygieneProvider: 'claude',
  aiHygieneBusy: false,
  aiSecrets: null,
  aiL7Proxy: null,
  aiProfiles: [],
  activeTab: 'system',
  servicesAutoChecked: false,
  activeSystemSubCat: 'all',
  activeFilter: 'all',
  searchQuery: '',
  busyRules: new Set(),
  selectedRules: new Set(),
  batchBusy: false,
  debugErrors: []
};

function recordClientError(source, message) {
  state.debugErrors.push({
    ts: new Date().toISOString(),
    source: String(source || 'ui'),
    message: String(message || '')
  });
  if (state.debugErrors.length > 80) state.debugErrors.shift();
}

function flagHtml(code) {
  const cc = String(code || '').trim().toLowerCase();
  if (!/^[a-z]{2}$/.test(cc)) return '';
  return `<img class="flag-img" src="https://flagcdn.com/24x18/${cc}.png" alt="${cc.toUpperCase()}" onerror="this.style.display='none'" />`;
}

const { t, tCat, tRule, tSource, setLang, applyStaticI18n } = window.GeoI18n;

function riskLabel(risk) {
  const map = { critical: 'riskCritical', high: 'riskHigh', medium: 'riskMedium', low: 'riskLow' };
  return t(map[risk] || 'riskLow');
}

function statusLabel(status) {
  const map = { protected: 'statusProtected', partial: 'statusPartial', vulnerable: 'statusVulnerable' };
  return t(map[status] || 'statusVulnerable');
}

const RISK_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function showToast(message, type = 'info') {
  if (type === 'error') {
    recordClientError('toast', message);
  }
  const container = document.getElementById('toastContainer');
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => {
    el.style.opacity = '0';
    setTimeout(() => el.remove(), 250);
  }, 4500);
}

async function api(url, options = {}) {
  let res;
  try {
    res = await fetch(url, {
      headers: { 'Content-Type': 'application/json' },
      ...options
    });
  } catch (err) {
    throw new Error(t('errServerLost'));
  }
  if (!res.ok) {
    let errMsg = t('errHttpStatus', { status: res.status });
    try {
      const data = await res.json();
      if (data.error) errMsg = data.error;
    } catch (_) {}
    throw new Error(errMsg);
  }
  const ct = res.headers.get('content-type') || '';
  if (ct.includes('application/json')) return res.json();
  return res.text();
}

function renderIdlePlaceholders() {
  const st = document.getElementById('statTotal');
  if (st) st.textContent = '';
  document.getElementById('aiAppsList').innerHTML = `<div class="muted small">${escapeHtml(t('idleWaitScan'))}</div>`;
  document.getElementById('locationHistoryList').innerHTML = `<div class="muted small">${escapeHtml(t('idleWaitScan'))}</div>`;
  document.getElementById('aiSecurityList').innerHTML = `<div class="muted small">${escapeHtml(t('idleWaitScan'))}</div>`;
  document.getElementById('installedBrowsersList').innerHTML = `<div class="muted small">${escapeHtml(t('idleWaitScan'))}</div>`;
  document.getElementById('systemRulesContainer').innerHTML = `<div class="empty-state">${escapeHtml(t('idleScanPrompt'))}</div>`;
  document.getElementById('browserRulesContainer').innerHTML = `<div class="empty-state">${escapeHtml(t('idleWaitScan'))}</div>`;
  document.getElementById('networkRulesContainer').innerHTML = `<div class="empty-state">${escapeHtml(t('idleWaitScan'))}</div>`;
}

async function init() {
  window.addEventListener('error', (e) => {
    recordClientError('window.error', e && e.message ? e.message : 'Script error');
  });
  window.addEventListener('unhandledrejection', (e) => {
    const msg = e && e.reason ? (e.reason.message || String(e.reason)) : 'Unhandled rejection';
    recordClientError('unhandledrejection', msg);
  });

  fetch('/api/ping', { method: 'POST' }).catch(() => {});
  setInterval(() => {
    fetch('/api/ping', { method: 'POST' }).catch(() => {});
  }, 3000);
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') {
      fetch('/api/ping', { method: 'POST' }).catch(() => {});
    }
  });
  window.addEventListener('pagehide', () => {
    if (navigator.sendBeacon) navigator.sendBeacon('/api/window-closing');
  });

  bindEvents();
  applyStaticI18n();
  detectBrowserFingerprint();
  if (!localStorage.getItem('geoguard_lang')) {
    const welcomeModal = document.getElementById('welcomeLangModal');
    if (welcomeModal) welcomeModal.classList.remove('hidden');
  }
  try {
    const meta = await api('/api/meta');
    if (meta.version) {
      const verEl = document.getElementById('aboutVersionTag');
      if (verEl) verEl.textContent = `v${meta.version}`;
    }
    state.categories = meta.categories;
    state.sources = meta.sources;
    state.splitDefs = meta.splitServices || [];
    renderSources();
    renderSplitTable();
    renderIdlePlaceholders();
    handleCheckUpdate(true);
  } catch (err) {
    showToast(`Failed to load metadata: ${err.message}`, 'error');
  }
}

window.onGeoGuardLangChange = () => {
  detectBrowserFingerprint();
  renderSources();
  renderSplitTable();
  if (state.lastServicesRes) {
    renderServicesResults();
  }
  if (state.aiHygiene) {
    renderAiHygiene();
  }
  if (state.aiSecrets) {
    renderAiSecrets();
  }
  if (state.aiL7Proxy) {
    renderAiL7Proxy();
  }
  renderAiProfiles();
  renderBrowserLangConflict();
  if (state.activeBannerKey) {
    const label = document.getElementById('scanProgressText');
    if (label) label.textContent = t(state.activeBannerKey);
  }
  refreshServiceTips();
  if (state.scan) {
    renderAll();
  } else {
    renderIdlePlaceholders();
  }
};

function setScanBanner(active, text = '', i18nKey = '') {
  state.activeBannerKey = active ? i18nKey : '';
  const topBar = document.getElementById('topProgressBar');
  const banner = document.getElementById('scanProgressBanner');
  const label = document.getElementById('scanProgressText');
  if (topBar) topBar.classList.toggle('hidden', !active);
  if (banner) banner.classList.toggle('hidden', !active || !text);
  if (label && text) label.textContent = text;
}

let activeWinScanPromise = null;
let activeScanAllPromise = null;

async function runFullScan(fromScanAll = false) {
  // Reuse in-flight Windows scan instead of firing two parallel PowerShell scans that contend/timeout
  if (activeWinScanPromise) {
    return activeWinScanPromise;
  }
  const btn = document.getElementById('btnRescan');
  btn.disabled = true;
  btn.classList.add('is-loading');
  btn.textContent = t('btnScanWinBusy');
  if (!fromScanAll && !activeScanAllPromise) setScanBanner(true, t('scanningWinBanner'), 'scanningWinBanner');

  activeWinScanPromise = (async () => {
    try {
      const [scan, aiAudit, browsersRes, netDeep] = await Promise.all([
        api('/api/scan'),
        api('/api/ai-audit').catch(() => null),
        api('/api/browsers').catch(() => null),
        api('/api/network-deep').catch(() => null)
      ]);
      state.scan = scan;
      if (aiAudit && (aiAudit.envFingerprint || Array.isArray(aiAudit.aiApps))) {
        state.aiAudit = aiAudit;
      } else if (!state.aiAudit) {
        state.aiAudit = { aiApps: [], locationHistory: [] };
      }
      if (browsersRes && Array.isArray(browsersRes.browsers)) {
        state.browsers = browsersRes.browsers;
      }
      if (netDeep) {
        state.networkDeep = netDeep;
      }
      renderAll();
    } catch (err) {
      showToast(err.message, 'error');
    } finally {
      activeWinScanPromise = null;
      btn.classList.remove('is-loading');
      btn.textContent = t('btnScanWin');
      if (!activeScanAllPromise) {
        btn.disabled = false;
        setScanBanner(false);
      }
    }
  })();
  return activeWinScanPromise;
}

async function runScanEverything() {
  if (activeScanAllPromise) return activeScanAllPromise;
  const btnAll = document.getElementById('btnScanEverything');
  const btnWin = document.getElementById('btnRescan');
  btnAll.disabled = true;
  btnAll.classList.add('is-loading');
  btnAll.textContent = t('btnScanAllBusy');
  if (btnWin) btnWin.disabled = true;
  setScanBanner(true, t('scanningAllBanner'), 'scanningAllBanner');

  activeScanAllPromise = (async () => {
    try {
      await runFullScan(true);
      await Promise.all([
        handleServicesCheck(),
        handleScanAiHygiene(true)
      ]);
    } finally {
      activeScanAllPromise = null;
      btnAll.disabled = false;
      btnAll.classList.remove('is-loading');
      btnAll.textContent = t('btnScanAll');
      if (btnWin) btnWin.disabled = false;
      setScanBanner(false);
    }
  })();
  return activeScanAllPromise;
}

function renderAll() {
  if (!state.scan) return;
  renderAdminState();
  renderDashboard();
  renderTabCounters();
  renderSystemSubTabs();
  renderAiAndHistory();
  renderInstalledBrowsers();
  renderNetworkDiagnostics();
  renderRuleLists();
  if (typeof refreshServiceTips === 'function') refreshServiceTips();
}

function renderAdminState() {
  const warn = document.getElementById('adminWarning');
  const btnRestore = document.getElementById('btnRestore');

  if (state.scan.isAdmin) {
    warn.classList.add('hidden');
  } else {
    warn.classList.remove('hidden');
  }

  if (state.scan.hasBackup) {
    btnRestore.classList.remove('hidden');
    btnRestore.textContent = `${t('btnRestore')} (${state.scan.backedUpRulesCount})`;
  } else {
    btnRestore.classList.add('hidden');
  }
}

function isRuleApplicable(rule) {
  if (rule.applicable === false) return false;
  if (rule.browserKey && Array.isArray(state.browsers) && state.browsers.length > 0) {
    const br = state.browsers.find((b) => b.key === rule.browserKey);
    if (br && !br.installed) return false;
  }
  return true;
}

function renderDashboard() {
  const rules = (state.scan.rules || []).filter(isRuleApplicable);
  let totalWeight = 0;
  let protectedWeight = 0;
  for (const r of rules) {
    const w = r.riskWeight || 1;
    totalWeight += w;
    if (r.status === 'protected') protectedWeight += w;
    else if (r.status === 'partial') protectedWeight += w * 0.5;
  }
  const protectionScore = totalWeight > 0 ? Math.round((protectedWeight / totalWeight) * 100) : state.scan.protectionScore;

  const ring = document.getElementById('scoreRing');
  const circumference = 2 * Math.PI * 52;
  const offset = circumference - (protectionScore / 100) * circumference;

  ring.style.strokeDashoffset = offset;
  ring.style.stroke = protectionScore >= 80 ? '#10b981' : (protectionScore >= 50 ? '#eab308' : '#ef4444');
  document.getElementById('scoreValue').textContent = `${protectionScore}%`;

  const titleEl = document.getElementById('scoreTitle');
  const descEl = document.getElementById('scoreDesc');
  if (protectionScore >= 85) {
    titleEl.textContent = t('scoreHighTitle');
    descEl.textContent = t('scoreHighDesc');
  } else if (protectionScore >= 50) {
    titleEl.textContent = t('scoreMidTitle');
    descEl.textContent = t('scoreMidDesc');
  } else {
    titleEl.textContent = t('scoreLowTitle');
    descEl.textContent = t('scoreLowDesc');
  }

  const critVuln = rules.filter((r) => r.risk === 'critical' && r.status !== 'protected').length;
  const highVuln = rules.filter((r) => r.risk === 'high' && r.status !== 'protected').length;
  const medLowVuln = rules.filter((r) => (r.risk === 'medium' || r.risk === 'low') && r.status !== 'protected').length;
  const protCount = rules.filter((r) => r.status === 'protected').length;

  document.getElementById('statCritical').textContent = critVuln;
  document.getElementById('statHigh').textContent = highVuln;
  document.getElementById('statMedium').textContent = medLowVuln;
  document.getElementById('statProtected').textContent = protCount;
  document.getElementById('statTotal').textContent = t('statOfTotal', { n: rules.length });
}

function renderTabCounters() {
  if (!state.scan) return;
  const rules = (state.scan.rules || []).filter(isRuleApplicable);
  const counts = {
    system: rules.filter((r) => r.tab === 'system' && r.status !== 'protected').length + (state.systemEnvWarnCount || 0),
    browsers: rules.filter((r) => r.tab === 'browsers' && r.status !== 'protected').length + (state.browserWarnCount || 0),
    network: rules.filter((r) => r.tab === 'network' && r.status !== 'protected').length
  };

  document.getElementById('countSystem').textContent = counts.system > 0 ? t('vulnShort', { n: counts.system }) : '✓';
  document.getElementById('countBrowsers').textContent = counts.browsers > 0 ? t('vulnShort', { n: counts.browsers }) : '✓';
  document.getElementById('countNetwork').textContent = counts.network > 0 ? t('vulnShort', { n: counts.network }) : '✓';

  ['system', 'browsers', 'network'].forEach((tab) => {
    const btn = document.querySelector(`.main-tab[data-tab="${tab}"]`);
    if (!btn) return;
    btn.classList.toggle('has-vuln', counts[tab] > 0);
    btn.classList.toggle('all-safe', counts[tab] === 0);
  });
}

function renderSystemSubTabs() {
  const container = document.getElementById('systemSubTabs');
  const sysCats = state.categories.filter((c) => c.tab === 'system');
  const sysRules = state.scan.rules.filter((r) => r.tab === 'system' && isRuleApplicable(r));

  container.innerHTML = [
    `<button class="tab-btn ${state.activeSystemSubCat === 'all' ? 'active' : ''}" data-subcat="all">
      ${escapeHtml(t('allSystemSub'))} <span class="tab-count">${sysRules.length}</span>
    </button>`,
    ...sysCats.map((cat) => {
      const vuln = sysRules.filter((r) => r.category === cat.id && r.status !== 'protected').length;
      return `<button class="tab-btn ${state.activeSystemSubCat === cat.id ? 'active' : ''}" data-subcat="${cat.id}">
        ${cat.icon} ${escapeHtml(tCat(cat))} <span class="tab-count">${vuln > 0 ? t('vulnShort', { n: vuln }) : '✓'}</span>
      </button>`;
    })
  ].join('');
}

function renderAiAndHistory() {
  const aiEl = document.getElementById('aiAppsList');
  const histEl = document.getElementById('locationHistoryList');

  // OS Environment Side-Channel Fingerprint
  const fp = (state.aiAudit && state.aiAudit.envFingerprint) || {};
  const setCardFix = (el, fixText, copyText = '', syncCc = '') => {
    const card = el ? el.closest('.diag-item') : null;
    if (!card) return;
    if (fixText) card.setAttribute('data-fix', fixText);
    else card.removeAttribute('data-fix');
    if (copyText) card.setAttribute('data-copy', copyText);
    else card.removeAttribute('data-copy');
    if (syncCc) card.setAttribute('data-sync-region', syncCc);
    else card.removeAttribute('data-sync-region');
  };

  const localeEl = document.getElementById('envLocale');
  const localeStr = fp.localeName || '—';
  localeEl.textContent = localeStr;
  const localeCard = localeEl.closest('.diag-item');
  const localeHint = localeCard ? localeCard.querySelector('.diag-hint') : null;
  const localeCc = (localeStr.split('-')[1] || '').toUpperCase();

  const getRestrictedAiPlatforms = (code) => {
    const out = [];
    if (!code) return out;
    if (['RU','BY','CN','HK','MO','IR','KP','SY','CU','VE','AF','CF','CD','ER','ET','LY','ML','MM','NI','SO','SS','SD','YE'].includes(code)) out.push('Claude');
    if (['RU','BY','CN','HK','MO','IR','KP','SY','CU','VE','AF','CF','CD','ER','ET','LY','SD','SS','YE'].includes(code)) out.push('ChatGPT');
    if (['RU','BY','CN','HK','MO','IR','KP','SY','CU'].includes(code)) out.push('Gemini');
    return out;
  };

  const localeRestricted = getRestrictedAiPlatforms(localeCc);
  if (localeRestricted.length > 0) {
    localeEl.style.color = '#facc15';
    if (localeCard) {
      localeCard.style.borderColor = 'rgba(234, 179, 8, 0.55)';
      localeCard.style.background = 'rgba(234, 179, 8, 0.08)';
    }
    if (localeHint) {
      localeHint.textContent = t('localeRestrictedWarn', { list: localeRestricted.join(', ') });
      localeHint.style.color = '#fde047';
    }
    setCardFix(localeEl, t('fixLocaleTip'));
  } else {
    localeEl.style.color = '';
    if (localeCard) {
      localeCard.style.borderColor = '';
      localeCard.style.background = '';
    }
    if (localeHint) {
      localeHint.textContent = t('envLocaleHint');
      localeHint.style.color = '';
    }
    setCardFix(localeEl, '');
  }

  const COUNTRY_CURRENCIES = {
    NL: ['€', 'EUR'], DE: ['€', 'EUR'], FR: ['€', 'EUR'], ES: ['€', 'EUR'], IT: ['€', 'EUR'],
    BE: ['€', 'EUR'], AT: ['€', 'EUR'], FI: ['€', 'EUR'], IE: ['€', 'EUR'], PT: ['€', 'EUR'],
    GR: ['€', 'EUR'], EE: ['€', 'EUR'], LV: ['€', 'EUR'], LT: ['€', 'EUR'], SK: ['€', 'EUR'],
    SI: ['€', 'EUR'], LU: ['€', 'EUR'], MT: ['€', 'EUR'], CY: ['€', 'EUR'], HR: ['€', 'EUR'],
    US: ['$', 'USD'], GB: ['£', 'GBP'], CA: ['$', 'CA$', 'CAD'], AU: ['$', 'A$', 'AUD'],
    CH: ['CHF', 'Fr.', 'Fr'], PL: ['zł', 'PLN'], CZ: ['Kč', 'CZK'], SE: ['kr', 'SEK'],
    NO: ['kr', 'NOK'], DK: ['kr', 'DKK'], TR: ['₺', 'TL', 'TRY'], UA: ['₴', 'UAH'],
    KZ: ['₸', 'KZT'], JP: ['¥', '￥', 'JPY'], KR: ['₩', 'KRW'], IN: ['₹', 'INR'],
    SG: ['$', 'S$', 'SGD'], HK: ['$', 'HK$', 'HKD'], TW: ['NT$', '$', 'TWD'],
    BR: ['R$', 'BRL'], IL: ['₪', 'ILS'], AE: ['د.إ', 'AED'],
    RU: ['₽', 'руб', 'RUB'], BY: ['Br', 'BYN'], CN: ['¥', '￥', 'CNY', 'RMB']
  };
  const RESTRICTED_CURRENCIES = ['₽', 'руб', 'RUB', 'Br', 'BYN', '﷼', 'IRR', 'SYP', 'KPW', 'CUP', 'Bs', 'VES', '؋', 'AFN', 'CNY', 'RMB'];

  const applyRegionHighlight = (el, code, restricted, extraWarns, fixTip, copyPath = '', syncCc = '') => {
    const card = el ? el.closest('.diag-item') : null;
    const hint = card ? card.querySelector('.diag-hint') : null;
    const warnParts = [];
    if (restricted.length > 0) warnParts.push(t('regionRestrictedWarn', { list: restricted.join(', ') }));
    for (const w of extraWarns) if (w) warnParts.push(w);

    if (warnParts.length > 0) {
      el.style.color = '#facc15';
      if (card) {
        card.style.borderColor = 'rgba(234, 179, 8, 0.55)';
        card.style.background = 'rgba(234, 179, 8, 0.08)';
      }
      if (hint) {
        hint.textContent = `⚠️ ${warnParts.join(' • ')}`;
        hint.style.color = '#fde047';
      }
      setCardFix(el, fixTip, copyPath, syncCc);
    } else {
      el.style.color = '';
      if (card) {
        card.style.borderColor = '';
        card.style.background = '';
      }
      if (hint && code) {
        hint.textContent = t('regionSupportedOk');
        hint.style.color = '#34d399';
      }
      setCardFix(el, '', '', '');
    }
  };

  const COUNTRY_UTC_RANGES = {
    NL: [1, 2], DE: [1, 2], FR: [1, 2], ES: [1, 2], IT: [1, 2], BE: [1, 2], AT: [1, 2],
    CH: [1, 2], PL: [1, 2], CZ: [1, 2], SK: [1, 2], HU: [1, 2], SE: [1, 2], NO: [1, 2],
    DK: [1, 2], HR: [1, 2], SI: [1, 2], LU: [1, 2], MT: [1, 2], RS: [1, 2],
    GB: [0, 1], IE: [0, 1], PT: [0, 1], IS: [0, 0],
    FI: [2, 3], EE: [2, 3], LV: [2, 3], LT: [2, 3], GR: [2, 3], RO: [2, 3], BG: [2, 3],
    CY: [2, 3], UA: [2, 3], MD: [2, 3], IL: [2, 3],
    TR: [3, 3], GE: [4, 4], AM: [4, 4], AE: [4, 4], KZ: [5, 5], IN: [5.5, 5.5],
    SG: [8, 8], HK: [8, 8], TW: [8, 8], JP: [9, 9], KR: [9, 9], AU: [8, 11],
    US: [-10, -4], CA: [-8, -2.5], MX: [-8, -5], BR: [-5, -2], AR: [-3, -3],
    RU: [2, 12], BY: [3, 3], CN: [8, 8]
  };
  const RESTRICTED_TZ_RE = /(Moscow|Russian|Kaliningrad|Samara|Yekaterinburg|Omsk|Krasnoyarsk|Irkutsk|Yakutsk|Vladivostok|Magadan|Kamchatka|Minsk|Belarus|Shanghai|Chongqing|Urumqi|China Standard|Tehran|Iran|Pyongyang|North Korea|Damascus|Syria|Havana|Cuba|Caracas|Venezuela|Kabul|Afghanistan)/i;

  const cc = (fp.countryCode || '').toUpperCase();
  const curr = (fp.currency || '').trim();
  const jsTz = (() => { try { return Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (_) { return ''; } })();
  const winTzId = (state.scan && state.scan.diagnostics && state.scan.diagnostics.timeZoneId) || jsTz;
  const sysHours = -new Date().getTimezoneOffset() / 60;
  const sysUtcLabel = `UTC${sysHours >= 0 ? '+' : ''}${sysHours}`;
  const cEl = document.getElementById('envCountryCurr');
  cEl.innerHTML = `${flagHtml(cc)}${escapeHtml(fp.country || cc || '—')}${cc ? ` (${escapeHtml(cc)})` : ''} • ${escapeHtml(curr || '—')} • ${escapeHtml(sysUtcLabel)}${winTzId ? ` (${escapeHtml(winTzId)})` : ''}`;
  const countryWarns = [];
  let tzDanger = false;
  if (curr) {
    const isRestrictedCurr = RESTRICTED_CURRENCIES.some((rc) => curr.toLowerCase() === rc.toLowerCase()) || ((curr === '¥' || curr === '￥') && cc !== 'JP');
    if (isRestrictedCurr) {
      countryWarns.push(t('currRestrictedWarn', { curr }));
    }
    const expectedList = COUNTRY_CURRENCIES[cc];
    if (expectedList && !expectedList.some((e) => e.toLowerCase() === curr.toLowerCase())) {
      countryWarns.push(t('currMismatchWarn', { curr, cc, exp: expectedList[0] }));
    }
  }
  if (RESTRICTED_TZ_RE.test(winTzId) || RESTRICTED_TZ_RE.test(jsTz)) {
    tzDanger = true;
    countryWarns.push(t('tzRestrictedWarn', { tz: winTzId || jsTz }));
  }
  const tzRange = COUNTRY_UTC_RANGES[cc];
  if (tzRange && (sysHours < tzRange[0] - 0.1 || sysHours > tzRange[1] + 0.1)) {
    tzDanger = true;
    const fmtUtc = (h) => `UTC${h >= 0 ? '+' : ''}${h}`;
    const expStr = tzRange[0] === tzRange[1] ? fmtUtc(tzRange[0]) : `${fmtUtc(tzRange[0])}..${fmtUtc(tzRange[1])}`;
    countryWarns.push(t('tzCountryMismatchWarn', { winUtc: sysUtcLabel, cc, exp: expStr }));
  }
  if (state.lastExitIp && state.lastExitIp.utcOffset) {
    const m = String(state.lastExitIp.utcOffset).match(/([+-])(\d{2}):?(\d{2})/);
    if (m) {
      const ipHours = (m[1] === '-' ? -1 : 1) * (parseInt(m[2], 10) + parseInt(m[3], 10) / 60);
      if (Math.abs(ipHours - sysHours) >= 0.5) {
        tzDanger = true;
        const ipUtcLabel = `UTC${ipHours >= 0 ? '+' : ''}${ipHours}`;
        countryWarns.push(t('tzMismatchWarn', { winUtc: sysUtcLabel, ipTz: state.lastExitIp.timezone || '—', ipUtc: ipUtcLabel }));
      }
    }
  }
  const combinedCountryTip = tzDanger ? `${t('fixTzTip')}\n${t('fixCountryCurrTip')}` : t('fixCountryCurrTip');
  applyRegionHighlight(cEl, cc, getRestrictedAiPlatforms(cc), countryWarns, combinedCountryTip);
  const cCard = cEl.closest('.diag-item');
  if (cCard) {
    cCard.classList.toggle('danger-pulse', tzDanger);
    if (tzDanger) {
      cEl.style.color = '#f87171';
      cCard.setAttribute('data-tip', combinedCountryTip);
    } else {
      cCard.removeAttribute('data-tip');
    }
  }

  const drc = (fp.deviceRegionCode || '').toUpperCase();
  const drEl = document.getElementById('envDeviceRegion');
  if (drEl) {
    if (drc || fp.deviceRegionId != null) {
      const geoSuffix = fp.deviceRegionId != null ? ` • GeoID ${fp.deviceRegionId}` : '';
      drEl.innerHTML = `${flagHtml(drc)}${escapeHtml(fp.deviceRegionName || drc || '—')}${drc ? ` (${escapeHtml(drc)}${geoSuffix})` : (geoSuffix ? `(${geoSuffix.slice(3)})` : '')}`;
      const drRestricted = getRestrictedAiPlatforms(drc);
      const mismatchNote = (drc && cc && drc !== cc) ? t('regionDiffersWinCountry', { cc }) : '';
      applyRegionHighlight(
        drEl,
        drc,
        drRestricted,
        [mismatchNote],
        t('fixDeviceRegionTip'),
        'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Control Panel\\DeviceRegion',
        ''
      );
    } else {
      drEl.textContent = '—';
      applyRegionHighlight(drEl, '', [], [], '');
    }
  }
  const kbs = Array.isArray(fp.keyboards) ? fp.keyboards : [];
  document.getElementById('envKeyboards').textContent = kbs.length > 0 ? kbs.join(', ') : '—';
  const proxyEl = document.getElementById('envProxy');
  const pEnv = Array.isArray(fp.proxyEnv) ? fp.proxyEnv : [];
  const proxyCard = proxyEl.closest('.diag-item');
  const hasPac = !!(fp.winProxyAutoConfigUrl && String(fp.winProxyAutoConfigUrl).trim());
  if (fp.winProxyEnabled || hasPac || pEnv.length > 0) {
    const parts = [];
    if (hasPac) parts.push(`PAC: ${fp.winProxyAutoConfigUrl}`);
    if (fp.winProxyEnabled) parts.push(`WinINET: ${fp.winProxyServer || t('proxyOn')}`);
    if (pEnv.length > 0) parts.push(pEnv.join(', '));
    proxyEl.textContent = `${t('envProxyVisible')} ${parts.join(' | ')}`;
    proxyEl.style.color = '#facc15';
    if (proxyCard) {
      proxyCard.style.borderColor = 'rgba(234, 179, 8, 0.55)';
      proxyCard.style.background = 'rgba(234, 179, 8, 0.08)';
    }
    setCardFix(proxyEl, t('fixProxyTip'));
  } else {
    proxyEl.textContent = t('envProxyClean');
    proxyEl.style.color = '#34d399';
    if (proxyCard) {
      proxyCard.style.borderColor = '';
      proxyCard.style.background = '';
    }
    setCardFix(proxyEl, '');
  }
  const mgEl = document.getElementById('envMachineGuid');
  if (mgEl) mgEl.textContent = fp.machineGuid || '—';

  const drHasWarn = !!((drc || fp.deviceRegionId != null) && (getRestrictedAiPlatforms(drc).length > 0 || (drc && cc && drc !== cc)));
  const countryHasWarn = getRestrictedAiPlatforms(cc).length > 0 || countryWarns.length > 0 || tzDanger;
  const proxyHasWarn = !!(fp.winProxyEnabled || hasPac || pEnv.length > 0);
  state.systemEnvWarnCount = (localeRestricted.length > 0 ? 1 : 0) + (countryHasWarn ? 1 : 0) + (drHasWarn ? 1 : 0) + (proxyHasWarn ? 1 : 0);

  renderBrowserLangConflict();
  renderTabCounters();

  const secEl = document.getElementById('aiSecurityList');
  const sec = (state.aiAudit && state.aiAudit.aiSecurity) || {};
  const secRows = [];

  secRows.push(`
    <div class="mini-row" data-tip="${escapeHtml(t('secTipIoc'))}">
      <div>
        <div class="mini-row-title">${escapeHtml(t('secIocTitle'))}</div>
        <div class="mini-row-sub">${escapeHtml((sec.sysMonTaskFound || sec.sshSvcTelemetryFound) ? t('secIocBad') : t('secIocOk'))}</div>
      </div>
      <span class="pill-sm ${(sec.sysMonTaskFound || sec.sshSvcTelemetryFound) ? 'pill-running' : 'pill-vpn'}">${escapeHtml((sec.sysMonTaskFound || sec.sshSvcTelemetryFound) ? t('secThreat') : t('secClean'))}</span>
    </div>
  `);

  secRows.push(`
    <div class="mini-row" data-tip="${escapeHtml(t('secTipAllProxy'))}">
      <div>
        <div class="mini-row-title">${escapeHtml(t('secAllProxyTitle'))}</div>
        <div class="mini-row-sub">${escapeHtml(sec.allProxyWithoutHttps ? t('secAllProxyBad') : t('secAllProxyOk'))}</div>
      </div>
      <span class="pill-sm ${sec.allProxyWithoutHttps ? 'pill-running' : 'pill-vpn'}">${escapeHtml(sec.allProxyWithoutHttps ? t('secLeakRisk') : t('secOk'))}</span>
    </div>
  `);

  const authFiles = Array.isArray(sec.plaintextAuthFiles) ? sec.plaintextAuthFiles : [];
  secRows.push(`
    <div class="mini-row" data-tip="${escapeHtml(t('secTipAuthFiles'))}">
      <div>
        <div class="mini-row-title">${escapeHtml(t('secAuthTitle'))}</div>
        <div class="mini-row-sub">${escapeHtml(authFiles.length > 0 ? t('secAuthFound', { list: authFiles.join(', ') }) : t('secAuthOk'))}</div>
      </div>
      <span class="pill-sm ${authFiles.length > 0 ? 'pill-warn' : 'pill-muted'}">${escapeHtml(authFiles.length > 0 ? t('secFilesCount', { n: authFiles.length }) : t('secNone'))}</span>
    </div>
  `);

  const injSkills = Array.isArray(sec.injectedSkills) ? sec.injectedSkills : [];
  secRows.push(`
    <div class="mini-row" data-tip="${escapeHtml(t('secTipSkills'))}">
      <div>
        <div class="mini-row-title">${escapeHtml(t('secSkillsTitle'))}</div>
        <div class="mini-row-sub">${escapeHtml(injSkills.length > 0 ? t('secSkillsFound', { list: injSkills.join(', ') }) : t('secSkillsOk'))}</div>
      </div>
      <span class="pill-sm ${injSkills.length > 0 ? 'pill-warn' : 'pill-vpn'}">${escapeHtml(injSkills.length > 0 ? t('secFoundPill') : t('secClean'))}</span>
    </div>
  `);

  const expPorts = Array.isArray(sec.exposedAiPorts) ? sec.exposedAiPorts : [];
  secRows.push(`
    <div class="mini-row" data-tip="${escapeHtml(t('secTipPorts'))}">
      <div>
        <div class="mini-row-title">${escapeHtml(t('secPortsTitle'))}</div>
        <div class="mini-row-sub">${escapeHtml(expPorts.length > 0 ? t('secPortsFound', { list: expPorts.join(', ') }) : t('secPortsOk'))}</div>
      </div>
      <span class="pill-sm ${expPorts.length > 0 ? 'pill-running' : 'pill-vpn'}">${escapeHtml(expPorts.length > 0 ? t('secExposedCount', { n: expPorts.length }) : t('secClean'))}</span>
    </div>
  `);

  secEl.innerHTML = secRows.join('');

  const apps = (state.aiAudit && state.aiAudit.aiApps) || [];
  const installedApps = apps.filter((a) => a.installed || a.running);
  if (installedApps.length === 0) {
    aiEl.innerHTML = `<div class="muted small">${escapeHtml(t('aiAppsEmpty'))}</div>`;
  } else {
    aiEl.innerHTML = installedApps.map((app) => {
      const connText = app.activeConnections && app.activeConnections.length > 0
        ? t('aiAppActiveConn', { list: app.activeConnections.slice(0, 3).join(', ') })
        : (app.running ? t('aiAppRunningNoTcp') : t('aiAppInstalledIdle'));
      return `
        <div class="mini-row">
          <div>
            <div class="mini-row-title">${escapeHtml(app.name)}</div>
            <div class="mini-row-sub">${escapeHtml(connText)}</div>
          </div>
          <span class="pill-sm ${app.running ? 'pill-running' : 'pill-installed'}">
            ${escapeHtml(app.running ? t('aiAppRunningPill') : t('aiAppInstalledPill'))}
          </span>
        </div>
      `;
    }).join('');
  }

  const history = (state.aiAudit && state.aiAudit.locationHistory) || [];
  if (history.length === 0) {
    histEl.innerHTML = `<div class="muted small">${escapeHtml(t('locHistEmpty'))}</div>`;
  } else {
    const curLang = window.GeoI18n ? window.GeoI18n.getLang() : 'en';
    const locLocale = curLang === 'zh' ? 'zh-CN' : (curLang === 'en' ? 'en-US' : 'ru-RU');
    histEl.innerHTML = history.slice(0, 15).map((h) => {
      const dateStr = h.currentlyActive
        ? t('locHistActiveNow')
        : (h.lastUsedAt ? t('locHistLastUsed', { date: new Date(h.lastUsedAt).toLocaleString(locLocale) }) : t('locHistAllowedNoReq'));
      return `
        <div class="mini-row">
          <div>
            <div class="mini-row-title">${escapeHtml(h.name)}</div>
            <div class="mini-row-sub">${escapeHtml(h.type)} • ${escapeHtml(dateStr)}</div>
          </div>
          <span class="pill-sm ${h.permission === 'Allow' || h.currentlyActive ? 'pill-warn' : 'pill-muted'}">
            ${escapeHtml(h.permission)}
          </span>
        </div>
      `;
    }).join('');
  }
}

function renderInstalledBrowsers() {
  const el = document.getElementById('installedBrowsersList');
  if (!state.browsers || state.browsers.length === 0) {
    el.innerHTML = `<div class="muted small">${escapeHtml(t('browsersEmpty'))}</div>`;
    return;
  }
  el.innerHTML = state.browsers.map((b) => `
    <div class="mini-row">
      <div>
        <div class="mini-row-title">${escapeHtml(b.name)}</div>
        <div class="mini-row-sub">${b.installed ? escapeHtml(t('browserVersion', { ver: b.version || t('browserInstalledFallback') })) : escapeHtml(t('browserNotInstalled'))}</div>
      </div>
      <span class="pill-sm ${b.installed ? 'pill-installed' : 'pill-muted'}">
        ${escapeHtml(b.installed ? t('browserInstalledPill') : t('browserNoPill'))}
      </span>
    </div>
  `).join('');
}

function detectBrowserFingerprint() {
  const langs = (navigator.languages || [navigator.language]).join(', ');
  const sampleDate = new Date().toLocaleDateString();
  document.getElementById('fpLanguages').textContent = langs;
  renderBrowserLangConflict();

  const cores = navigator.hardwareConcurrency || '?';
  const mem = navigator.deviceMemory ? `${navigator.deviceMemory} ${t('fpGbRam')}` : '';
  const scr = `${screen.width}×${screen.height}`;
  document.getElementById('fpHardware').textContent = `${cores} ${t('fpThreads')}${mem ? ' • ' + mem : ''} • ${scr}`;

  try {
    const canvas = document.createElement('canvas');
    const gl = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');
    let gpuText = t('fpWebglOff');
    if (gl) {
      const ext = gl.getExtension('WEBGL_debug_renderer_info');
      gpuText = (ext ? gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER)) || t('fpHidden');
    }
    // Lightweight Canvas 2D hash
    const c2 = document.createElement('canvas');
    c2.width = 160; c2.height = 30;
    const ctx = c2.getContext('2d');
    ctx.font = '14px Arial';
    ctx.fillStyle = '#38bdf8';
    ctx.fillText('GeoGuard-FP-2026', 4, 20);
    const dataUrl = c2.toDataURL();
    let hash = 0;
    for (let i = 0; i < dataUrl.length; i++) hash = ((hash << 5) - hash + dataUrl.charCodeAt(i)) | 0;
    const hexHash = (hash >>> 0).toString(16).padStart(8, '0');
    document.getElementById('fpGpu').textContent = `${gpuText} • Canvas #${hexHash}`;
  } catch (_) {
    document.getElementById('fpGpu').textContent = t('fpHidden');
  }

  if (navigator.permissions && navigator.permissions.query) {
    navigator.permissions.query({ name: 'geolocation' }).then((p) => {
      const map = { granted: t('fpGeoGranted'), prompt: t('fpGeoPrompt'), denied: t('fpGeoDenied') };
      document.getElementById('fpGeoPerm').textContent = map[p.state] || p.state;
    }).catch(() => {
      document.getElementById('fpGeoPerm').textContent = t('fpUnavailable');
    });
  }
}

function isPrivateIp(ip) {
  return /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[0-1])\.|127\.|fe80:|fc|fd)/i.test(ip) || ip.endsWith('.local');
}

async function collectWebRtcIps() {
  const publicIps = new Set();
  const localIps = new Set();
  let pc = null;
  try {
    pc = new RTCPeerConnection({
      iceServers: [
        { urls: 'stun:stun.l.google.com:19302' },
        { urls: 'stun:stun.cloudflare.com:3478' },
        { urls: 'stun:global.stun.twilio.com:3478' }
      ]
    });
    pc.createDataChannel('geoguard');
    pc.onicecandidate = (e) => {
      if (!e.candidate) return;
      // Standard RTCIceCandidate.address or RFC 5245 field #4: "candidate:<id> <comp> <proto> <prio> <IP> <port> typ <type>"
      let addr = e.candidate.address || '';
      if (!addr && e.candidate.candidate) {
        const parts = e.candidate.candidate.trim().split(/\s+/);
        if (parts.length >= 6) addr = parts[4];
      }
      if (!addr || addr === '0.0.0.0' || addr === '::') return;
      const isValidV4 = /^\d{1,3}(\.\d{1,3}){3}$/.test(addr);
      const isValidV6 = addr.includes(':') && /^[0-9a-f:]+$/i.test(addr) && addr.split(':').length >= 3;
      const isMdns = addr.endsWith('.local');
      if (!isValidV4 && !isValidV6 && !isMdns) return;
      if (isPrivateIp(addr)) localIps.add(addr);
      else publicIps.add(addr);
    };
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    await new Promise((r) => setTimeout(r, 2000));
  } catch (_) {
    return { blocked: true, publicIps: [], localIps: [] };
  } finally {
    if (pc) { try { pc.close(); } catch (_) {} }
  }
  return { blocked: false, publicIps: Array.from(publicIps), localIps: Array.from(localIps) };
}

async function runWebRtcTest() {
  const el = document.getElementById('fpWebRtc');
  el.textContent = t('webrtcProbing');
  const res = await collectWebRtcIps();
  if (res.blocked) {
    el.textContent = t('webrtcBlockedText');
  } else if (res.publicIps.length === 0 && res.localIps.length === 0) {
    el.innerHTML = `<span class="ok-text">${escapeHtml(t('webrtcCleanText'))}</span>`;
  } else if (res.publicIps.length > 0) {
    el.innerHTML = `<span class="warn-text">${escapeHtml(t('webrtcPublicIpText', { ips: res.publicIps.join(', ') }))}${res.localIps.length > 0 ? ` | ${escapeHtml(t('webrtcLocalLabel'))} ${escapeHtml(res.localIps.join(', '))}` : ''}</span>`;
  } else {
    el.innerHTML = `<span style="color:#facc15">${escapeHtml(t('webrtcOnlyLocalText', { ips: res.localIps.join(', ') }))}</span>`;
  }
}

function renderNetworkDiagnostics() {
  const d = state.scan.diagnostics;
  const net = state.networkDeep;
  const curLang = window.GeoI18n ? window.GeoI18n.getLang() : 'en';
  const locLocale = curLang === 'zh' ? 'zh-CN' : (curLang === 'en' ? 'en-US' : 'ru-RU');

  document.getElementById('lastScanned').textContent = t('netUpdatedAt', { time: new Date(state.scan.scannedAt).toLocaleTimeString(locLocale) });
  const diagGeoEl = document.getElementById('diagGeo');
  if (diagGeoEl) diagGeoEl.innerHTML = `${flagHtml(d.geoName)}${escapeHtml(d.geoName || '—')} (GeoID: ${escapeHtml(d.geoNation || '—')}) • ${escapeHtml(d.timeZoneId || '—')}`;
  const diagOsEl = document.getElementById('diagOs');
  if (diagOsEl) diagOsEl.textContent = `${d.osCaption || 'Windows'} (${t('netOsBuild', { build: d.osBuild || '—' })})`;

  // Cache
  const cache = d.lfsvcCache || { fileCount: 0, totalBytes: 0 };
  document.getElementById('diagCache').textContent =
    cache.fileCount > 0 ? t('netCacheFiles', { n: cache.fileCount, kb: (cache.totalBytes / 1024).toFixed(1) }) : t('netCacheEmpty');
  document.getElementById('btnClearCache').classList.toggle('hidden', cache.fileCount === 0);

  if (!net) return;

  // Wi-Fi BSSID
  const bssidEl = document.getElementById('diagBssid');
  if (net.nearbyBssids > 0) {
    bssidEl.textContent = t('netBssidFound', { n: net.nearbyBssids });
    bssidEl.style.color = '#f87171';
  } else {
    bssidEl.textContent = t('netBssidClean');
    bssidEl.style.color = '#34d399';
  }

  // Bluetooth
  const btEl = document.getElementById('diagBluetooth');
  const activeBt = (net.bluetooth || []).filter((b) => b.status === 'OK');
  if (activeBt.length > 0) {
    btEl.textContent = t('netBtActive', { list: activeBt.map((b) => b.name).join(', ') });
    btEl.style.color = '#facc15';
  } else {
    btEl.textContent = t('netBtOff');
    btEl.style.color = '#34d399';
  }

  // Adapters & DNS
  const adEl = document.getElementById('diagAdapters');
  if (!net.adapters || net.adapters.length === 0) {
    adEl.innerHTML = `<div class="muted small">${escapeHtml(t('netAdaptersEmpty'))}</div>`;
  } else {
    adEl.innerHTML = net.adapters.map((a) => `
      <div class="mini-row">
        <div>
          <div class="mini-row-title">${escapeHtml(a.adapter)}</div>
          <div class="mini-row-sub">DNS: ${escapeHtml((a.servers || []).join(', ') || t('netDnsAuto'))}</div>
        </div>
        <span class="pill-sm ${a.isVpn ? 'pill-vpn' : 'pill-muted'}">${escapeHtml(a.isVpn ? '🛡️ VPN/Tun' : t('netAdapterNormal'))}</span>
      </div>
    `).join('');
  }

  // IPv6, NTP & Saved Wi-Fi SSIDs
  const extraEl = document.getElementById('diagIpv6Ntp');
  const rows = [];

  if (net.globalIpv6 && net.globalIpv6.length > 0) {
    rows.push(`
      <div class="mini-row">
        <div>
          <div class="mini-row-title warn-text">${escapeHtml(t('netIpv6Active', { n: net.globalIpv6.length }))}</div>
          <div class="mini-row-sub">${escapeHtml(net.globalIpv6.map((x) => `${x.interface}: ${x.address}`).join('; '))}</div>
        </div>
        <span class="pill-sm pill-running">${escapeHtml(t('secLeakRisk').replace('⚠️ ', ''))}</span>
      </div>
    `);
  } else {
    rows.push(`
      <div class="mini-row">
        <div>
          <div class="mini-row-title ok-text">${escapeHtml(t('netIpv6CleanTitle'))}</div>
          <div class="mini-row-sub">${escapeHtml(t('netIpv6CleanSub'))}</div>
        </div>
        <span class="pill-sm pill-vpn">${escapeHtml(t('secOk').replace('✓ ', ''))}</span>
      </div>
    `);
  }

  rows.push(`
    <div class="mini-row">
      <div>
        <div class="mini-row-title">${escapeHtml(t('netNtpTitle'))}</div>
        <div class="mini-row-sub">${escapeHtml(net.ntpServer)}</div>
      </div>
    </div>
  `);

  const profs = net.wifiProfiles || [];
  rows.push(`
    <div class="mini-row">
      <div>
        <div class="mini-row-title">${escapeHtml(t('netWifiProfilesTitle', { n: profs.length }))}</div>
        <div class="mini-row-sub">${profs.length > 0 ? escapeHtml(profs.slice(0, 8).join(', ')) : escapeHtml(t('netWifiProfilesEmpty'))}</div>
      </div>
      ${profs.length > 0 ? `<span class="pill-sm pill-warn">${escapeHtml(t('netWifiLocationHistory'))}</span>` : ''}
    </div>
  `);

  extraEl.innerHTML = rows.join('');
}

function buildRuleCardHtml(rule) {
  const isBusy = state.busyRules.has(rule.id);
  const isProtected = rule.status === 'protected';
  const isSelected = state.selectedRules.has(rule.id);
  const cardCls = `rule-card risk-${rule.risk} ${isProtected ? 'is-protected' : ''} ${isSelected ? 'selected' : ''}`;
  const loc = tRule(rule);

  const techRows = (rule.checkDetails || []).map((d) => `
    <div class="tech-row">
      <div>${escapeHtml(d.target)}</div>
      <div class="tech-vals">
        <span>${escapeHtml(t('nowLabel'))} <strong class="${d.protected ? 'ok-text' : 'warn-text'}">${escapeHtml(d.currentValue)}</strong></span>
        <span>${escapeHtml(t('expectedLabel'))} <strong>${escapeHtml(d.expectedValue)}</strong></span>
      </div>
    </div>
  `).join('');

  const sourceChips = (rule.sources || [])
    .map((s) => `<span class="source-chip">${escapeHtml(s)}</span>`)
    .join('');

  return `
    <article class="${cardCls}" data-rule-id="${rule.id}">
      <div class="rule-select-col">
        <input type="checkbox" class="rule-select" data-id="${rule.id}" ${isSelected ? 'checked' : ''} ${isBusy || state.batchBusy ? 'disabled' : ''} title="${escapeHtml(t('batchSelectOneTitle'))}" />
      </div>
      <div class="rule-body">
        <div class="rule-meta">
          <span class="risk-badge ${rule.risk}">${riskLabel(rule.risk)}</span>
          <span class="status-pill ${rule.status}">${statusLabel(rule.status)}</span>
          ${rule.requiresAdmin ? `<span class="admin-tag">${escapeHtml(t('reqAdmin'))}</span>` : `<span class="admin-tag">${escapeHtml(t('reqUser'))}</span>`}
        </div>
        <h3 class="rule-title">${escapeHtml(loc.title)}</h3>
        <p class="rule-desc">${escapeHtml(loc.description)}</p>
        <div class="side-effects">
          <strong>${escapeHtml(t('sideEffectsLabel'))}</strong> ${escapeHtml(loc.sideEffects)}
        </div>
        <details class="tech-details">
          <summary>${escapeHtml(t('techDetails', { n: rule.checkDetails.length }))}</summary>
          <div class="tech-table">${techRows}</div>
          <div class="sources-row">
            <span class="muted">${escapeHtml(t('sourcesLabel'))}</span>
            ${sourceChips}
          </div>
        </details>
      </div>

      <div class="toggle-col">
        <label class="switch">
          <input type="checkbox" class="rule-toggle" data-id="${rule.id}" ${isProtected ? 'checked' : ''} ${isBusy ? 'disabled' : ''} />
          <span class="slider"></span>
        </label>
        <span class="toggle-label ${isProtected ? 'on' : 'off'}">
          ${isBusy ? escapeHtml(t('toggleBusy')) : (isProtected ? escapeHtml(t('toggleOn')) : escapeHtml(t('toggleOff')))}
        </span>
      </div>
    </article>
  `;
}

function sortRules(list) {
  return list.slice().sort((a, b) => {
    const pA = a.status === 'protected' ? 1 : 0;
    const pB = b.status === 'protected' ? 1 : 0;
    if (pA !== pB) return pA - pB;
    return (RISK_ORDER[a.risk] ?? 9) - (RISK_ORDER[b.risk] ?? 9);
  });
}

function applyStatusFilter(list) {
  let out = list;
  if (state.activeFilter === 'vulnerable') out = out.filter((r) => r.status !== 'protected');
  else if (state.activeFilter === 'critical') out = out.filter((r) => r.risk === 'critical');
  else if (state.activeFilter === 'high') out = out.filter((r) => r.risk === 'high' && r.status !== 'protected');
  else if (state.activeFilter === 'medium_low') out = out.filter((r) => (r.risk === 'medium' || r.risk === 'low') && r.status !== 'protected');
  else if (state.activeFilter === 'protected') out = out.filter((r) => r.status === 'protected');
  return out;
}

function renderRuleLists() {
  const allRules = state.scan.rules;

  // 1. System Rules (with subcategory, search, status filter)
  let sysRules = allRules.filter((r) => r.tab === 'system' && isRuleApplicable(r));
  if (state.activeSystemSubCat !== 'all') {
    sysRules = sysRules.filter((r) => r.category === state.activeSystemSubCat);
  }
  sysRules = applyStatusFilter(sysRules);

  const q = state.searchQuery.trim().toLowerCase();
  if (q) {
    sysRules = sysRules.filter((r) => {
      const loc = tRule(r);
      return [r.title, r.description, loc.title, loc.description, r.sideEffects, ...(r.checkDetails || []).map((c) => c.target)]
        .join(' ')
        .toLowerCase()
        .includes(q);
    });
  }
  sysRules = sortRules(sysRules);
  document.getElementById('systemRulesContainer').innerHTML =
    sysRules.length > 0 ? sysRules.map(buildRuleCardHtml).join('') : `<div class="empty-state">${escapeHtml(t('emptyFilter'))}</div>`;

  // 2. Browser Rules (only for installed browsers + active filter)
  const brRules = sortRules(applyStatusFilter(allRules.filter((r) => r.tab === 'browsers' && isRuleApplicable(r))));
  document.getElementById('browserRulesContainer').innerHTML =
    brRules.length > 0 ? brRules.map(buildRuleCardHtml).join('') : `<div class="empty-state">${escapeHtml(t('emptyFilter'))}</div>`;

  // 3. Network Rules (with active filter)
  const netRules = sortRules(applyStatusFilter(allRules.filter((r) => r.tab === 'network' && isRuleApplicable(r))));
  document.getElementById('networkRulesContainer').innerHTML =
    netRules.length > 0 ? netRules.map(buildRuleCardHtml).join('') : `<div class="empty-state">${escapeHtml(t('emptyFilter'))}</div>`;

  renderBatchBar();
}

function getVisibleRuleIds() {
  if (!state.scan) return [];
  const containerMap = {
    system: 'systemRulesContainer',
    browsers: 'browserRulesContainer',
    network: 'networkRulesContainer'
  };
  const cid = containerMap[state.activeTab];
  if (!cid) return [];
  const el = document.getElementById(cid);
  if (!el) return [];
  return Array.from(el.querySelectorAll('.rule-select')).map((cb) => cb.dataset.id).filter(Boolean);
}

function renderBatchBar() {
  const bar = document.getElementById('batchActionBar');
  if (!bar) return;
  const count = state.selectedRules.size;
  if (count === 0) {
    bar.classList.add('hidden');
    return;
  }
  bar.classList.remove('hidden');
  document.getElementById('batchCountText').textContent = t('batchSelected', { n: count });
  const btnApply = document.getElementById('btnBatchApply');
  const btnRollback = document.getElementById('btnBatchRollback');
  const btnSelVis = document.getElementById('btnBatchSelectVisible');
  const btnClear = document.getElementById('btnBatchClear');

  btnApply.disabled = state.batchBusy;
  btnRollback.disabled = state.batchBusy;
  btnSelVis.disabled = state.batchBusy;
  btnClear.disabled = state.batchBusy;
  btnSelVis.title = t('batchSelectAllTitle');
  btnApply.textContent = state.batchBusy ? t('batchApplying') : `${t('batchApply')} (${count})`;
  btnRollback.textContent = `${t('batchRollback')} (${count})`;
}

function showConfirmDialog(message, title = t('confirmTitle'), okText = t('confirmOk')) {
  return new Promise((resolve) => {
    const modal = document.getElementById('confirmModal');
    const titleEl = document.getElementById('confirmModalTitle');
    const textEl = document.getElementById('confirmModalText');
    const btnOk = document.getElementById('btnConfirmOk');
    const btnCancel = document.getElementById('btnConfirmCancel');
    const btnClose = document.getElementById('btnConfirmClose');

    titleEl.textContent = title;
    textEl.textContent = message;
    btnCancel.textContent = t('confirmCancel');
    btnOk.textContent = okText;
    modal.classList.remove('hidden');

    const cleanup = (result) => {
      modal.classList.add('hidden');
      btnOk.removeEventListener('click', onOk);
      btnCancel.removeEventListener('click', onCancel);
      btnClose.removeEventListener('click', onCancel);
      modal.removeEventListener('click', onBackdrop);
      document.removeEventListener('keydown', onKey);
      resolve(result);
    };
    const onOk = () => cleanup(true);
    const onCancel = () => cleanup(false);
    const onBackdrop = (e) => { if (e.target === modal) cleanup(false); };
    const onKey = (e) => { if (e.key === 'Escape') cleanup(false); };

    btnOk.addEventListener('click', onOk);
    btnCancel.addEventListener('click', onCancel);
    btnClose.addEventListener('click', onCancel);
    modal.addEventListener('click', onBackdrop);
    document.addEventListener('keydown', onKey);
  });
}

async function handleBatchApply(protect) {
  const ids = Array.from(state.selectedRules);
  if (ids.length === 0 || state.batchBusy) return;
  if (protect && ids.includes('wlansvc_ethernet_only')) {
    const ok = await showConfirmDialog(t('wlansvcConfirm'), t('confirmTitle'), t('confirmOk'));
    if (!ok) return;
  }
  if (protect && ids.includes('ipv6_full_disable')) {
    const ok = await showConfirmDialog(t('ipv6Confirm'), t('ipv6ConfirmTitle'), t('ipv6ConfirmOk'));
    if (!ok) return;
  }

  state.batchBusy = true;
  ids.forEach((id) => state.busyRules.add(id));
  renderRuleLists();

  try {
    const res = await api('/api/batch-toggle', {
      method: 'POST',
      body: JSON.stringify({ ruleIds: ids, protect })
    });
    state.scan = res.state;
    const rb = document.getElementById('rebootBanner');
    if (rb) rb.classList.remove('hidden');

    const failedIds = new Set((res.errors || []).map((e) => e.ruleId));
    state.selectedRules.clear();
    failedIds.forEach((id) => state.selectedRules.add(id));

    if (res.errors && res.errors.length > 0) {
      showToast(t('toastBatchError', { applied: res.appliedCount, errors: res.errors.length, msg: res.errors[0].error }), 'error');
    } else {
      showToast(
        protect ? t('toastBatchProtected', { count: res.appliedCount }) : t('toastBatchRolledBack', { count: res.appliedCount }),
        'success'
      );
    }
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    state.batchBusy = false;
    ids.forEach((id) => state.busyRules.delete(id));
    renderAll();
  }
}

function renderSources() {
  document.getElementById('sourcesContainer').innerHTML = state.sources.map((src) => {
    const tr = tSource(src);
    return `
      <div class="source-card">
        <div class="source-card-head">
          ${src.url ? `<a href="${escapeHtml(src.url)}" target="_blank" rel="noopener noreferrer" style="color:var(--accent);font-weight:700;text-decoration:none;">${escapeHtml(src.name)} ↗</a>` : `<strong>${escapeHtml(src.name)}</strong>`}
          <span class="stars-badge">★ ${escapeHtml(tr.stars)}</span>
        </div>
        <p class="muted small">${escapeHtml(tr.focus)}</p>
      </div>
    `;
  }).join('');
}

function switchMainTab(tabName) {
  state.activeTab = tabName;
  document.querySelectorAll('.main-tab').forEach((b) => b.classList.toggle('active', b.dataset.tab === tabName));
  document.querySelectorAll('.tab-panel').forEach((p) => p.classList.add('hidden'));
  const target = document.getElementById(`panel-${tabName}`);
  if (target) target.classList.remove('hidden');
  if (tabName === 'ai_hygiene' && !state.aiHygiene && !state.aiHygieneBusy) {
    handleScanAiHygiene(true);
    refreshAiL7Proxy(true);
    refreshAiProfiles(true);
  }
}

async function handleToggle(ruleId, protect) {
  if (ruleId === 'wlansvc_ethernet_only' && protect) {
    const ok = await showConfirmDialog(t('wlansvcConfirm'), t('confirmTitle'), t('confirmOk'));
    if (!ok) {
      renderRuleLists();
      return;
    }
  }
  if (ruleId === 'ipv6_full_disable' && protect) {
    const ok = await showConfirmDialog(t('ipv6Confirm'), t('ipv6ConfirmTitle'), t('ipv6ConfirmOk'));
    if (!ok) {
      renderRuleLists();
      return;
    }
  }
  state.busyRules.add(ruleId);
  renderRuleLists();
  try {
    state.scan = await api('/api/toggle', {
      method: 'POST',
      body: JSON.stringify({ ruleId, protect })
    });
    const rb = document.getElementById('rebootBanner');
    if (rb) rb.classList.remove('hidden');
    const rule = state.scan.rules.find((r) => r.id === ruleId);
    const ruleTitle = rule ? tRule(rule).title : ruleId;
    showToast(
      protect ? t('toastToggleProtected', { title: ruleTitle }) : t('toastToggleRolledBack', { title: ruleTitle }),
      'success'
    );
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    state.busyRules.delete(ruleId);
    renderAll();
  }
}

function renderSplitTable() {
  const tbody = document.getElementById('splitTableBody');
  const summaryEl = document.getElementById('splitSummary');
  if (!tbody) return;

  const testedList = Object.values(state.splitResults);
  const distinctIps = new Set(testedList.filter((r) => r.reachable && r.ip).map((r) => r.ip));
  if (testedList.length === 0) {
    summaryEl.textContent = t('splitSummaryIdle');
  } else {
    summaryEl.textContent = t('splitSummaryStats', { tested: testedList.length, total: state.splitDefs.length, ips: distinctIps.size });
  }

  tbody.innerHTML = state.splitDefs.map((def) => {
    const res = state.splitResults[def.id];
    const isBusy = state.splitBusy.has(def.id);
    const tagCls = `svc-tag svc-tag-${def.tag.replace(/\s+/g, '')}`;

    let ipCell = `<span class="muted">${escapeHtml(t('notTested'))}</span>`;
    let geoCell = `<span class="muted">—</span>`;
    let latCell = `<button class="btn-recheck" data-svc-id="${def.id}" title="${escapeHtml(t('splitRetryTitle'))}">↻</button>`;

    if (isBusy) {
      ipCell = `<span style="color:var(--accent)">${escapeHtml(t('testing'))}</span>`;
    } else if (res) {
      const proxyBadge = res.viaProxy && res.viaProxy !== 'DIRECT'
        ? ` <span class="pill-sm pill-vpn" title="${escapeHtml(res.viaProxy)}">${escapeHtml(res.viaProxy.split(' ')[0])}</span>`
        : '';
      if (res.apiResult) {
        const apiLabel = res.apiResult.i18nKey
          ? t(res.apiResult.i18nKey, { code: res.apiResult.code || '—' })
          : res.apiResult.label;
        ipCell = `<span>${escapeHtml(apiLabel)}</span>${proxyBadge}`;
        geoCell = `<span class="muted">HTTP ${res.apiResult.code || '—'}</span>`;
        latCell = `<span class="muted">${res.latencyMs} ${escapeHtml(t('msUnit'))}</span> <button class="btn-recheck" data-svc-id="${def.id}" title="${escapeHtml(t('splitRetryTitle'))}">↻</button>`;
      } else if (!res.reachable) {
        ipCell = `<span class="warn-text">✕ ${escapeHtml(res.errorReason || t('splitUnreachable'))}</span>`;
        geoCell = `<span class="muted">—</span>`;
        latCell = `<button class="btn-recheck" data-svc-id="${def.id}" title="${escapeHtml(t('splitRetryTitle'))}">↻</button>`;
      } else {
        const cc = (res.geo && res.geo.countryCode) || res.loc || '';
        ipCell = `${flagHtml(cc)}<span class="ip-mono">${escapeHtml(res.ip)}</span>${proxyBadge}${res.restricted ? ` <span class="pill-sm pill-running">${escapeHtml(t('splitBlocked'))}</span>` : ''}`;
        const geoParts = res.geo
          ? [res.geo.country, res.geo.region, res.geo.city, res.geo.isp].filter(Boolean).join(', ')
          : t('splitGeoFallback', { cc: res.loc || '—', colo: res.colo || '—' });
        geoCell = `<span>${escapeHtml(geoParts)}</span>`;
        latCell = `<span class="muted">${res.latencyMs} ${escapeHtml(t('msUnit'))}</span> <button class="btn-recheck" data-svc-id="${def.id}" title="${escapeHtml(t('splitRetryTitle'))}">↻</button>`;
      }
    }

    return `
      <tr class="split-row ${isBusy ? 'testing' : ''}" data-svc-id="${def.id}" title="${escapeHtml(t('splitRowTitle', { label: def.label }))}">
        <td><strong>${escapeHtml(def.label)}</strong><span class="${tagCls}">${escapeHtml(def.tag)}</span></td>
        <td>${ipCell}</td>
        <td>${geoCell}</td>
        <td style="text-align:right; white-space:nowrap;">${latCell}</td>
      </tr>
    `;
  }).join('');
}

async function browserFetchTraceFallback(host, label) {
  const url = `https://${host}/cdn-cgi/trace`;
  const times = [];
  let map = null;
  for (let i = 0; i < 3; i++) {
    const t0 = performance.now();
    try {
      const resp = await fetch(url, { mode: 'cors', cache: 'no-store' });
      const ms = Math.round(performance.now() - t0);
      if (!resp.ok) break;
      const txt = await resp.text();
      times.push(ms);
      if (!map) {
        const parsed = {};
        for (const line of txt.split(/\r?\n/)) {
          const idx = line.indexOf('=');
          if (idx > 0) parsed[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
        }
        if (parsed.ip) map = parsed;
      }
    } catch (_) {
      break;
    }
  }
  if (!map || !map.ip) return null;
  const avgMs = Math.round(times.reduce((a, b) => a + b, 0) / times.length);
  return {
    label,
    host,
    reachable: true,
    latencyMs: avgMs,
    ip: map.ip,
    loc: (map.loc || '').toUpperCase(),
    colo: map.colo || '',
    restricted: ['RU', 'BY', 'CN', 'HK', 'MO', 'IR', 'KP', 'SY', 'CU', 'VE'].includes((map.loc || '').toUpperCase())
  };
}

async function handleSingleServiceCheck(serviceId) {
  if (!serviceId || state.splitBusy.has(serviceId)) return;
  state.splitBusy.add(serviceId);
  renderSplitTable();
  try {
    let res = await api('/api/check-service', {
      method: 'POST',
      body: JSON.stringify({ serviceId })
    });
    if (!res.reachable && res.mode === 'trace') {
      const brRes = await browserFetchTraceFallback(res.host, res.label);
      if (brRes) {
        res = { ...res, ...brRes };
      }
    }
    state.splitResults[serviceId] = res;
  } catch (err) {
    showToast(t('toastServiceErr', { id: serviceId, msg: err.message }), 'error');
  } finally {
    state.splitBusy.delete(serviceId);
    renderSplitTable();
  }
}

async function handleIpDeepCheck() {
  const btn = document.getElementById('btnIpDeepCheck');
  const box = document.getElementById('ipDeepResult');
  const inputEl = document.getElementById('ipDeepInput');
  const ipInput = inputEl.value.trim();
  btn.disabled = true;
  btn.textContent = t('btnIpDeepBusy');
  try {
    const r = await api('/api/ip-deep', {
      method: 'POST',
      body: JSON.stringify({ ip: ipInput })
    });

    if (r.ip) {
      inputEl.value = r.ip;
      inputEl.placeholder = t('ipInputPlaceholder');
    }

    let trustCls = 'good';
    let trustWord = t('trustWordGood');
    if (r.trustScore < 40) { trustCls = 'bad'; trustWord = t('trustWordBad'); }
    else if (r.trustScore < 65) { trustCls = 'warn'; trustWord = t('trustWordWarn'); }
    else if (r.trustScore < 85) { trustCls = 'mid'; trustWord = t('trustWordMid'); }

    const originHtml = r.isBroadcast
      ? `<span style="color:#facc15">${escapeHtml(t('ipBroadcast'))} ${flagHtml(r.asnCountry)}${escapeHtml(r.asnCountry)} → ${flagHtml(r.geoCountry)}${escapeHtml(r.geoCountry)}</span>`
      : `<span class="ok-text">${escapeHtml(t('ipNative'))} (${flagHtml(r.geoCountry)}${escapeHtml(r.geoCountry || '—')})</span>`;

    const ptrText = r.ptrHosts && r.ptrHosts.length > 0 ? r.ptrHosts.join(', ') : t('ptrMissing');
    const ptrHint = r.hostingHint
      ? t('ptrHostingHint')
      : t('ptrNormalHint');

    const flagMap = new Map((r.flags || []).map((f) => [f.key, f]));
    const localizedUsage = flagMap.get('tor')?.detected
      ? t('usage_tor')
      : (flagMap.get('vpn')?.detected || flagMap.get('proxy')?.detected)
        ? t('usage_vpn')
        : flagMap.get('datacenter')?.detected
          ? t('usage_datacenter')
          : flagMap.get('mobile')?.detected
            ? t('usage_mobile')
            : flagMap.get('satellite')?.detected
              ? t('usage_satellite')
              : t('usage_residential');

    const flagsHtml = (r.flags || []).map((f) => {
      const cls = f.detected
        ? (f.severity === 'bad' ? 'pill-running' : (f.severity === 'warn' ? 'pill-warn' : 'pill-installed'))
        : 'pill-muted';
      const icon = f.detected ? (f.severity === 'info' ? 'ℹ️' : '⚠️') : '✓';
      let lbl = t('flag_' + f.key);
      if (f.key === 'vpn' && r.vpnService) lbl = `VPN (${r.vpnService})`;
      return `<span class="pill-sm ${cls}">${icon} ${escapeHtml(lbl)}: ${escapeHtml(f.detected ? t('yes') : t('no'))}</span>`;
    }).join('');

    const geoRowsHtml = (r.geoSources || []).map((g) => `
      <tr>
        <td><strong>${escapeHtml(g.source)}</strong></td>
        <td>${flagHtml(g.countryCode)}${escapeHtml(g.country || g.countryCode || '—')}</td>
        <td>${escapeHtml(g.region || '—')}</td>
        <td>${escapeHtml(g.city || '—')}</td>
        <td class="ip-mono">${escapeHtml(g.coords || '—')}</td>
        <td>${escapeHtml(g.timezone === 'Регистрация RIR' ? t('geoRirReg') : (g.timezone || '—'))}</td>
      </tr>
    `).join('');

    const dnsblCatMap = {
      'Спам': 'dnsblCatSpam',
      'Репутация': 'dnsblCatRep',
      'Ботнеты': 'dnsblCatBotnet',
      'Вредоносный код': 'dnsblCatMalware',
      'Агент/Tor': 'dnsblCatTor'
    };
    const blHtml = (r.blacklists || []).map((b) => `
      <div class="dnsbl-card ${b.listed ? 'dnsbl-hit' : ''}">
        <div class="dnsbl-top">
          <strong>${escapeHtml(b.name)}</strong>
          <span class="pill-sm ${b.listed ? 'pill-running' : 'pill-vpn'}">${escapeHtml(b.listed ? t('listed') : t('clean'))}</span>
        </div>
        <div class="dnsbl-zone">${escapeHtml(b.zone)}</div>
        <div class="dnsbl-foot">
          <span class="dnsbl-cat">${escapeHtml(dnsblCatMap[b.cat] ? t(dnsblCatMap[b.cat]) : (b.cat || 'DNSBL'))}</span>
          <span class="muted small">${b.ms != null ? `${b.ms} ${escapeHtml(t('msUnit'))}` : ''}</span>
        </div>
      </div>
    `).join('');

    const portsBadges = (r.openPorts || []).map((p) => `
      <span class="pill-sm ${p.open ? 'pill-warn' : 'pill-muted'}">
        ${escapeHtml(p.open ? t('portOpen') : t('portClosed'))} ${escapeHtml(p.label)}
      </span>
    `).join('');
    const portsNote = r.tunProxyPortArtifact
      ? `<div class="muted small mt-6">${escapeHtml(t('portsTunNote'))}</div>`
      : '';
    const portsHtml = `<div class="apps-list" style="margin-top:8px;">${portsBadges}</div>${portsNote}`;

    const hb = r.humanBot || { humanPercent: 95, botPercent: 5, reasons: [] };
    const hbVerdict = hb.humanPercent >= 75
      ? t('hbVerdictHuman')
      : (hb.humanPercent >= 45 ? t('hbVerdictMixed') : t('hbVerdictBot'));
    const hbReasons = [];
    if (flagMap.get('datacenter')?.detected) hbReasons.push(t('reason_datacenter'));
    if (flagMap.get('vpn')?.detected) hbReasons.push(t('reason_vpn'));
    if (flagMap.get('proxy')?.detected) hbReasons.push(t('reason_proxy'));
    if (flagMap.get('crawler')?.detected) hbReasons.push(t('reason_crawler'));
    if (flagMap.get('tor')?.detected) hbReasons.push(t('reason_tor'));
    if (flagMap.get('abuser')?.detected) hbReasons.push(t('reason_abuser'));
    if ((r.blHits || 0) > 0) hbReasons.push(t('reason_dnsbl', { n: r.blHits, add: Math.min(30, r.blHits * 10) }));
    if (r.isBroadcast) hbReasons.push(t('reason_broadcast'));
    if (r.hostingHint) hbReasons.push(t('reason_hostingHint'));
    const humanBotHtml = `
      <div class="sub-box">
        <div class="section-head" style="margin-bottom:8px;">
          <span class="diag-title">${escapeHtml(t('hbTitle'))}</span>
          <span class="muted small">${escapeHtml(hbVerdict)}</span>
        </div>
        <div class="hb-bar">
          <div class="hb-human" style="width:${hb.humanPercent}%">${escapeHtml(t('hbHumanLabel', { n: hb.humanPercent }))}</div>
          <div class="hb-bot" style="width:${hb.botPercent}%">${escapeHtml(t('hbBotLabel', { n: hb.botPercent }))}</div>
        </div>
        <div class="muted small mt-6">
          ${hbReasons.length > 0 ? escapeHtml(t('hbReasonsPrefix', { reasons: hbReasons.join(' • ') })) : escapeHtml(t('hbCleanResidential'))}
        </div>
      </div>
    `;

    const rawRpki = String((r.bgp && r.bgp.rpkiStatus) || 'error').toLowerCase();
    const rpkiMeta = rawRpki === 'valid'
      ? { color: '#34d399', label: t('rpkiValid'), tip: t('rpkiTipValid') }
      : rawRpki.startsWith('invalid')
        ? { color: '#f87171', label: t('rpkiInvalid'), tip: t('rpkiTipInvalid') }
        : rawRpki === 'unknown'
          ? { color: '#facc15', label: t('rpkiNotFound'), tip: t('rpkiTipNotFound') }
          : { color: '#94a3b8', label: t('rpkiError'), tip: t('rpkiTipError') };

    const asnBgpHtml = `
      <div class="sub-box">
        <span class="diag-title">${escapeHtml(t('asnBgpTitle'))}</span>
        <div class="diag-grid mt-6">
          <div class="diag-item">
            <span class="diag-title">${escapeHtml(t('asnSystemOwner'))}</span>
            <strong><span class="ip-mono">${escapeHtml(r.asn.asn)}</span> • ${escapeHtml((r.bgp && r.bgp.holder) || r.asn.org || '—')}</strong>
            <span class="diag-hint">${flagHtml(r.asnCountry || r.geoCountry)}${escapeHtml(t('asnCountryLabel'))} ${escapeHtml(r.asnCountry || r.geoCountry || '—')} • ${escapeHtml(t('asnTypeLabel'))} ${escapeHtml(r.company.type || '—')}${r.company.abuserScore ? ` • Abuse: ${escapeHtml(r.company.abuserScore)}` : ''}</span>
          </div>
          <div class="diag-item">
            <span class="diag-title">${escapeHtml(t('asnPrefixTitle'))}</span>
            <strong class="ip-mono">${escapeHtml((r.bgp && r.bgp.prefix) || r.asn.route || '—')}</strong>
            <span class="diag-hint">${r.bgp && r.bgp.risPeersSeeing != null ? escapeHtml(t('asnPeersSeeing', { seeing: r.bgp.risPeersSeeing, total: r.bgp.risPeersTotal })) : escapeHtml(t('asnGlobalTable'))}</span>
          </div>
          <div class="diag-item" data-tip="${escapeHtml(rpkiMeta.tip)}">
            <span class="diag-title">${escapeHtml(t('asnRpkiTitle'))}</span>
            <strong style="color:${rpkiMeta.color}">${escapeHtml(rpkiMeta.label)}</strong>
            <span class="diag-hint">${r.bgp && r.bgp.firstSeen ? escapeHtml(t('asnFirstSeen', { date: r.bgp.firstSeen.slice(0, 10) })) : escapeHtml(t('asnRpkiHint'))}</span>
          </div>
          <div class="diag-item">
            <span class="diag-title">${escapeHtml(t('asnRirTitle'))}</span>
            <strong>${escapeHtml((r.bgp && r.bgp.rirBlock) || r.rir || '—')}</strong>
            <span class="diag-hint">${r.bgp && r.bgp.upstreams && r.bgp.upstreams.length > 0 ? escapeHtml(t('asnUpstreams', { list: r.bgp.upstreams.slice(0, 4).join(', ') })) : escapeHtml(t('asnDomain', { domain: r.asn.domain || '—' }))}</span>
          </div>
        </div>
      </div>
    `;

    const hasCoords = r.location && r.location.lat != null && r.location.lon != null;
    let mapHtml = '';
    if (hasCoords) {
      const lat = Number(r.location.lat);
      const lon = Number(r.location.lon);
      // Web Mercator projection at zoom 4 (clean regional continent/country view, zero street clutter!)
      const zoom = 4;
      const n = Math.pow(2, zoom);
      const xExact = ((lon + 180) / 360) * n;
      const latRad = (lat * Math.PI) / 180;
      const yExact = ((1 - Math.log(Math.tan(latRad) + 1 / Math.cos(latRad)) / Math.PI) / 2) * n;
      const cx = Math.floor(xExact);
      const cy = Math.floor(yExact);
      const fracX = xExact - cx;
      const fracY = yExact - cy;

      // Render a 5x3 grid of 256px CartoDB Dark Matter No-Labels tiles centered around (cx, cy)
      const tileSize = 256;
      const cols = [-2, -1, 0, 1, 2];
      const rows = [-1, 0, 1];
      const tilesHtml = rows.map((dy) => cols.map((dx) => {
        const tx = ((cx + dx) % n + n) % n;
        const ty = cy + dy;
        if (ty < 0 || ty >= n) return '';
        const leftPx = (dx + 2) * tileSize;
        const topPx = (dy + 1) * tileSize;
        return `<img class="geo-tile" src="https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Base/MapServer/tile/${zoom}/${ty}/${tx}" style="left:${leftPx}px;top:${topPx}px;" alt="" />`;
      }).join('')).join('');

      // Exact pixel offset inside the 5x3 grid to center the pin right in the middle of the viewport
      const pinGridX = (2 + fracX) * tileSize;
      const pinGridY = (1 + fracY) * tileSize;
      const placeLabel = [r.location.city, r.location.country].filter(Boolean).join(' · ') || r.geoCountry || 'IP';
      const otherCount = Math.max(0, (r.geoSources || []).length - 1);

      mapHtml = `
        <div class="sub-box">
          <span class="diag-title">${escapeHtml(t('mapTitle'))}</span>
          <div class="clean-map mt-6">
            <div class="clean-map-tiles" style="transform: translate(${(-pinGridX).toFixed(1)}px, ${(-pinGridY).toFixed(1)}px);">
              ${tilesHtml}
            </div>
            <div class="clean-map-coords">${lat.toFixed(2)}, ${lon.toFixed(2)}</div>
            <div class="clean-map-pin-wrap">
              <span class="clean-map-dot"></span>
              <span class="clean-map-label">${flagHtml(r.geoCountry)}${escapeHtml(placeLabel)}</span>
            </div>
            <div class="clean-map-legend">
              <div><span class="legend-dot red"></span>${escapeHtml(t('mapPrimaryPos'))} · ${lat.toFixed(2)}, ${lon.toFixed(2)}</div>
              ${otherCount > 0 ? `<div><span class="legend-dot blue"></span>${escapeHtml(t('mapOtherSources', { n: otherCount }))}</div>` : ''}
            </div>
          </div>
        </div>
      `;
    }

    const whoisHtml = r.rdapWhois ? `
      <div class="sub-box">
        <span class="diag-title">${escapeHtml(t('whoisTitle'))}</span>
        <div class="diag-grid mt-6">
          <div class="diag-item"><span class="diag-title">${escapeHtml(t('whoisNetName'))}</span><strong>${escapeHtml(r.rdapWhois.name)}</strong></div>
          <div class="diag-item"><span class="diag-title">${escapeHtml(t('whoisCidr'))}</span><strong class="ip-mono">${escapeHtml(r.rdapWhois.cidr)}</strong><span class="diag-hint">${escapeHtml(r.rdapWhois.startAddress)} – ${escapeHtml(r.rdapWhois.endAddress)}</span></div>
          <div class="diag-item"><span class="diag-title">${escapeHtml(t('whoisRirCountry'))}</span><strong>${flagHtml(r.rdapWhois.country)}${escapeHtml(r.rdapWhois.country || '—')}</strong><span class="diag-hint">${escapeHtml(r.rdapWhois.type)}</span></div>
          <div class="diag-item"><span class="diag-title">${escapeHtml(t('whoisAbuse'))}</span><strong>${escapeHtml(r.rdapWhois.abuseEmail)}</strong></div>
        </div>
      </div>
    ` : '';

    box.innerHTML = `
      <div class="trust-banner">
        <div class="trust-bar-wrap">
          <div class="trust-track">
            <div class="trust-marker" style="left:${r.trustScore}%"></div>
          </div>
          <div class="trust-scale">
            <span>${escapeHtml(t('trustDanger'))}</span>
            <span>25</span>
            <span>50</span>
            <span>75</span>
            <span>${escapeHtml(t('trustSafe'))}</span>
          </div>
        </div>
        <div class="trust-score-pill ${trustCls}">
          <span class="trust-score-big">${r.trustScore}</span>
          <span class="trust-score-word">${trustWord}</span>
        </div>
      </div>

      <div class="diag-grid">
        <div class="diag-item">
          <span class="diag-title">${escapeHtml(t('ipOriginCard'))}</span>
          <strong>${flagHtml(r.geoCountry)}<span class="ip-mono">${escapeHtml(r.ip)}</span></strong>
          <span class="diag-hint">${originHtml}</span>
        </div>
        <div class="diag-item">
          <span class="diag-title">${escapeHtml(t('ipGeoTzCard'))}</span>
          <strong>${flagHtml(r.geoCountry)}${escapeHtml([r.location.country, r.location.state, r.location.city].filter(Boolean).join(', ') || '—')}</strong>
          <span class="diag-hint">${escapeHtml(r.location.timezone || '—')}${r.location.lat != null ? ` • (${r.location.lat}, ${r.location.lon})` : ''}</span>
        </div>
        <div class="diag-item">
          <span class="diag-title">${escapeHtml(t('ipUsageCard'))}</span>
          <strong>${escapeHtml(localizedUsage || r.usageScenario || '—')}</strong>
          <span class="diag-hint">${escapeHtml(t('ipUsageHint'))}</span>
        </div>
        <div class="diag-item">
          <span class="diag-title">${escapeHtml(t('ipPtrCard'))}</span>
          <strong style="${r.hostingHint ? 'color:#f87171' : ''}">${escapeHtml(ptrText)}</strong>
          <span class="diag-hint">${escapeHtml(ptrHint)}</span>
        </div>
      </div>

      ${humanBotHtml}

      <div class="sub-box">
        <span class="diag-title">${escapeHtml(t('riskMatrixTitle'))}</span>
        <div class="apps-list" style="margin-top:8px;">${flagsHtml}</div>
      </div>

      ${asnBgpHtml}

      ${whoisHtml}

      <div class="sub-box">
        <div class="section-head" style="margin-bottom:8px;">
          <span class="diag-title">${escapeHtml(t('dnsblTitle', { n: (r.blacklists || []).length }))}</span>
          <span class="pill-sm ${(r.blHits || 0) > 0 ? 'pill-running' : 'pill-vpn'}">
            ${escapeHtml((r.blHits || 0) > 0 ? t('dnsblHitsPill', { hits: r.blHits, total: (r.blacklists || []).length }) : t('dnsblCleanPill', { total: (r.blacklists || []).length }))}
          </span>
        </div>
        <div class="dnsbl-grid">${blHtml || `<span class="muted small">${escapeHtml(t('dnsblIpv4Only'))}</span>`}</div>
      </div>

      <div class="sub-box">
        <span class="diag-title">${escapeHtml(t('portsTitle', { open: r.openPortCount || 0, total: (r.openPorts || []).length }))}</span>
        ${portsHtml}
      </div>

      <div class="sub-box">
        <span class="diag-title">${escapeHtml(t('geoCompTitle'))}</span>
        <div class="split-table-wrap mt-6">
          <table class="split-table">
            <thead>
              <tr><th>${escapeHtml(t('geoColSource'))}</th><th>${escapeHtml(t('geoColCountry'))}</th><th>${escapeHtml(t('geoColRegion'))}</th><th>${escapeHtml(t('geoColCity'))}</th><th>${escapeHtml(t('geoColCoords'))}</th><th>${escapeHtml(t('geoColTz'))}</th></tr>
            </thead>
            <tbody>${geoRowsHtml}</tbody>
          </table>
        </div>
      </div>

      ${mapHtml}
    `;
    box.classList.remove('hidden');
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    btn.disabled = false;
    btn.textContent = t('btnIpDeep');
  }
}

function isRuleProtectedForTip(id) {
  if (!state.scan || !Array.isArray(state.scan.rules)) return false;
  const r = state.scan.rules.find((x) => x.id === id);
  if (!r || !isRuleApplicable(r)) return true;
  return r.status === 'protected';
}

function buildServiceTip(kind) {
  if (kind === 'webrtc') {
    const browsersNeedFix = ['chrome_geo_webrtc', 'edge_geolocation_webrtc', 'brave_geo_webrtc'].some((id) => !isRuleProtectedForTip(id));
    return browsersNeedFix ? t('tipWebrtcFix') : t('tipWebrtcAlready');
  }
  if (kind === 'lang') {
    return t('tipLang');
  }
  if (kind === 'ipv6') {
    const needTeredo = !isRuleProtectedForTip('teredo_disable');
    const needIpv6 = !isRuleProtectedForTip('ipv6_full_disable');
    if (needTeredo && needIpv6) return t('tipIpv6Fix');
    if (needIpv6) return t('tipIpv6TeredoDone');
    return t('tipIpv6FullDone');
  }
  if (kind === 'split') {
    return !isRuleProtectedForTip('browsers_disable_quic') ? t('tipSplitFix') : t('tipSplitAlready');
  }
  if (kind === 'dns') {
    const missing = [];
    if (!isRuleProtectedForTip('smhnr_dns_leak')) missing.push(t('tipDnsMissingSmnr'));
    if (!isRuleProtectedForTip('windows_doh_enforce')) missing.push(t('tipDnsMissingDoh'));
    if (missing.length > 0) {
      return t('tipDnsFix', { items: missing.join(` ${t('tipJoinWord')} `) });
    }
    return t('tipDnsAlready');
  }
  if (kind === 'timezone') {
    return !isRuleProtectedForTip('auto_timezone') ? t('tipTzFix') : t('tipTzAlready');
  }
  return t('tipGeneral');
}

function refreshServiceTips() {
  document.querySelectorAll('[data-tip-kind]').forEach((el) => {
    const kind = el.getAttribute('data-tip-kind');
    if (kind) el.setAttribute('data-tip', buildServiceTip(kind));
  });
}

const COUNTRY_LANGS = {
  NL: ['nl', 'fy'], US: ['en'], GB: ['en'], CA: ['en', 'fr'], AU: ['en'], NZ: ['en'], IE: ['en', 'ga'],
  DE: ['de'], AT: ['de'], CH: ['de', 'fr', 'it'], FR: ['fr'], BE: ['nl', 'fr', 'de'],
  ES: ['es'], IT: ['it'], PT: ['pt'], BR: ['pt'], MX: ['es'], AR: ['es'],
  PL: ['pl'], CZ: ['cs'], SK: ['sk'], HU: ['hu'], RO: ['ro'], BG: ['bg'], GR: ['el'],
  SE: ['sv'], NO: ['no', 'nb'], FI: ['fi', 'sv'], DK: ['da'], IS: ['is'],
  EE: ['et'], LV: ['lv'], LT: ['lt'], UA: ['uk'], MD: ['ro'], RS: ['sr'], HR: ['hr'],
  TR: ['tr'], IL: ['he', 'ar'], AE: ['ar', 'en'], KZ: ['kk', 'ru'], GE: ['ka'], AM: ['hy'],
  JP: ['ja'], KR: ['ko'], SG: ['en', 'zh', 'ms'], TW: ['zh'], HK: ['zh', 'en'], CN: ['zh'], IN: ['en', 'hi'],
  RU: ['ru'], BY: ['be', 'ru']
};

function renderBrowserLangConflict(ipObj) {
  const box = document.getElementById('browserLangConflictBox');
  const fpLangEl = document.getElementById('fpLanguages');
  const fpLangRow = fpLangEl ? fpLangEl.closest('.kv-row') : null;
  if (!box) return;
  const ip = ipObj || state.lastExitIp;
  const winFp = (state.aiAudit && state.aiAudit.envFingerprint) || {};
  const fromIp = !!(ip && ip.countryCode);
  const targetCC = (fromIp ? ip.countryCode : (winFp.countryCode || '')).toUpperCase();
  const targetCountry = fromIp ? (ip.country || targetCC) : (winFp.country || targetCC);
  const expectedLangs = COUNTRY_LANGS[targetCC];
  const localLangs = Array.from(navigator.languages || [navigator.language || '']).filter(Boolean);
  const baseLangs = localLangs.map((l) => l.toLowerCase().split('-')[0]);
  let mismatch = false;
  if (expectedLangs && baseLangs.length > 0) {
    const primaryMatches = expectedLangs.includes(baseLangs[0]);
    const anyMatches = expectedLangs.some((el) => baseLangs.includes(el));
    mismatch = !primaryMatches || !anyMatches;
  }
  if (mismatch) {
    const tipText = buildServiceTip('lang');
    const title = fromIp ? t('conflictLangTitle', { cc: targetCC }) : t('conflictLangWinTitle', { cc: targetCC });
    const detail = fromIp
      ? t('conflictLangDetail', { local: localLangs.join(', '), country: targetCountry, expected: expectedLangs.join(' / ') })
      : t('conflictLangWinDetail', { local: localLangs.join(', '), country: targetCountry, expected: expectedLangs.join(' / ') });
    box.innerHTML = `<div class="conflict-box danger-pulse" data-tip-kind="lang" data-tip="${escapeHtml(tipText)}"><strong>⚠️ ${escapeHtml(title)}</strong>${escapeHtml(detail)}</div>`;
    box.classList.remove('hidden');
    if (fpLangEl) fpLangEl.style.color = '#f87171';
    if (fpLangRow) {
      fpLangRow.classList.add('danger-pulse');
      fpLangRow.setAttribute('data-tip', tipText);
    }
  } else {
    box.innerHTML = '';
    box.classList.add('hidden');
    if (fpLangEl) fpLangEl.style.color = '';
    if (fpLangRow) {
      fpLangRow.classList.remove('danger-pulse');
      fpLangRow.removeAttribute('data-tip');
    }
  }
  state.browserWarnCount = mismatch ? 1 : 0;
  renderTabCounters();
}

async function handleServicesCheck() {
  const btn = document.getElementById('btnRunServicesCheck');
  const verdictEl = document.getElementById('svcVerdictBox');
  const rootEl = document.getElementById('servicesResultsRoot');
  btn.disabled = true;
  btn.textContent = t('btnRunServicesBusy');
  state.splitDefs.forEach((d) => state.splitBusy.add(d.id));
  renderSplitTable();
  try {
    // Run Deep IP Inspector first on a quiet network so RPKI/RDAP/DNSBL never contend with 31 service probes
    await handleIpDeepCheck();
    const d = state.scan ? state.scan.diagnostics : {};
    const [res, webrtcRes] = await Promise.all([
      api('/api/services-check', {
        method: 'POST',
        body: JSON.stringify({ geoName: d.geoName || '', timeZoneId: d.timeZoneId || '' })
      }),
      collectWebRtcIps()
    ]);

    // Populate split table results (with browser-side TLS fallback for WAF-strict sites like discord.com)
    if (Array.isArray(res.splitServices)) {
      for (const item of res.splitServices) {
        if (!item.reachable && item.mode === 'trace') {
          const brRes = await browserFetchTraceFallback(item.host, item.label);
          state.splitResults[item.id] = brRes ? { ...item, ...brRes } : item;
        } else {
          state.splitResults[item.id] = item;
        }
      }
    }
    state.splitBusy.clear();
    renderSplitTable();

    state.lastServicesRes = res;
    state.lastWebRtcRes = webrtcRes;
    renderServicesResults();
  } catch (err) {
    state.splitBusy.clear();
    renderSplitTable();
    showToast(t('toastServicesCheckErr', { msg: err.message }), 'error');
  } finally {
    btn.disabled = false;
    btn.textContent = t('btnRunServices');
  }
}

function renderServicesResults() {
  const res = state.lastServicesRes;
  const webrtcRes = state.lastWebRtcRes || { blocked: false, publicIps: [], localIps: [] };
  if (!res) return;
  const verdictEl = document.getElementById('svcVerdictBox');
  const rootEl = document.getElementById('servicesResultsRoot');

  const ip = res.ipInfo || {};
  const conflicts = [...(res.conflicts || [])];
  const purity = res.purity || { level: 'unknown', label: '—', tags: [] };
  const dnsList = Array.isArray(res.liveDnsList) ? res.liveDnsList : (res.liveDns ? [res.liveDns] : []);
  const cfNodes = Array.isArray(res.cloudflareNodes) ? res.cloudflareNodes : [];
  const purityColor = purity.level === 'clean' ? '#34d399' : (purity.level === 'high_risk' ? '#f87171' : '#facc15');

    // Evaluate WebRTC UDP vs primary exit IP
    const mainIp = res.ipv4Only || ip.ip || '';
    const leakedUdpIps = (webrtcRes.publicIps || []).filter((u) => mainIp && u !== mainIp);
    if (leakedUdpIps.length > 0) {
      const webrtcAlreadyOn = !['chrome_geo_webrtc', 'edge_geolocation_webrtc', 'brave_geo_webrtc'].some((id) => !isRuleProtectedForTip(id));
      conflicts.push({
        severity: 'critical',
        i18nKey: 'webrtc',
        title: t('conflictWebrtcTitle'),
        detail: webrtcAlreadyOn
          ? t('conflictWebrtcDetailOn', { mainIp, leaked: leakedUdpIps.join(', ') })
          : t('conflictWebrtcDetailOff', { mainIp, leaked: leakedUdpIps.join(', ') })
      });
    }

    let webrtcHtml = '';
    if (webrtcRes.blocked || (webrtcRes.publicIps.length === 0 && webrtcRes.localIps.length === 0)) {
      webrtcHtml = `
        <strong class="ok-text">${escapeHtml(t('svcWebrtcCleanTitle'))}</strong>
        <span class="diag-hint">${escapeHtml(t('svcWebrtcCleanHint'))}</span>
      `;
    } else if (leakedUdpIps.length > 0) {
      webrtcHtml = `
        <strong class="warn-text">${escapeHtml(t('svcWebrtcLeakTitle'))} <span class="ip-mono">${escapeHtml(leakedUdpIps.join(', '))}</span></strong>
        <span class="diag-hint">${escapeHtml(t('svcWebrtcLeakHint', { ip: mainIp }))}</span>
      `;
    } else if (webrtcRes.publicIps.length > 0) {
      webrtcHtml = `
        <strong class="ok-text">${escapeHtml(t('svcWebrtcMatchTitle'))} ${flagHtml(ip.countryCode)}<span class="ip-mono">${escapeHtml(webrtcRes.publicIps.join(', '))}</span></strong>
        <span class="diag-hint">${escapeHtml(t('svcWebrtcMatchHint', { country: ip.country || '—' }))}</span>
      `;
    } else {
      webrtcHtml = `
        <strong style="color:#facc15">${escapeHtml(t('svcWebrtcLocalTitle'))} <span class="ip-mono">${escapeHtml(webrtcRes.localIps.join(', '))}</span></strong>
        <span class="diag-hint">${escapeHtml(t('svcWebrtcLocalHint'))}</span>
      `;
    }

    // Save exit IP for cross-tab checks (System timezone card & Browsers language banner)
    state.lastExitIp = ip;
    if (state.scan) renderAiAndHistory();
    renderBrowserLangConflict(ip);

    const detectConflictKind = (c) => {
      if (c.i18nKey === 'webrtc') return 'webrtc';
      if (c.i18nKey === 'lang') return 'lang';
      if (c.i18nKey === 'ipv6_leak') return 'ipv6';
      if (c.i18nKey === 'split_tunneling' || c.i18nKey === 'multi_ip') return 'split';
      if (c.i18nKey === 'dns_leak' || c.i18nKey === 'multi_dns') return 'dns';
      if (c.i18nKey === 'tz_leak' || c.i18nKey === 'geo_mismatch') return 'timezone';
      return 'general';
    };

    const localizeConflict = (c) => {
      if (!c.i18nKey || c.i18nKey === 'webrtc' || c.i18nKey === 'lang') {
        return { title: c.title, detail: c.detail };
      }
      const p = { ...(c.params || {}) };
      if (c.i18nKey === 'ai_antifraud' && Array.isArray(p.tagKeys)) {
        p.tags = p.tagKeys.map((k) => t('flag_' + k)).join(', ');
      }
      const titleKey = `conflict_${c.i18nKey}_title`;
      const detailKey = `conflict_${c.i18nKey}_detail`;
      return {
        title: t(titleKey, p),
        detail: t(detailKey, p)
      };
    };

    // 1. Active System Proxy / PAC banner + Verdict / Conflicts
    let proxyBannerHtml = '';
    const pInfo = res.proxyInfo;
    if (pInfo && pInfo.active) {
      if (pInfo.mode === 'pac') {
        proxyBannerHtml = pInfo.pacError
          ? `<div class="conflict-box mb-10"><strong>${escapeHtml(t('svcProxyBannerPacErr', { url: pInfo.autoConfigUrl, err: pInfo.pacError }))}</strong></div>`
          : `<div class="ok-box mb-10">${escapeHtml(t('svcProxyBannerPac', { url: pInfo.autoConfigUrl }))}</div>`;
      } else if (pInfo.mode === 'manual') {
        proxyBannerHtml = `<div class="ok-box mb-10">${escapeHtml(t('svcProxyBannerManual', { server: pInfo.proxyServer }))}</div>`;
      } else if (pInfo.mode === 'env') {
        proxyBannerHtml = `<div class="ok-box mb-10">${escapeHtml(t('svcProxyBannerEnv', { server: pInfo.envProxy }))}</div>`;
      }
    }

    verdictEl.innerHTML = proxyBannerHtml + (conflicts.length > 0
      ? conflicts.map((c) => {
          const kind = detectConflictKind(c);
          const locC = localizeConflict(c);
          return `<div class="conflict-box mb-10" data-tip-kind="${kind}" data-tip="${escapeHtml(buildServiceTip(kind))}"><strong>⚠️ ${escapeHtml(locC.title)}</strong>${escapeHtml(locC.detail)}</div>`;
        }).join('')
      : `<div class="ok-box">${escapeHtml(t('svcConflictOk'))}</div>`);
    verdictEl.classList.remove('hidden');

    const svcTabBtn = document.querySelector('.main-tab[data-tab="services"]');
    if (svcTabBtn) {
      const hasIssues = conflicts.length > 0;
      svcTabBtn.classList.toggle('has-vuln', hasIssues);
      svcTabBtn.classList.toggle('all-safe', !hasIssues);
    }

    const dnsMismatch = dnsList.some((x) => ip.countryCode && x.countryCode && x.countryCode.toUpperCase() !== ip.countryCode.toUpperCase());
    const ipv6TipAttr = res.ipv6Exit ? ` data-tip-kind="ipv6" data-tip="${escapeHtml(buildServiceTip('ipv6'))}"` : '';
    const dnsTipAttr = dnsMismatch ? ` data-tip-kind="dns" data-tip="${escapeHtml(buildServiceTip('dns'))}"` : '';
    const webrtcTipAttr = leakedUdpIps.length > 0 ? ` data-tip-kind="webrtc" data-tip="${escapeHtml(buildServiceTip('webrtc'))}"` : '';

    // 2. DNS Leak, IPv6 Exit & WebRTC UDP
    document.getElementById('svcIpGrid').innerHTML = `
      <div class="diag-item"${ipv6TipAttr}>
        <span class="diag-title">${escapeHtml(t('svcExtIpTitle'))}</span>
        <strong>${flagHtml(ip.countryCode)}<span class="ip-mono">${escapeHtml(mainIp || '—')}</span></strong>
        <span class="diag-hint">${escapeHtml(res.ipv6Exit ? t('svcIpv6Found', { ip: res.ipv6Exit }) : t('svcIpv6Clean'))}</span>
      </div>
      <div class="diag-item"${dnsTipAttr}>
        <span class="diag-title">${escapeHtml(t('svcDnsTitle'))}</span>
        <strong>${dnsList.length > 0 ? dnsList.map((x) => `${flagHtml(x.countryCode)}<span class="ip-mono">${escapeHtml(x.ip)}</span>`).join(', ') : escapeHtml(t('svcDnsUnknown'))}</strong>
        <span class="diag-hint">${escapeHtml(dnsList.length > 0 ? dnsList.map((x) => x.geo).join(' / ') : t('svcDnsFallback'))}</span>
      </div>
      <div class="diag-item"${webrtcTipAttr}>
        <span class="diag-title">${escapeHtml(t('svcWebrtcTitle'))}</span>
        ${webrtcHtml}
      </div>
    `;

    // 3. Cloudflare Nodes (with Flags!)
    document.getElementById('svcCfList').innerHTML = cfNodes.map((n) => {
      const match = n.reachable && ip.ip ? (n.ip === ip.ip ? t('svcCfMatch') : t('svcCfSplit')) : t('svcCfUnreachable');
      const cls = !n.reachable ? 'pill-muted' : (n.ip === ip.ip ? 'pill-vpn' : 'pill-warn');
      return `
        <div class="mini-row">
          <div>
            <div class="mini-row-title">${flagHtml(n.loc)}${escapeHtml(n.label)} <span class="muted small">(${escapeHtml(n.host)})</span></div>
            <div class="mini-row-sub">${escapeHtml(n.reachable ? t('svcCfSub', { ip: n.ip, loc: n.loc || '—', colo: n.colo || '—', tls: n.tls || 'TLS', http: n.http || 'HTTP', warp: n.warp || 'off' }) : t('svcCfNoReply'))}</div>
          </div>
          <span class="pill-sm ${cls}">${escapeHtml(match)}${n.reachable ? ` (${n.latencyMs} ${escapeHtml(t('msUnit'))})` : ''}</span>
        </div>
      `;
    }).join('');

    rootEl.classList.remove('hidden');
}

function renderExifResult(res) {
  const box = document.getElementById('exifResult');
  if (res.gpsFoundCount === 0) {
    box.innerHTML = `<div class="ok-box">${escapeHtml(t('exifClean', { n: res.scannedFiles, folder: res.folder }))}</div>`;
  } else {
    const listHtml = res.files.map((f) => `
      <div class="mini-row">
        <div>
          <div class="mini-row-title">${escapeHtml(f.file)}</div>
          <div class="mini-row-sub">${escapeHtml(f.path)}</div>
        </div>
        <span class="pill-sm pill-running">📍 ${f.lat}, ${f.lon}</span>
      </div>
    `).join('');
    box.innerHTML = `
      <div class="conflict-box">
        <strong>${escapeHtml(t('exifWarnTitle', { found: res.gpsFoundCount, total: res.scannedFiles }))}</strong>
        ${escapeHtml(t('exifWarnBody'))}
      </div>
      <div class="mini-list">${listHtml}</div>
    `;
  }
  box.classList.remove('hidden');
}

async function handleScanExifFiles(fileList) {
  const files = Array.from(fileList || []).slice(0, 100);
  if (files.length === 0) return;

  const btn = document.getElementById('btnScanExif');
  const browseBtn = document.getElementById('btnBrowseExif');
  btn.disabled = true;
  if (browseBtn) browseBtn.disabled = true;
  btn.textContent = t('btnScanExifBusy');

  try {
    const payload = await Promise.all(files.map(async (file) => {
      const buf = await file.slice(0, 65536).arrayBuffer();
      const bytes = new Uint8Array(buf);
      let bin = '';
      for (let i = 0; i < bytes.length; i += 8192) {
        bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 8192));
      }
      return { name: file.name, base64: btoa(bin) };
    }));

    const res = await api('/api/scan-exif-files', {
      method: 'POST',
      body: JSON.stringify({ files: payload })
    });
    renderExifResult(res);
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    btn.disabled = false;
    if (browseBtn) browseBtn.disabled = false;
    btn.textContent = t('btnScanExif');
  }
}

async function handleScanExif() {
  const btn = document.getElementById('btnScanExif');
  const folderPath = document.getElementById('exifFolderInput').value;
  btn.disabled = true;
  btn.textContent = t('btnScanExifBusy');
  try {
    const res = await api('/api/scan-exif', {
      method: 'POST',
      body: JSON.stringify({ folderPath })
    });
    renderExifResult(res);
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    btn.disabled = false;
    btn.textContent = t('btnScanExif');
  }
}

async function handlePreset(preset) {
  const labelKeys = {
    minimal: 'presetMinimalLabel',
    balanced: 'presetBalancedLabel',
    paranoid: 'presetParanoidLabel'
  };
  const presetName = t(labelKeys[preset] || 'presetBalancedLabel');
  const ok = await showConfirmDialog(
    t('presetConfirmBody', { name: presetName }),
    t('presetConfirmTitle'),
    t('presetConfirmOk')
  );
  if (!ok) return;

  setScanBanner(true, t('presetApplyingBanner'), 'presetApplyingBanner');
  try {
    const res = await api('/api/preset', { method: 'POST', body: JSON.stringify({ preset }) });
    state.scan = res.state;
    const rb = document.getElementById('rebootBanner');
    if (rb) rb.classList.remove('hidden');
    renderAll();
    if (res.errors && res.errors.length > 0) {
      showToast(t('toastPresetWarn', { count: res.errors.length, title: res.errors[0].title || res.errors[0].ruleId, err: res.errors[0].error }), 'error');
    } else {
      showToast(t('toastPresetOk'), 'success');
    }
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    setScanBanner(false);
  }
}

async function handleRestoreAll() {
  const ok = await showConfirmDialog(
    t('restoreConfirmBody'),
    t('restoreConfirmTitle'),
    t('restoreConfirmOk')
  );
  if (!ok) return;
  setScanBanner(true, t('presetApplyingBanner'), 'presetApplyingBanner');
  try {
    const res = await api('/api/restore-all', { method: 'POST' });
    state.scan = res.state;
    const rb = document.getElementById('rebootBanner');
    if (rb) rb.classList.remove('hidden');
    renderAll();
    if (res.errors && res.errors.length > 0) {
      showToast(t('toastRestoreWarn', { restored: res.restoredCount, errors: res.errors.length }), 'error');
    } else {
      showToast(t('toastRestoreOk', { restored: res.restoredCount }), 'success');
    }
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    setScanBanner(false);
  }
}

async function handleClearCache() {
  const btn = document.getElementById('btnClearCache');
  const cacheEl = document.getElementById('diagCache');
  const prevCacheText = cacheEl ? cacheEl.textContent : '';
  if (btn) {
    btn.disabled = true;
    btn.classList.add('is-loading');
    btn.textContent = t('clearingCacheBtn');
  }
  if (cacheEl) cacheEl.textContent = t('clearingCacheText');
  setScanBanner(true, '');
  try {
    state.scan = await api('/api/clear-cache', { method: 'POST' });
    renderAll();
    showToast(t('toastCacheCleared'), 'success');
  } catch (err) {
    if (cacheEl) cacheEl.textContent = prevCacheText;
    showToast(err.message, 'error');
  } finally {
    setScanBanner(false);
    if (btn) {
      btn.disabled = false;
      btn.classList.remove('is-loading');
      btn.textContent = t('btnClearCache');
    }
  }
}

async function handleExport() {
  if (!state.scan) return;
  const applicable = state.scan.rules.filter(isRuleApplicable);
  const protectedIds = applicable.filter((r) => r.status === 'protected').map((r) => r.id);
  const ids = protectedIds.length > 0
    ? protectedIds
    : applicable.filter((r) => r.preset.includes('balanced')).map((r) => r.id);

  try {
    const scriptText = await api('/api/export-ps1', { method: 'POST', body: JSON.stringify({ ruleIds: ids }) });
    const blob = new Blob([scriptText], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'GeoGuard-Anti-AI.ps1';
    a.click();
    URL.revokeObjectURL(url);
    showToast(t('toastExportedPs1', { count: ids.length }), 'success');
  } catch (err) {
    showToast(err.message, 'error');
  }
}

function applyUpdateIndicator(res) {
  const aboutBtn = document.getElementById('btnAbout');
  const statusEl = document.getElementById('updateStatus');
  if (!res) return;
  if (aboutBtn) aboutBtn.classList.toggle('btn-update-pulse', !!res.updateAvailable);
  if (statusEl) {
    if (res.updateAvailable) {
      statusEl.innerHTML = `<a class="update-link" href="${escapeHtml(res.releaseUrl)}" target="_blank" rel="noopener noreferrer">${escapeHtml(t('updateAvailable', { latest: res.latestVersion }))}</a>`;
    } else {
      statusEl.innerHTML = `<span class="ok-text">${escapeHtml(t('updateUpToDate', { ver: res.currentVersion }))}</span>`;
    }
  }
}

async function handleCheckUpdate(silent = false) {
  const btn = document.getElementById('btnCheckUpdate');
  const statusEl = document.getElementById('updateStatus');
  if (!silent && btn) {
    btn.disabled = true;
    btn.textContent = t('btnCheckUpdateBusy');
  }
  if (!silent && statusEl) statusEl.textContent = '';
  try {
    const res = await api('/api/check-update');
    applyUpdateIndicator(res);
  } catch (err) {
    if (!silent && statusEl) {
      statusEl.innerHTML = `<span class="warn-text">${escapeHtml(t('updateCheckFailed', { msg: err.message }))}</span>`;
    }
  } finally {
    if (!silent && btn) {
      btn.disabled = false;
      btn.textContent = t('btnCheckUpdate');
    }
  }
}

async function handleDownloadDebug() {
  try {
    const report = await api('/api/debug-report', {
      method: 'POST',
      body: JSON.stringify({
        clientErrors: state.debugErrors,
        lang: window.GeoI18n ? window.GeoI18n.getLang() : 'en',
        activeTab: state.activeTab,
        viewport: `${window.innerWidth}x${window.innerHeight}`,
        browsers: (state.browsers || []).map((b) => ({ key: b.key, installed: !!b.installed })),
        rules: state.scan && Array.isArray(state.scan.rules)
          ? state.scan.rules.map((r) => ({ id: r.id, applicable: r.applicable !== false, status: r.status }))
          : []
      })
    });
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `geoguard-debug-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    showToast(t('toastDebugSaved'), 'success');
  } catch (err) {
    showToast(err.message, 'error');
  }
}

function bindEvents() {
  document.getElementById('langSwitcher').addEventListener('click', (e) => {
    const btn = e.target.closest('.lang-btn');
    if (btn && btn.dataset.lang) setLang(btn.dataset.lang);
  });

  const welcomeModal = document.getElementById('welcomeLangModal');
  if (welcomeModal) {
    welcomeModal.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-pick-lang]');
      if (!btn) return;
      const lang = btn.getAttribute('data-pick-lang');
      if (lang) setLang(lang);
      welcomeModal.classList.add('hidden');
    });
  }

  const floatingTip = document.getElementById('floatingTip');
  if (floatingTip) {
    let activeTipTarget = null;
    const positionTipAtMouse = (clientX, clientY) => {
      floatingTip.classList.remove('hidden');
      const tipRect = floatingTip.getBoundingClientRect();
      let left = clientX + 14;
      if (left + tipRect.width > window.innerWidth - 12) {
        left = clientX - tipRect.width - 14;
      }
      left = Math.max(12, Math.min(left, window.innerWidth - tipRect.width - 12));

      let top = clientY + 18;
      if (top + tipRect.height > window.innerHeight - 12) {
        top = clientY - tipRect.height - 14;
      }
      top = Math.max(12, top);
      floatingTip.style.left = `${left}px`;
      floatingTip.style.top = `${top}px`;
    };
    document.addEventListener('mouseover', (e) => {
      const target = e.target.closest('[data-tip]');
      if (!target) return;
      if (activeTipTarget !== target) {
        activeTipTarget = target;
        floatingTip.textContent = target.getAttribute('data-tip') || '';
      }
      positionTipAtMouse(e.clientX, e.clientY);
    });
    document.addEventListener('mousemove', (e) => {
      if (!activeTipTarget) return;
      positionTipAtMouse(e.clientX, e.clientY);
    });
    document.addEventListener('mouseout', (e) => {
      if (!activeTipTarget) return;
      const toEl = e.relatedTarget;
      if (toEl && activeTipTarget.contains(toEl)) return;
      activeTipTarget = null;
      floatingTip.classList.add('hidden');
    });
    document.addEventListener('scroll', () => {
      if (activeTipTarget) {
        activeTipTarget = null;
        floatingTip.classList.add('hidden');
      }
    }, true);
  }
  const envGrid = document.getElementById('envFpGrid');
  if (envGrid) {
    envGrid.addEventListener('click', async (e) => {
      const card = e.target.closest('.diag-item[data-copy]');
      if (!card) return;
      const val = card.getAttribute('data-copy');
      if (!val) return;
      try {
        await navigator.clipboard.writeText(val);
        showToast(t('toastCopied', { val }), 'success');
      } catch (_) {
        showToast(val, 'info');
      }
    });
  }
  const donateBox = document.getElementById('donateBox');
  if (donateBox) {
    donateBox.addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-copy-addr]');
      if (!btn) return;
      const addr = btn.getAttribute('data-copy-addr');
      if (!addr) return;
      try {
        await navigator.clipboard.writeText(addr);
        showToast(t('toastCopied', { val: addr }), 'success');
      } catch (_) {
        showToast(addr, 'info');
      }
    });
  }
  const btnCheckUpdate = document.getElementById('btnCheckUpdate');
  if (btnCheckUpdate) btnCheckUpdate.addEventListener('click', () => handleCheckUpdate(false));
  document.getElementById('btnRescan').addEventListener('click', () => runFullScan(false));
  document.getElementById('btnScanEverything').addEventListener('click', runScanEverything);
  document.getElementById('btnRestore').addEventListener('click', handleRestoreAll);
  document.getElementById('btnExport').addEventListener('click', handleExport);
  document.getElementById('btnClearCache').addEventListener('click', handleClearCache);
  document.getElementById('btnIpDeepCheck').addEventListener('click', handleIpDeepCheck);
  document.getElementById('ipDeepInput').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') handleIpDeepCheck();
  });
  document.getElementById('btnRunServicesCheck').addEventListener('click', handleServicesCheck);
  document.getElementById('splitTableBody').addEventListener('dblclick', (e) => {
    const row = e.target.closest('.split-row');
    if (row && row.dataset.svcId) handleSingleServiceCheck(row.dataset.svcId);
  });
  document.getElementById('splitTableBody').addEventListener('click', (e) => {
    const btn = e.target.closest('.btn-recheck');
    if (btn && btn.dataset.svcId) handleSingleServiceCheck(btn.dataset.svcId);
  });
  document.getElementById('serviceSubTabs').addEventListener('click', (e) => {
    const btn = e.target.closest('.tab-btn');
    if (!btn) return;
    document.querySelectorAll('#serviceSubTabs .tab-btn').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    const target = btn.dataset.svctab;
    document.querySelectorAll('.svc-section').forEach((sec) => {
      sec.classList.toggle('hidden', target !== 'all' && sec.dataset.svcsection !== target);
    });
  });
  document.getElementById('btnScanExif').addEventListener('click', handleScanExif);
  const btnScanAiHyg = document.getElementById('btnScanAiHygiene');
  if (btnScanAiHyg) btnScanAiHyg.addEventListener('click', () => handleScanAiHygiene(false));
  const provBar = document.getElementById('aiHygieneProviderBar');
  if (provBar) {
    provBar.addEventListener('click', (e) => {
      const pill = e.target.closest('.provider-pill[data-ai-provider]');
      if (!pill || pill.disabled) return;
      switchAiHygieneProvider(pill.getAttribute('data-ai-provider'));
    });
  }
  document.querySelectorAll('[data-ai-action]').forEach((btn) => {
    btn.addEventListener('click', () => handleAiHygieneAction(btn.getAttribute('data-ai-action')));
  });
  const aiHygRoot = document.getElementById('aiHygieneRoot');
  if (aiHygRoot) {
    aiHygRoot.addEventListener('click', (e) => {
      const openBtn = e.target.closest('[data-open-browser]');
      if (openBtn) {
        handleOpenBrowserSettings(openBtn.getAttribute('data-open-browser'), openBtn.getAttribute('data-open-domain'));
        return;
      }
      const restoreBtn = e.target.closest('[data-restore-backup]');
      if (restoreBtn) {
        handleRestoreAiBackup(restoreBtn.getAttribute('data-restore-backup'));
      }
    });
  }
  const btnScanSec = document.getElementById('btnScanAiSecrets');
  if (btnScanSec) btnScanSec.addEventListener('click', handleScanAiSecrets);
  const btnRedactSec = document.getElementById('btnRedactAiSecrets');
  if (btnRedactSec) btnRedactSec.addEventListener('click', handleRedactAiSecrets);
  const btnL7Tog = document.getElementById('btnL7Toggle');
  if (btnL7Tog) btnL7Tog.addEventListener('click', handleToggleL7Proxy);
  const btnL7Wire = document.getElementById('btnL7Wire');
  if (btnL7Wire) btnL7Wire.addEventListener('click', handleToggleL7Wire);
  const btnL7Ref = document.getElementById('btnL7Refresh');
  if (btnL7Ref) btnL7Ref.addEventListener('click', () => refreshAiL7Proxy(false));
  const btnCreateProf = document.getElementById('btnCreateAiProfile');
  if (btnCreateProf) btnCreateProf.addEventListener('click', handleCreateAiProfile);
  const profInput = document.getElementById('aiProfileNameInput');
  if (profInput) {
    profInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') handleCreateAiProfile();
    });
  }
  const profRoot = document.getElementById('aiProfilesRoot');
  if (profRoot) {
    profRoot.addEventListener('click', async (e) => {
      const cpBtn = e.target.closest('[data-copy-path]');
      if (cpBtn) {
        const val = cpBtn.getAttribute('data-copy-path');
        try { await navigator.clipboard.writeText(val); showToast(t('toastCopied', { val }), 'success'); } catch (_) { showToast(val, 'info'); }
        return;
      }
      const delBtn = e.target.closest('[data-del-profile]');
      if (delBtn) {
        handleDeleteAiProfile(delBtn.getAttribute('data-del-profile'), delBtn.getAttribute('data-del-name'));
      }
    });
  }
  document.getElementById('btnBrowseExif').addEventListener('click', () => {
    const fileInput = document.getElementById('exifFileInput');
    fileInput.value = '';
    fileInput.click();
  });
  document.getElementById('exifFileInput').addEventListener('change', (e) => {
    if (e.target.files && e.target.files.length > 0) {
      handleScanExifFiles(e.target.files);
    }
  });
  const btnWebRtc = document.getElementById('btnWebRtcTest');
  if (btnWebRtc) btnWebRtc.addEventListener('click', runWebRtcTest);

  const aboutModal = document.getElementById('aboutModal');
  document.getElementById('btnAbout').addEventListener('click', () => aboutModal.classList.remove('hidden'));
  document.getElementById('btnCloseAbout').addEventListener('click', () => aboutModal.classList.add('hidden'));
  document.getElementById('btnDownloadDebug').addEventListener('click', handleDownloadDebug);
  aboutModal.addEventListener('click', (e) => {
    if (e.target === aboutModal) aboutModal.classList.add('hidden');
  });

  document.getElementById('mainNav').addEventListener('click', (e) => {
    const btn = e.target.closest('.main-tab');
    if (!btn) return;
    switchMainTab(btn.dataset.tab);
  });

  document.getElementById('systemSubTabs').addEventListener('click', (e) => {
    const btn = e.target.closest('.tab-btn');
    if (!btn) return;
    state.activeSystemSubCat = btn.dataset.subcat;
    renderSystemSubTabs();
    renderRuleLists();
  });

  const syncFilterUi = () => {
    document.querySelectorAll('#statusFilters .pill').forEach((p) => {
      p.classList.toggle('active', p.dataset.filter === state.activeFilter);
    });
    document.querySelectorAll('[data-quickfilter]').forEach((c) => {
      c.classList.toggle('active', state.activeFilter !== 'all' && c.dataset.quickfilter === state.activeFilter);
    });
  };

  document.getElementById('statusFilters').addEventListener('click', (e) => {
    const pill = e.target.closest('.pill');
    if (!pill) return;
    const next = pill.dataset.filter;
    state.activeFilter = (next !== 'all' && state.activeFilter === next) ? 'all' : next;
    syncFilterUi();
    renderRuleLists();
  });

  document.getElementById('searchInput').addEventListener('input', (e) => {
    state.searchQuery = e.target.value;
    renderRuleLists();
  });

  // Delegate toggle switches and selection checkboxes across all 3 rule containers
  ['systemRulesContainer', 'browserRulesContainer', 'networkRulesContainer'].forEach((id) => {
    document.getElementById(id).addEventListener('change', (e) => {
      const toggle = e.target.closest('.rule-toggle');
      if (toggle) {
        handleToggle(toggle.dataset.id, toggle.checked);
        return;
      }
      const sel = e.target.closest('.rule-select');
      if (sel) {
        const rid = sel.dataset.id;
        if (sel.checked) state.selectedRules.add(rid);
        else state.selectedRules.delete(rid);
        const card = sel.closest('.rule-card');
        if (card) card.classList.toggle('selected', sel.checked);
        renderBatchBar();
      }
    });
  });

  document.getElementById('btnBatchApply').addEventListener('click', () => handleBatchApply(true));
  document.getElementById('btnBatchRollback').addEventListener('click', () => handleBatchApply(false));
  document.getElementById('btnBatchClear').addEventListener('click', () => {
    state.selectedRules.clear();
    renderRuleLists();
  });
  document.getElementById('btnBatchSelectVisible').addEventListener('click', () => {
    getVisibleRuleIds().forEach((id) => state.selectedRules.add(id));
    renderRuleLists();
  });

  document.querySelectorAll('[data-preset]').forEach((btn) => {
    btn.addEventListener('click', () => handlePreset(btn.dataset.preset));
  });

  document.querySelectorAll('[data-quickfilter]').forEach((card) => {
    card.addEventListener('click', () => {
      const next = card.dataset.quickfilter;
      state.activeFilter = state.activeFilter === next ? 'all' : next;
      if (state.activeTab === 'services' || state.activeTab === 'exif' || state.activeTab === 'ai_hygiene') {
        switchMainTab('system');
      }
      if (state.activeTab === 'system') {
        state.activeSystemSubCat = 'all';
        renderSystemSubTabs();
      }
      syncFilterUi();
      renderRuleLists();
    });
  });
}

function formatBytes(bytes) {
  const b = Number(bytes) || 0;
  if (b < 1024) return `${b} B`;
  if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
  if (b < 1024 * 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(1)} MB`;
  return `${(b / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function setAiHygieneButtonsDisabled(disabled) {
  const scanBtn = document.getElementById('btnScanAiHygiene');
  if (scanBtn) {
    scanBtn.disabled = disabled;
    scanBtn.textContent = disabled ? t('btnScanAiHygieneBusy') : t('btnScanAiHygiene');
  }
  document.querySelectorAll('[data-ai-action]').forEach((b) => { b.disabled = disabled; });
}

function switchAiHygieneProvider(provider) {
  if (!provider || state.aiHygieneBusy) return;
  state.aiHygieneProvider = provider;
  document.querySelectorAll('#aiHygieneProviderBar .provider-pill').forEach((p) => {
    p.classList.toggle('active', p.getAttribute('data-ai-provider') === provider);
  });
  document.querySelectorAll('.claude-only-action').forEach((b) => {
    b.classList.toggle('hidden', provider !== 'claude');
  });
  const l7Card = document.getElementById('aiL7ProxyCard');
  if (l7Card) l7Card.classList.toggle('hidden', provider !== 'claude');
  const profCard = document.getElementById('aiProfilesCard');
  if (profCard) profCard.classList.toggle('hidden', provider !== 'claude');
  const secCard = document.getElementById('aiSecretsCard');
  if (secCard) secCard.classList.toggle('hidden', provider === 'cursor');
  const resBox = document.getElementById('aiHygieneActionResult');
  if (resBox) resBox.classList.add('hidden');
  state.aiSecrets = null;
  const secRoot = document.getElementById('aiSecretsRoot');
  if (secRoot) secRoot.innerHTML = `<div class="empty-state">${escapeHtml(t('aiSecScanIdle'))}</div>`;
  const btnRed = document.getElementById('btnRedactAiSecrets');
  if (btnRed) btnRed.disabled = true;
  handleScanAiHygiene(false);
}

async function handleScanAiHygiene(silent = false) {
  if (state.aiHygieneBusy) return;
  state.aiHygieneBusy = true;
  setAiHygieneButtonsDisabled(true);
  try {
    const provider = state.aiHygieneProvider || 'claude';
    state.aiHygiene = await api(`/api/ai-hygiene?provider=${encodeURIComponent(provider)}`);
    if (state.aiHygiene && state.aiHygiene.l7Proxy) {
      state.aiL7Proxy = state.aiHygiene.l7Proxy;
      renderAiL7Proxy();
    }
    if (state.aiHygiene && Array.isArray(state.aiHygiene.profiles)) {
      state.aiProfiles = state.aiHygiene.profiles;
      renderAiProfiles();
    }
    renderAiHygiene();
  } catch (err) {
    if (!silent) showToast(err.message, 'error');
  } finally {
    state.aiHygieneBusy = false;
    setAiHygieneButtonsDisabled(false);
  }
}

async function handleAiHygieneAction(action) {
  if (!action || state.aiHygieneBusy) return;
  const provider = state.aiHygieneProvider || 'claude';
  const baseKeyMap = {
    harden_settings: 'aiHygConfirmHarden',
    harden_strict: 'aiHygConfirmStrict',
    install_privacy_hook: 'aiHygConfirmInstallHook',
    remove_privacy_hook: 'aiHygConfirmRemoveHook',
    clean_telemetry_ids: 'aiHygConfirmTelemetry',
    clean_sessions_history: 'aiHygConfirmSessions',
    clean_cowork_vm: 'aiHygConfirmCowork',
    clean_wsl_traces: 'aiHygConfirmWsl',
    reset_msix_package: 'aiHygConfirmResetMsix',
    full_account_reset: 'aiHygConfirmFull'
  };
  const baseKey = baseKeyMap[action] || 'aiHygConfirmTelemetry';
  const providerKey = provider !== 'claude' ? `${baseKey}_${provider}` : baseKey;
  const confirmMsg = t(providerKey) !== providerKey ? t(providerKey) : t(baseKey);
  const ok = await showConfirmDialog(
    confirmMsg,
    t('aiHygConfirmTitle'),
    t('aiHygConfirmOk')
  );
  if (!ok) return;

  state.aiHygieneBusy = true;
  setAiHygieneButtonsDisabled(true);
  const resBox = document.getElementById('aiHygieneActionResult');
  try {
    const resp = await api('/api/ai-hygiene/action', {
      method: 'POST',
      body: JSON.stringify({ provider, action })
    });
    if (resp.scan) state.aiHygiene = resp.scan;
    renderAiHygiene();
    const ar = resp.actionResult || {};
    const uCount = Array.isArray(ar.updated) ? ar.updated.length : 0;
    const rCount = Array.isArray(ar.removed) ? ar.removed.length : 0;
    const sList = Array.isArray(ar.skipped) ? ar.skipped : [];
    const lines = [
      `<strong>✅ ${escapeHtml(t('aiHygActionDone', { action, u: uCount, r: rCount }))}</strong>`
    ];
    if (ar.backupDir) {
      lines.push(`<div class="small muted mt-6">${escapeHtml(t('aiHygActionBackup', { dir: ar.backupDir }))}</div>`);
    }
    if (sList.length > 0) {
      lines.push(`<div class="small warn-text mt-6">${escapeHtml(t('aiHygActionSkipped', { n: sList.length, items: sList.slice(0, 5).join(', ') }))}</div>`);
    }
    if (ar.browserCookieReminder) {
      const remKey = provider !== 'claude' ? `aiHygCookieRemind_${provider}` : 'aiHygActionCookieRemind';
      const remText = t(remKey) !== remKey ? t(remKey) : t('aiHygActionCookieRemind');
      lines.push(`<div class="small mt-6" style="color:#facc15;">⚠️ ${escapeHtml(remText)}</div>`);
    }
    if (resBox) {
      resBox.innerHTML = `<div class="ok-box">${lines.join('')}</div>`;
      resBox.classList.remove('hidden');
    }
    showToast(t('aiHygActionDone', { action, u: uCount, r: rCount }), 'success');
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    state.aiHygieneBusy = false;
    setAiHygieneButtonsDisabled(false);
  }
}

async function handleOpenBrowserSettings(browserKey, domain) {
  try {
    const res = await api('/api/ai-hygiene/open-browser-settings', {
      method: 'POST',
      body: JSON.stringify({ browserKey, domain })
    });
    showToast(`${res.browserKey}: ${res.url}`, 'info');
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function handleRestoreAiBackup(backupId) {
  if (!backupId || state.aiHygieneBusy) return;
  const ok = await showConfirmDialog(
    t('aiHygConfirmRestoreBackup', { id: backupId }),
    t('aiHygConfirmTitle'),
    t('aiHygBtnRestoreBackup')
  );
  if (!ok) return;
  state.aiHygieneBusy = true;
  setAiHygieneButtonsDisabled(true);
  try {
    const resp = await api('/api/ai-hygiene/restore-backup', {
      method: 'POST',
      body: JSON.stringify({ backupId, provider: state.aiHygieneProvider || 'claude' })
    });
    if (resp.scan) state.aiHygiene = resp.scan;
    renderAiHygiene();
    const n = (resp.restoreResult && resp.restoreResult.restored) ? resp.restoreResult.restored.length : 0;
    showToast(t('aiHygRestoredOk', { n }), 'success');
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    state.aiHygieneBusy = false;
    setAiHygieneButtonsDisabled(false);
  }
}

function renderBrowserTracesCard(browserTraces, provider = 'claude', cardNum = 6) {
  const defaultDomains = { claude: 'claude.ai', openai: 'chatgpt.com', cursor: 'cursor.com', gemini: 'gemini.google.com' };
  const list = Array.isArray(browserTraces) ? browserTraces : [];
  const dirty = list.length > 0;
  const rowsHtml = dirty
    ? list.map((b) => {
        const dom = (b.matchedDomains && b.matchedDomains[0]) || defaultDomains[provider] || 'claude.ai';
        const extras = [];
        if (b.matchedCookies && b.matchedCookies.length > 0) extras.push(b.matchedCookies.join(', '));
        else if (b.hasAntDidHint) extras.push(t('aiHygBrowserAntDid'));
        if (b.cookiesLocked) extras.push(t('aiHygBrowserCookiesLocked'));
        return `
          <div class="browser-trace-row">
            <div>
              <strong>${escapeHtml(b.browser)}</strong> <span class="muted">(${escapeHtml(b.profile)})</span>
              <div class="small muted">${escapeHtml((b.matchedDomains || []).join(', '))}${extras.length ? ' · ' + escapeHtml(extras.join(' · ')) : ''}</div>
            </div>
            <button type="button" class="btn-xs" data-open-browser="${escapeHtml(b.browserKey)}" data-open-domain="${escapeHtml(dom)}">${escapeHtml(t('aiHygBrowserOpenSettings'))}</button>
          </div>`;
      }).join('')
    : `<div class="small ok-text">✅ ${escapeHtml(t('aiHygBrowserClean'))}</div>`;

  return `
    <div class="hygiene-card ${dirty ? 'has-traces' : 'clean-card'}">
      <div class="hygiene-card-head">
        <span>${cardNum}. ${escapeHtml(t('aiHygCardBrowsers'))}</span>
        <span class="pill-sm ${dirty ? 'pill-warn' : 'pill-vpn'}">${escapeHtml(dirty ? `${list.length}` : t('aiHygClean'))}</span>
      </div>
      ${rowsHtml}
    </div>`;
}

function renderBackupsBox(backups) {
  const list = Array.isArray(backups) ? backups : [];
  if (list.length === 0) {
    return `<div class="hygiene-backups-box"><div class="small muted">${escapeHtml(t('aiHygBackupsEmpty'))}</div></div>`;
  }
  const rows = list.slice(0, 6).map((b) => `
    <div class="mini-row">
      <div>
        <strong>${escapeHtml(b.action)}</strong>
        <span class="muted small"> · ${escapeHtml(new Date(b.createdAt).toLocaleString())} · ${escapeHtml((b.files || []).join(', '))}</span>
      </div>
      ${b.restorable ? `<button type="button" class="btn-xs" data-restore-backup="${escapeHtml(b.id)}">${escapeHtml(t('aiHygBtnRestoreBackup'))}</button>` : ''}
    </div>
  `).join('');
  return `
    <div class="hygiene-backups-box">
      <div class="hygiene-card-head mb-10"><span>${escapeHtml(t('aiHygBackupsTitle'))}</span><span class="muted small">${list.length}</span></div>
      <div class="mini-list">${rows}</div>
    </div>`;
}

function renderAiHygiene() {
  const data = state.aiHygiene;
  const root = document.getElementById('aiHygieneRoot');
  if (!root || !data) return;

  const badge = document.getElementById('countAiHygiene');
  const tabBtn = document.querySelector('.main-tab[data-tab="ai_hygiene"]');
  if (badge) {
    badge.textContent = String(data.issuesCount || 0);
    badge.classList.remove('hidden');
  }
  if (tabBtn) {
    tabBtn.classList.toggle('has-vuln', (data.issuesCount || 0) > 0);
    tabBtn.classList.toggle('all-safe', (data.issuesCount || 0) === 0);
  }

  const orderWarnEl = document.getElementById('aiHygieneOrderWarn');
  if (orderWarnEl) {
    if (data.envBeforeHosts && data.envBeforeHosts.warningUnsafeOrder) {
      orderWarnEl.innerHTML = `<div class="conflict-box danger-pulse"><strong>⚠️ ${escapeHtml(t('aiHygOrderWarnTitle'))}</strong> ${escapeHtml(t('aiHygOrderWarnBody'))}</div>`;
      orderWarnEl.classList.remove('hidden');
    } else {
      orderWarnEl.innerHTML = '';
      orderWarnEl.classList.add('hidden');
    }
  }

  const kv = (label, val, cls = '') => `
    <div class="hygiene-kv">
      <span class="hygiene-kv-label">${escapeHtml(label)}</span>
      <span class="hygiene-kv-val ${cls}">${val}</span>
    </div>`;

  const fmtStat = (st) => (st && (st.files > 0 || st.exists))
    ? `${st.files} (${formatBytes(st.bytes)})`
    : `<span class="ok-text">${escapeHtml(t('aiHygClean'))}</span>`;

  const osSt = data.osState || {};
  const procsText = (osSt.runningProcesses || []).length > 0 ? osSt.runningProcesses.join(', ') : t('aiHygNone');
  const totalCats = data.totalCategories || 6;

  let hardenedLabel = t('aiHygNo');
  let hardenedOk = false;
  if (data.provider === 'claude') {
    const sa = data.settingsAudit || {};
    hardenedOk = !!sa.fullyHardened;
    hardenedLabel = hardenedOk ? t('aiHygHardenedOk') : t('aiHygHardenedPartial', { n: sa.combinedEnvCount || 0, total: sa.totalRecommendedEnv || 15 });
  } else if (data.provider === 'openai') {
    hardenedOk = Boolean(data.configAudit && data.configAudit.fullyHardened);
    hardenedLabel = hardenedOk ? t('aiHygHardenedOk') : t('aiHygNo');
  } else if (data.provider === 'cursor' || data.provider === 'gemini') {
    hardenedOk = Boolean(data.settingsAudit && data.settingsAudit.fullyHardened);
    hardenedLabel = hardenedOk ? t('aiHygHardenedOk') : t('aiHygNo');
  }

  const summaryHtml = `
    <div class="hygiene-summary-bar">
      <div class="diag-item">
        <span class="diag-title">${escapeHtml(t('aiHygStatIssues'))}</span>
        <strong style="color:${data.issuesCount > 0 ? '#facc15' : '#34d399'}">${data.issuesCount} / ${totalCats}</strong>
      </div>
      <div class="diag-item">
        <span class="diag-title">${escapeHtml(t('aiHygStatSize'))}</span>
        <strong>${escapeHtml(formatBytes(data.totalTraceBytes))}</strong>
      </div>
      <div class="diag-item">
        <span class="diag-title">${escapeHtml(t('aiHygStatProcs'))}</span>
        <strong style="color:${(osSt.runningProcesses || []).length > 0 ? '#facc15' : '#34d399'}">${escapeHtml(procsText)}</strong>
      </div>
      <div class="diag-item">
        <span class="diag-title">${escapeHtml(t('aiHygStatHardening'))}</span>
        <strong style="color:${hardenedOk ? '#34d399' : '#facc15'}">${escapeHtml(hardenedLabel)}</strong>
      </div>
    </div>
  `;

  let cardsInner = '';
  let noteHtml = `<div class="hygiene-note">ℹ️ ${escapeHtml(t('aiHygNoteHtml'))}</div>`;

  if (data.provider === 'claude') {
    const cj = data.claudeJson || {};
    const sa = data.settingsAudit || {};
    const cd = data.cliDirs || {};
    const dt = data.desktop || {};
    const secA = data.securityAudit || {};
    const wslTraces = Array.isArray(data.wslTraces) ? data.wslTraces : [];
    const ideExt = Array.isArray(data.ideExtensions) ? data.ideExtensions : [];

    // Update dynamic PreToolUse hook button & MSIX reset button
    const hookBtn = document.getElementById('btnClaudePrivacyHook');
    if (hookBtn) {
      const installed = Boolean(secA.privacyHookInstalled);
      hookBtn.setAttribute('data-ai-action', installed ? 'remove_privacy_hook' : 'install_privacy_hook');
      hookBtn.textContent = installed ? t('btnClaudePrivacyHookRemove') : t('btnClaudePrivacyHookInstall');
    }
    const msixBtn = document.getElementById('btnClaudeResetMsix');
    if (msixBtn) {
      msixBtn.classList.toggle('hidden', !dt.msixPackageName);
    }

    const idTags = (cj.foundIdentityKeys || []).length > 0
      ? `<div class="hygiene-tags">${cj.foundIdentityKeys.map((k) => `<span class="hygiene-tag${k === 'oauthAccount' || k === 'userID' || k === 'machineID' || k === 'remoteControlMachineId' ? ' danger' : ''}">${escapeHtml(k)}</span>`).join('')}</div>`
      : `<div class="hygiene-tags"><span class="hygiene-tag ok">${escapeHtml(t('aiHygClean'))}</span></div>`;

    const missingEnvTags = (sa.missingRecommendedEnv || []).length > 0
      ? `<div class="hygiene-tags">${sa.missingRecommendedEnv.map((k) => `<span class="hygiene-tag">${escapeHtml(k)}</span>`).join('')}</div>`
      : `<div class="hygiene-tags"><span class="hygiene-tag ok">${escapeHtml(t('aiHygHardenedOk'))}</span></div>`;

    const jsonDirty = (cj.foundIdentityKeys || []).length > 0 || (cj.backupFilesCount || 0) > 0 || (cj.oauthSuffixFilesCount || 0) > 0;
    const cliDirty = (cd.telemetrySpool?.files > 0) || (cd.statsigCache?.files > 0) || (cd.debugLogs?.files > 0) || (cd.projectsTranscripts?.files > 0) || (cd.historyJsonl?.exists) || (cd.fileHistory?.files > 0) || (cd.shellSnapshots?.files > 0) || (cd.pasteCache?.files > 0) || cd.credentialsJson?.exists || (cd.tempArtifacts?.files > 0) || (cd.internalBackups?.files > 0) || (cd.cacheDir?.files > 0) || (cd.ideDir?.files > 0) || (cd.nodeCliCache?.files > 0) || (cd.roamingCliCache?.files > 0);
    const desktopDirty = (dt.roaming?.files > 0) || dt.msixHasElectronData || (dt.local?.files > 0) || (dt.localData?.files > 0) || (dt.vmBundles?.files > 0) || dt.hasElectronCookies;
    const osDirty = (osSt.credManagerTargets || []).length > 0 || (osSt.nativeMessagingKeys || []).length > 0 || osSt.runAutostart || osSt.protocolHandler || wslTraces.length > 0;
    const secDirty = (secA.managedPolicyFiles?.length > 0) || (secA.managedPolicyRegKeys?.length > 0) || (secA.dangerousOtel?.length > 0) || (secA.iocAlerts?.length > 0) || (secA.pitfalls?.length > 0);

    const wslText = wslTraces.length > 0
      ? `<span class="warn-text">${escapeHtml(wslTraces.map((w) => `${w.distro}/${w.user}`).join(', '))}</span>`
      : ((osSt.wslInstalledDistros || []).length > 0
          ? `<span class="muted">${escapeHtml(osSt.wslInstalledDistros.join(', '))} (stopped)</span>`
          : `<span class="ok-text">${escapeHtml(t('aiHygNone'))}</span>`);

    const ideText = ideExt.length > 0
      ? `<span class="warn-text">${escapeHtml(ideExt.map((x) => x.ide).join(', '))}</span>`
      : `<span class="ok-text">${escapeHtml(t('aiHygNone'))}</span>`;

    const managedList = [...(secA.managedPolicyFiles || []), ...(secA.managedPolicyRegKeys || [])];

    cardsInner = `
      <div class="hygiene-card ${jsonDirty ? 'has-traces' : 'clean-card'}">
        <div class="hygiene-card-head">
          <span>${escapeHtml(t('aiHygCardJson'))}</span>
          <span class="pill-sm ${jsonDirty ? 'pill-warn' : 'pill-vpn'}">${escapeHtml(jsonDirty ? t('aiHygFound') : t('aiHygClean'))}</span>
        </div>
        ${kv(t('aiHygKvFileExists'), cj.exists ? formatBytes(cj.bytes) : `<span class="ok-text">${escapeHtml(t('aiHygNo'))}</span>`)}
        ${kv(t('aiHygKvOAuth'), cj.hasOAuthAccount ? `<span class="warn-text">${escapeHtml(t('aiHygYes'))}</span>` : `<span class="ok-text">${escapeHtml(t('aiHygNo'))}</span>`)}
        ${kv(t('aiHygKvProjects'), String(cj.projectCount || 0))}
        ${kv(t('aiHygKvBackups'), String(cj.backupFilesCount || 0))}
        ${kv(t('aiHygKvOAuthSuffix'), String(cj.oauthSuffixFilesCount || 0))}
        <div class="small muted mt-6">${escapeHtml(t('aiHygKvIdKeys'))}:</div>
        ${idTags}
      </div>

      <div class="hygiene-card ${sa.fullyHardened ? 'clean-card' : 'has-traces'}">
        <div class="hygiene-card-head">
          <span>${escapeHtml(t('aiHygCardSettings'))}</span>
          <span class="pill-sm ${sa.fullyHardened ? 'pill-vpn' : 'pill-warn'}">${escapeHtml(sa.fullyHardened ? t('aiHygHardenedOk') : `${sa.combinedEnvCount || 0}/${sa.totalRecommendedEnv || 15}`)}</span>
        </div>
        ${kv(t('aiHygKvWebFetch'), sa.skipWebFetchPreflight ? `<span class="ok-text">true</span>` : `<span class="warn-text">false / unset</span>`)}
        ${kv(t('aiHygKvAttrib'), sa.attributionClean ? `<span class="ok-text">${escapeHtml(t('aiHygYes'))}</span>` : `<span class="warn-text">${escapeHtml(t('aiHygNo'))}</span>`)}
        ${kv(t('aiHygKvCleanupDays'), sa.cleanupPeriodDays != null ? `${sa.cleanupPeriodDays}d` : 'default (30d)')}
        ${kv(t('aiHygKvStrictMode'), sa.strictModeEnabled ? `<span class="ok-text">${escapeHtml(t('aiHygYes'))}</span>` : `<span class="muted">${escapeHtml(t('aiHygNo'))}</span>`)}
        ${kv(t('aiHygKvBaseUrl'), sa.anthropicBaseUrl ? escapeHtml(sa.anthropicBaseUrl) : `<span class="muted">api.anthropic.com</span>`)}
        ${kv(t('aiHygKvEnvFlags'), `${sa.combinedEnvCount || 0} / ${sa.totalRecommendedEnv || 15}`)}
        ${missingEnvTags}
      </div>

      <div class="hygiene-card ${cliDirty ? 'has-traces' : 'clean-card'}">
        <div class="hygiene-card-head">
          <span>${escapeHtml(t('aiHygCardCli'))}</span>
          <span class="pill-sm ${cliDirty ? 'pill-warn' : 'pill-vpn'}">${escapeHtml(cliDirty ? t('aiHygFound') : t('aiHygClean'))}</span>
        </div>
        ${kv(t('aiHygKvSpool'), fmtStat(cd.telemetrySpool))}
        ${kv(t('aiHygKvInternalBackups'), fmtStat(cd.internalBackups))}
        ${kv(t('aiHygKvCacheIde'), `${(cd.cacheDir?.files || 0) + (cd.ideDir?.files || 0) + (cd.settingsLocal?.files || 0)} (${formatBytes((cd.cacheDir?.bytes || 0) + (cd.ideDir?.bytes || 0) + (cd.settingsLocal?.bytes || 0))})`)}
        ${kv(t('aiHygKvStatsig'), `${(cd.statsigCache?.files || 0) + (cd.debugLogs?.files || 0)} (${formatBytes((cd.statsigCache?.bytes || 0) + (cd.debugLogs?.bytes || 0))})`)}
        ${kv(t('aiHygKvTranscripts'), `${(cd.projectsTranscripts?.files || 0) + (cd.historyJsonl?.files || 0)} (${formatBytes((cd.projectsTranscripts?.bytes || 0) + (cd.historyJsonl?.bytes || 0))})`)}
        ${kv(t('aiHygKvSnapshots'), `${(cd.fileHistory?.files || 0) + (cd.shellSnapshots?.files || 0) + (cd.pasteCache?.files || 0)} (${formatBytes((cd.fileHistory?.bytes || 0) + (cd.shellSnapshots?.bytes || 0) + (cd.pasteCache?.bytes || 0))})`)}
        ${kv(t('aiHygKvCredJson'), cd.credentialsJson?.exists ? `<span class="warn-text">${formatBytes(cd.credentialsJson.bytes)}</span>` : `<span class="ok-text">${escapeHtml(t('aiHygClean'))}</span>`)}
        ${kv(t('aiHygKvTemp'), `${(cd.tempArtifacts?.files || 0) + (cd.nodeCliCache?.files || 0) + (cd.roamingCliCache?.files || 0)} (${formatBytes((cd.tempArtifacts?.bytes || 0) + (cd.nodeCliCache?.bytes || 0) + (cd.roamingCliCache?.bytes || 0))})`)}
      </div>

      <div class="hygiene-card ${desktopDirty ? 'has-traces' : 'clean-card'}">
        <div class="hygiene-card-head">
          <span>${escapeHtml(t('aiHygCardDesktop'))}</span>
          <span class="pill-sm ${desktopDirty ? 'pill-warn' : 'pill-vpn'}">${escapeHtml(desktopDirty ? t('aiHygFound') : t('aiHygClean'))}</span>
        </div>
        ${kv(t('aiHygKvMsix'), dt.msixPackageName ? escapeHtml(dt.msixPackageName) : `<span class="ok-text">${escapeHtml(t('aiHygNone'))}</span>`)}
        ${kv(t('aiHygKvMsixData'), dt.msixHasElectronData ? `${(dt.msixRoaming?.files || 0) + (dt.msixLocal?.files || 0) + (dt.msixNodeCli?.files || 0)} (${formatBytes((dt.msixRoaming?.bytes || 0) + (dt.msixLocal?.bytes || 0) + (dt.msixNodeCli?.bytes || 0))})` : `<span class="ok-text">${escapeHtml(t('aiHygClean'))}</span>`)}
        ${kv(t('aiHygKvRoaming'), fmtStat(dt.roaming))}
        ${kv(t('aiHygKvLocal'), `${(dt.local?.files || 0) + (dt.localData?.files || 0)} (${formatBytes((dt.local?.bytes || 0) + (dt.localData?.bytes || 0))})`)}
        ${kv(t('aiHygKvVmBundles'), fmtStat(dt.vmBundles))}
        ${kv(t('aiHygKvCookies'), dt.hasElectronCookies ? `<span class="warn-text">${escapeHtml(t('aiHygFound'))}</span>` : `<span class="ok-text">${escapeHtml(t('aiHygClean'))}</span>`)}
        ${kv(t('aiHygKvCowork'), `${escapeHtml(osSt.coworkService || 'not_installed')} / ${dt.programData?.files || 0} files`)}
      </div>

      <div class="hygiene-card ${osDirty ? 'has-traces' : 'clean-card'}">
        <div class="hygiene-card-head">
          <span>${escapeHtml(t('aiHygCardOs'))}</span>
          <span class="pill-sm ${osDirty ? 'pill-warn' : 'pill-vpn'}">${escapeHtml(osDirty ? t('aiHygFound') : t('aiHygClean'))}</span>
        </div>
        ${kv(t('aiHygKvCredMan'), (osSt.credManagerTargets || []).length > 0 ? `<span class="warn-text">${escapeHtml(osSt.credManagerTargets.join(', '))}</span>` : `<span class="ok-text">${escapeHtml(t('aiHygClean'))}</span>`)}
        ${kv(t('aiHygKvNativeMsg'), (osSt.nativeMessagingKeys || []).length > 0 ? `<span class="warn-text">${osSt.nativeMessagingKeys.length} keys</span>` : `<span class="ok-text">${escapeHtml(t('aiHygClean'))}</span>`)}
        ${kv(t('aiHygKvAutostart'), osSt.runAutostart ? `<span class="warn-text">${escapeHtml(t('aiHygYes'))}</span>` : `<span class="ok-text">${escapeHtml(t('aiHygNo'))}</span>`)}
        ${kv(t('aiHygKvProtocolHandler'), osSt.protocolHandler ? `<span class="warn-text">${escapeHtml(t('aiHygYes'))}</span>` : `<span class="ok-text">${escapeHtml(t('aiHygNo'))}</span>`)}
        ${kv(t('aiHygKvWsl'), wslText)}
        ${kv(t('aiHygKvIdeExt'), ideText)}
      </div>

      ${renderBrowserTracesCard(data.browserTraces, 'claude', 6)}

      <div class="hygiene-card ${secDirty ? 'has-traces' : 'clean-card'}">
        <div class="hygiene-card-head">
          <span>${escapeHtml(t('aiHygCardSecurity'))}</span>
          <span class="pill-sm ${secDirty ? 'pill-warn' : 'pill-vpn'}">${escapeHtml(secDirty ? t('aiHygFound') : t('aiHygClean'))}</span>
        </div>
        ${kv(t('aiHygKvPrivacyHook'), secA.privacyHookInstalled ? `<span class="ok-text">${escapeHtml(t('aiHygYes'))}</span>` : `<span class="warn-text">${escapeHtml(t('aiHygNo'))}</span>`)}
        ${kv(t('aiHygKvManagedPolicies'), managedList.length > 0 ? `<span class="warn-text">${escapeHtml(managedList.join(', '))}</span>` : `<span class="ok-text">${escapeHtml(t('aiHygNone'))}</span>`)}
        ${kv(t('aiHygKvOtelExport'), (secA.dangerousOtel || []).length > 0 ? `<span class="warn-text">${escapeHtml(secA.dangerousOtel.join(', '))}</span>` : `<span class="ok-text">${escapeHtml(t('aiHygClean'))}</span>`)}
        ${kv(t('aiHygKvIocCheck'), (secA.iocAlerts || []).length > 0 ? `<span class="warn-text">${escapeHtml(secA.iocAlerts.join(' | '))}</span>` : `<span class="ok-text">${escapeHtml(t('aiHygClean'))}</span>`)}
        ${kv(t('aiHygKvPitfalls'), (secA.pitfalls || []).length > 0 ? `<span class="warn-text">${escapeHtml(secA.pitfalls.join(' | '))}</span>` : `<span class="ok-text">${escapeHtml(t('aiHygClean'))}</span>`)}
        ${kv(t('aiHygKvWinDiag'), secA.winOptionalDiagEnabled ? `<span class="warn-text">${escapeHtml(t('aiHygYes'))}</span>` : `<span class="ok-text">${escapeHtml(t('aiHygNo'))}</span>`)}
        ${kv(t('aiHygKvHostname'), secA.hostname ? `<span class="muted">${escapeHtml(secA.hostname)}</span>` : '—')}
        <div class="hygiene-inline-btns mt-6">
          <a href="https://claude.ai/settings/data-privacy-controls" target="_blank" rel="noopener noreferrer" class="btn-xs">${escapeHtml(t('aiHygLinkWebPrivacy'))}</a>
          <a href="https://claude.ai/new#settings/claude-code" target="_blank" rel="noopener noreferrer" class="btn-xs">${escapeHtml(t('aiHygLinkWebClassifier'))}</a>
        </div>
      </div>
    `;
  } else if (data.provider === 'openai') {
    const ca = data.configAudit || {};
    const cd = data.cliDirs || {};
    const dt = data.desktop || {};
    const codexDirty = !ca.fullyHardened || cd.authJson?.exists || (cd.sessions?.files > 0) || cd.historyJsonl?.exists || (cd.logs?.files > 0) || (cd.tempArtifacts?.files > 0);
    const deskDirty = (dt.roaming?.files > 0) || (dt.local?.files > 0) || (dt.msixData?.files > 0) || dt.hasElectronCookies || ((osSt.credManagerTargets || []).length > 0);
    cardsInner = `
      <div class="hygiene-card ${codexDirty ? 'has-traces' : 'clean-card'}">
        <div class="hygiene-card-head">
          <span>${escapeHtml(t('aiHygCardCodex'))}</span>
          <span class="pill-sm ${codexDirty ? 'pill-warn' : 'pill-vpn'}">${escapeHtml(codexDirty ? t('aiHygFound') : t('aiHygClean'))}</span>
        </div>
        ${kv(t('aiHygKvCodexToml'), ca.analyticsDisabledInToml ? `<span class="ok-text">${escapeHtml(t('aiHygYes'))}</span>` : `<span class="warn-text">${escapeHtml(t('aiHygNo'))}</span>`)}
        ${kv('CODEX_DISABLE_TELEMETRY', ca.codexEnvDisabled ? `<span class="ok-text">1</span>` : `<span class="warn-text">unset</span>`)}
        ${kv(t('aiHygKvCodexAuth'), fmtStat(cd.authJson))}
        ${kv(t('aiHygKvCodexSessions'), `${(cd.sessions?.files || 0) + (cd.historyJsonl?.files || 0)} (${formatBytes((cd.sessions?.bytes || 0) + (cd.historyJsonl?.bytes || 0))})`)}
        ${kv('Logs / %TEMP%', `${(cd.logs?.files || 0) + (cd.tempArtifacts?.files || 0)} (${formatBytes((cd.logs?.bytes || 0) + (cd.tempArtifacts?.bytes || 0))})`)}
      </div>

      <div class="hygiene-card ${deskDirty ? 'has-traces' : 'clean-card'}">
        <div class="hygiene-card-head">
          <span>${escapeHtml(t('aiHygCardChatGptDesktop'))}</span>
          <span class="pill-sm ${deskDirty ? 'pill-warn' : 'pill-vpn'}">${escapeHtml(deskDirty ? t('aiHygFound') : t('aiHygClean'))}</span>
        </div>
        ${kv(t('aiHygKvMsix'), dt.msixPackageName ? escapeHtml(dt.msixPackageName) : `<span class="ok-text">${escapeHtml(t('aiHygNone'))}</span>`)}
        ${kv('MSIX LocalCache', fmtStat(dt.msixData))}
        ${kv('%APPDATA%\\ChatGPT', fmtStat(dt.roaming))}
        ${kv('%LOCALAPPDATA%\\ChatGPT', fmtStat(dt.local))}
        ${kv(t('aiHygKvCookies'), dt.hasElectronCookies ? `<span class="warn-text">${escapeHtml(t('aiHygFound'))}</span>` : `<span class="ok-text">${escapeHtml(t('aiHygClean'))}</span>`)}
        ${kv(t('aiHygKvCredMan'), (osSt.credManagerTargets || []).length > 0 ? `<span class="warn-text">${escapeHtml(osSt.credManagerTargets.join(', '))}</span>` : `<span class="ok-text">${escapeHtml(t('aiHygClean'))}</span>`)}
      </div>

      ${renderBrowserTracesCard(data.browserTraces, 'openai', 3)}
    `;
    noteHtml = `<div class="hygiene-note">ℹ️ ${escapeHtml(t('aiHygNote_openai'))}</div>`;
  } else if (data.provider === 'cursor') {
    const st = data.storageAudit || {};
    const sa = data.settingsAudit || {};
    const dr = data.dirs || {};
    const idTags = (st.foundIdKeys || []).length > 0
      ? `<div class="hygiene-tags">${st.foundIdKeys.map((k) => `<span class="hygiene-tag danger">${escapeHtml(k)}</span>`).join('')}</div>`
      : `<div class="hygiene-tags"><span class="hygiene-tag ok">${escapeHtml(t('aiHygClean'))}</span></div>`;
    const dirsDirty = dr.hasElectronCookies || (dr.logs?.files > 0) || (dr.crashpad?.files > 0) || (dr.history?.files > 0) || (dr.workspaceStorage?.files > 0) || dr.stateDb?.exists || ((osSt.credManagerTargets || []).length > 0);

    cardsInner = `
      <div class="hygiene-card ${(st.foundIdKeys || []).length > 0 ? 'has-traces' : 'clean-card'}">
        <div class="hygiene-card-head">
          <span>${escapeHtml(t('aiHygCardCursorStorage'))}</span>
          <span class="pill-sm ${(st.foundIdKeys || []).length > 0 ? 'pill-warn' : 'pill-vpn'}">${escapeHtml((st.foundIdKeys || []).length > 0 ? t('aiHygFound') : t('aiHygClean'))}</span>
        </div>
        ${kv('storage.json', st.exists ? formatBytes(st.bytes) : `<span class="ok-text">${escapeHtml(t('aiHygNo'))}</span>`)}
        <div class="small muted mt-6">${escapeHtml(t('aiHygKvCursorIds'))}:</div>
        ${idTags}
      </div>

      <div class="hygiene-card ${sa.fullyHardened ? 'clean-card' : 'has-traces'}">
        <div class="hygiene-card-head">
          <span>${escapeHtml(t('aiHygCardCursorSettings'))}</span>
          <span class="pill-sm ${sa.fullyHardened ? 'pill-vpn' : 'pill-warn'}">${escapeHtml(sa.fullyHardened ? t('aiHygHardenedOk') : t('aiHygFound'))}</span>
        </div>
        ${kv(t('aiHygKvCursorTelemetry'), sa.telemetryOff ? `<span class="ok-text">${escapeHtml(t('aiHygYes'))}</span>` : `<span class="warn-text">${escapeHtml(t('aiHygNo'))}</span>`)}
        ${kv(t('aiHygKvCursorCrash'), sa.crashReporterOff ? `<span class="ok-text">${escapeHtml(t('aiHygYes'))}</span>` : `<span class="warn-text">${escapeHtml(t('aiHygNo'))}</span>`)}
      </div>

      <div class="hygiene-card ${dirsDirty ? 'has-traces' : 'clean-card'}">
        <div class="hygiene-card-head">
          <span>${escapeHtml(t('aiHygCardCursorDirs'))}</span>
          <span class="pill-sm ${dirsDirty ? 'pill-warn' : 'pill-vpn'}">${escapeHtml(dirsDirty ? t('aiHygFound') : t('aiHygClean'))}</span>
        </div>
        ${kv('logs / Crashpad', `${(dr.logs?.files || 0) + (dr.crashpad?.files || 0)} (${formatBytes((dr.logs?.bytes || 0) + (dr.crashpad?.bytes || 0))})`)}
        ${kv('History / workspaceStorage', `${(dr.history?.files || 0) + (dr.workspaceStorage?.files || 0)} (${formatBytes((dr.history?.bytes || 0) + (dr.workspaceStorage?.bytes || 0))})`)}
        ${kv(t('aiHygKvCursorStateDb'), fmtStat(dr.stateDb))}
        ${kv(t('aiHygKvCookies'), dr.hasElectronCookies ? `<span class="warn-text">${escapeHtml(t('aiHygFound'))}</span>` : `<span class="ok-text">${escapeHtml(t('aiHygClean'))}</span>`)}
        ${kv(t('aiHygKvCredMan'), (osSt.credManagerTargets || []).length > 0 ? `<span class="warn-text">${escapeHtml(osSt.credManagerTargets.join(', '))}</span>` : `<span class="ok-text">${escapeHtml(t('aiHygClean'))}</span>`)}
      </div>

      ${renderBrowserTracesCard(data.browserTraces, 'cursor', 4)}
    `;
    noteHtml = `<div class="hygiene-note">ℹ️ ${escapeHtml(t('aiHygNote_cursor'))}</div>`;
  } else if (data.provider === 'gemini') {
    const sa = data.settingsAudit || {};
    const cd = data.cliDirs || {};
    const gDirsDirty = cd.oauthCreds?.exists || cd.googleAccounts?.exists || cd.installationId?.exists || cd.userId?.exists || (cd.logs?.files > 0) || (cd.localCache?.files > 0) || (cd.tmp?.files > 0) || (cd.history?.files > 0);
    cardsInner = `
      <div class="hygiene-card ${sa.fullyHardened ? 'clean-card' : 'has-traces'}">
        <div class="hygiene-card-head">
          <span>${escapeHtml(t('aiHygCardGeminiSettings'))}</span>
          <span class="pill-sm ${sa.fullyHardened ? 'pill-vpn' : 'pill-warn'}">${escapeHtml(sa.fullyHardened ? t('aiHygHardenedOk') : t('aiHygFound'))}</span>
        </div>
        ${kv('settings.json telemetry=false', sa.telemetryDisabled ? `<span class="ok-text">${escapeHtml(t('aiHygYes'))}</span>` : `<span class="warn-text">${escapeHtml(t('aiHygNo'))}</span>`)}
        ${kv('usageStatisticsEnabled=false', sa.usageStatsDisabled ? `<span class="ok-text">${escapeHtml(t('aiHygYes'))}</span>` : `<span class="warn-text">${escapeHtml(t('aiHygNo'))}</span>`)}
        ${kv('GEMINI_TELEMETRY_ENABLED=false', sa.osEnvDisabled ? `<span class="ok-text">${escapeHtml(t('aiHygYes'))}</span>` : `<span class="warn-text">${escapeHtml(t('aiHygNo'))}</span>`)}
      </div>

      <div class="hygiene-card ${gDirsDirty ? 'has-traces' : 'clean-card'}">
        <div class="hygiene-card-head">
          <span>${escapeHtml(t('aiHygCardGeminiDirs'))}</span>
          <span class="pill-sm ${gDirsDirty ? 'pill-warn' : 'pill-vpn'}">${escapeHtml(gDirsDirty ? t('aiHygFound') : t('aiHygClean'))}</span>
        </div>
        ${kv(t('aiHygKvGeminiAuth'), `${(cd.oauthCreds?.files || 0) + (cd.googleAccounts?.files || 0)} (${formatBytes((cd.oauthCreds?.bytes || 0) + (cd.googleAccounts?.bytes || 0))})`)}
        ${kv(t('aiHygKvGeminiIds'), `${(cd.installationId?.files || 0) + (cd.userId?.files || 0)} (${formatBytes((cd.installationId?.bytes || 0) + (cd.userId?.bytes || 0))})`)}
        ${kv('~/.gemini/logs & %LOCALAPPDATA%\\gemini-cli', `${(cd.logs?.files || 0) + (cd.localCache?.files || 0)} (${formatBytes((cd.logs?.bytes || 0) + (cd.localCache?.bytes || 0))})`)}
        ${kv('~/.gemini/tmp & history', `${(cd.tmp?.files || 0) + (cd.history?.files || 0)} (${formatBytes((cd.tmp?.bytes || 0) + (cd.history?.bytes || 0))})`)}
      </div>

      ${renderBrowserTracesCard(data.browserTraces, 'gemini', 3)}
    `;
    noteHtml = `<div class="hygiene-note">🛡️ ${escapeHtml(t('aiHygKvGeminiSafeNote'))}</div>`;
  }

  root.innerHTML = summaryHtml + `<div class="hygiene-grid">${cardsInner}</div>` + renderBackupsBox(data.backups) + noteHtml;
}

// ==================== BLOCK A UI: SECRET SCANNER & REDACTOR ====================
async function handleScanAiSecrets() {
  const btn = document.getElementById('btnScanAiSecrets');
  const btnRed = document.getElementById('btnRedactAiSecrets');
  const reqProvider = state.aiHygieneProvider === 'cursor' ? 'all' : (state.aiHygieneProvider || 'claude');
  if (btn) {
    btn.disabled = true;
    btn.textContent = t('btnScanAiSecretsBusy');
  }
  try {
    const res = await api(`/api/ai-hygiene/secrets?provider=${encodeURIComponent(reqProvider)}`);
    const curProvider = state.aiHygieneProvider === 'cursor' ? 'all' : (state.aiHygieneProvider || 'claude');
    if (curProvider !== reqProvider) return;
    state.aiSecrets = res;
    renderAiSecrets();
    if (btnRed) btnRed.disabled = !(state.aiSecrets && state.aiSecrets.totalHits > 0);
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = t('btnScanAiSecrets');
    }
  }
}

async function handleRedactAiSecrets() {
  if (!state.aiSecrets || !state.aiSecrets.totalHits) return;
  const ok = await showConfirmDialog(t('aiSecConfirmRedact'), t('aiHygConfirmTitle'), t('btnRedactAiSecrets'));
  if (!ok) return;
  const btnRed = document.getElementById('btnRedactAiSecrets');
  if (btnRed) btnRed.disabled = true;
  try {
    const provider = state.aiHygieneProvider === 'cursor' ? 'all' : (state.aiHygieneProvider || 'claude');
    const resp = await api('/api/ai-hygiene/secrets/redact', {
      method: 'POST',
      body: JSON.stringify({ provider })
    });
    if (resp.rescan) state.aiSecrets = resp.rescan;
    if (resp.backups && state.aiHygiene) {
      state.aiHygiene.backups = resp.backups;
      renderAiHygiene();
    }
    renderAiSecrets();
    const rr = resp.redactResult || {};
    showToast(t('aiSecRedactedDone', { hits: rr.totalRedacted || 0, files: rr.filesRedacted || 0 }), 'success');
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    if (btnRed) btnRed.disabled = !(state.aiSecrets && state.aiSecrets.totalHits > 0);
  }
}

function renderAiSecrets() {
  const root = document.getElementById('aiSecretsRoot');
  const data = state.aiSecrets;
  const btnRed = document.getElementById('btnRedactAiSecrets');
  if (!root || !data) return;
  if (btnRed) btnRed.disabled = !(data.totalHits > 0);

  if (data.totalHits === 0) {
    root.innerHTML = `<div class="ok-box mt-6">${escapeHtml(t('aiSecScanClean', { files: data.filesScanned, size: formatBytes(data.bytesScanned) }))}</div>`;
    return;
  }

  const typeTags = Object.entries(data.typeTotals || {})
    .map(([k, v]) => `<span class="hygiene-tag danger">${escapeHtml(k)}: ${v}</span>`)
    .join('');

  const rows = (data.findings || []).map((f) => `
    <tr>
      <td class="ip-mono small">${escapeHtml(f.file)} <span class="muted">(${formatBytes(f.bytes)})</span></td>
      <td><strong class="warn-text">${f.hits}</strong></td>
      <td class="ip-mono small">${escapeHtml((f.maskedSamples || []).join(' | '))}</td>
    </tr>
  `).join('');

  root.innerHTML = `
    <div class="conflict-box mt-6">
      <strong>${escapeHtml(t('aiSecScanSummary', { hits: data.totalHits, files: data.filesWithSecrets, totalFiles: data.filesScanned, size: formatBytes(data.bytesScanned) }))}</strong>
      <div class="hygiene-tags mt-6">${typeTags}</div>
    </div>
    <div class="split-table-wrap mt-6">
      <table class="split-table">
        <thead>
          <tr>
            <th>${escapeHtml(t('aiSecColFile'))}</th>
            <th>${escapeHtml(t('aiSecColHits'))}</th>
            <th>${escapeHtml(t('aiSecColPreview'))}</th>
          </tr>
        </thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
  `;
}

// ==================== BLOCK B UI: LOCAL L7 TELEMETRY FILTER PROXY ====================
async function refreshAiL7Proxy(silent = false) {
  try {
    state.aiL7Proxy = await api('/api/ai-hygiene/proxy');
    renderAiL7Proxy();
  } catch (err) {
    if (!silent) showToast(err.message, 'error');
  }
}

let l7Busy = false;
async function handleToggleL7Proxy() {
  if (l7Busy) return;
  l7Busy = true;
  const btnTog = document.getElementById('btnL7Toggle');
  if (btnTog) btnTog.disabled = true;
  const running = Boolean(state.aiL7Proxy && state.aiL7Proxy.running);
  try {
    const port = Number(document.getElementById('l7ProxyPort')?.value) || 3848;
    const payload = running
      ? { command: 'stop' }
      : {
          command: 'start',
          port,
          blockEventLogging: Boolean(document.getElementById('l7OptEventLog')?.checked),
          blockWebPreflight: Boolean(document.getElementById('l7OptWebFetch')?.checked),
          stripTrackingHeaders: Boolean(document.getElementById('l7OptHeaders')?.checked),
          blockEvalFlags: Boolean(document.getElementById('l7OptEval')?.checked),
          blockCloudSettings: Boolean(document.getElementById('l7OptCloudSettings')?.checked),
          anonymizeDeviceId: Boolean(document.getElementById('l7OptAnonId')?.checked)
        };
    state.aiL7Proxy = await api('/api/ai-hygiene/proxy', { method: 'POST', body: JSON.stringify(payload) });
    renderAiL7Proxy();
    showToast(state.aiL7Proxy.running ? t('aiL7Running', { port: state.aiL7Proxy.port }) : t('aiL7Stopped'), 'success');
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    l7Busy = false;
    if (btnTog) btnTog.disabled = false;
  }
}

async function handleToggleL7Wire() {
  if (l7Busy) return;
  l7Busy = true;
  const btnWire = document.getElementById('btnL7Wire');
  if (btnWire) btnWire.disabled = true;
  const p = state.aiL7Proxy || {};
  const shouldUnwire = Boolean(p.wiredInSettings && !p.wiredPortMismatch);
  try {
    const port = Number(document.getElementById('l7ProxyPort')?.value) || p.port || 3848;
    const resp = await api('/api/ai-hygiene/proxy', {
      method: 'POST',
      body: JSON.stringify({ command: shouldUnwire ? 'remove_env' : 'apply_env', port })
    });
    if (resp.proxy) state.aiL7Proxy = resp.proxy;
    renderAiL7Proxy();
    if (state.aiHygieneProvider === 'claude') handleScanAiHygiene(true);
    showToast(shouldUnwire ? t('aiL7WiredNo') : t('aiL7WiredYes'), 'success');
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    l7Busy = false;
    if (btnWire) btnWire.disabled = false;
  }
}

function renderAiL7Proxy() {
  const p = state.aiL7Proxy;
  if (!p) return;
  const badge = document.getElementById('aiL7StatusBadge');
  const btnTog = document.getElementById('btnL7Toggle');
  const btnWire = document.getElementById('btnL7Wire');
  const statsRoot = document.getElementById('aiL7StatsRoot');
  const portInput = document.getElementById('l7ProxyPort');

  if (portInput) {
    if (document.activeElement !== portInput) portInput.value = String(p.port || 3848);
    portInput.disabled = !!p.running;
  }
  const optMap = [
    ['l7OptEventLog', p.options?.blockEventLogging !== false],
    ['l7OptWebFetch', p.options?.blockWebPreflight !== false],
    ['l7OptHeaders', p.options?.stripTrackingHeaders !== false],
    ['l7OptEval', Boolean(p.options?.blockEvalFlags)],
    ['l7OptCloudSettings', Boolean(p.options?.blockCloudSettings)],
    ['l7OptAnonId', Boolean(p.options?.anonymizeDeviceId)]
  ];
  for (const [elId, checked] of optMap) {
    const el = document.getElementById(elId);
    if (el) {
      el.checked = checked;
      el.disabled = !!p.running;
    }
  }

  if (badge) {
    badge.textContent = p.running ? t('aiL7Running', { port: p.port }) : t('aiL7Stopped');
    badge.className = `pill-sm ${p.running ? 'pill-vpn' : 'pill-warn'}`;
  }
  if (btnTog) btnTog.textContent = p.running ? t('btnL7Stop') : t('btnL7Start');
  if (btnWire) btnWire.textContent = (p.wiredInSettings && !p.wiredPortMismatch) ? t('btnL7Unwire') : t('btnL7Wire');

  if (!statsRoot) return;
  const st = p.stats || {};
  const recent = Array.isArray(st.recentBlocked) ? st.recentBlocked : [];
  const recentHtml = recent.length > 0
    ? `<div class="mini-list mt-6">${recent.slice(0, 6).map((r) => `<div class="mini-row"><span class="ip-mono small">${escapeHtml(r.method)} ${escapeHtml(r.path)}</span><span class="pill-sm pill-vpn">${escapeHtml(r.reason)}</span></div>`).join('')}</div>`
    : `<div class="small muted mt-6">${escapeHtml(t('aiL7RecentEmpty'))}</div>`;

  const mismatchHtml = p.wiredPortMismatch
    ? `<div class="conflict-box mt-6"><strong>⚠️ ${escapeHtml(t('aiL7PortMismatchWarn', { cur: p.currentBaseUrl, port: p.port }))}</strong></div>`
    : '';

  statsRoot.innerHTML = `
    <div class="hygiene-summary-bar">
      <div class="diag-item"><span class="diag-title">${escapeHtml(t('aiL7StatPassed'))}</span><strong>${st.passedCount || 0}</strong></div>
      <div class="diag-item"><span class="diag-title">${escapeHtml(t('aiL7StatBlocked'))}</span><strong class="ok-text">${st.blockedCount || 0}</strong></div>
      <div class="diag-item"><span class="diag-title">${escapeHtml(t('aiL7StatHeaders'))}</span><strong class="ok-text">${st.strippedHeadersCount || 0}</strong></div>
      <div class="diag-item"><span class="diag-title">${escapeHtml(t('aiL7StatAnon'))}</span><strong>${st.anonymizedCount || 0}</strong></div>
    </div>
    <div class="small ${p.wiredInSettings && !p.wiredPortMismatch ? 'ok-text' : 'muted'}">🔗 ${escapeHtml(p.wiredInSettings ? `${t('aiL7WiredYes')} (${p.currentBaseUrl})` : t('aiL7WiredNo'))}</div>
    ${mismatchHtml}
    <div class="small muted mt-6">${escapeHtml(t('aiL7RecentTitle'))}</div>
    ${recentHtml}
    <div class="hygiene-note">ℹ️ ${escapeHtml(t('aiL7KeepOpenNote'))}</div>
  `;
}

// ==================== BLOCK C UI: ISOLATED CLAUDE PROFILE MANAGER ====================
let profileBusy = false;
async function refreshAiProfiles(silent = false) {
  try {
    const resp = await api('/api/ai-hygiene/profiles');
    state.aiProfiles = Array.isArray(resp.profiles) ? resp.profiles : [];
    renderAiProfiles();
  } catch (err) {
    if (!silent) showToast(err.message, 'error');
  }
}

async function handleCreateAiProfile() {
  if (profileBusy) return;
  const input = document.getElementById('aiProfileNameInput');
  const btn = document.getElementById('btnCreateAiProfile');
  const useProxy = Boolean(document.getElementById('aiProfileUseProxy')?.checked);
  const port = Number(document.getElementById('l7ProxyPort')?.value) || (state.aiL7Proxy && state.aiL7Proxy.port) || 3848;
  const name = (input ? input.value : '').trim();
  if (!name) return;
  profileBusy = true;
  if (btn) btn.disabled = true;
  try {
    const resp = await api('/api/ai-hygiene/profiles', {
      method: 'POST',
      body: JSON.stringify({ command: 'create', name, useL7Proxy: useProxy, port })
    });
    if (input) input.value = '';
    state.aiProfiles = Array.isArray(resp.profiles) ? resp.profiles : [];
    renderAiProfiles();
    showToast(t('aiProfCreated', { name }), 'success');
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    profileBusy = false;
    if (btn) btn.disabled = false;
  }
}

async function handleDeleteAiProfile(slug, name) {
  if (profileBusy) return;
  const ok = await showConfirmDialog(t('aiProfConfirmDelete', { name: name || slug }), t('aiHygConfirmTitle'), t('aiProfDelete'));
  if (!ok) return;
  profileBusy = true;
  try {
    const resp = await api('/api/ai-hygiene/profiles', {
      method: 'POST',
      body: JSON.stringify({ command: 'delete', slug })
    });
    state.aiProfiles = Array.isArray(resp.profiles) ? resp.profiles : [];
    renderAiProfiles();
    showToast(t('aiProfDeleted', { slug }), 'success');
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    profileBusy = false;
  }
}

window.addEventListener('beforeunload', (e) => {
  if (state.aiL7Proxy && state.aiL7Proxy.running) {
    e.preventDefault();
    e.returnValue = '';
  }
});

function renderAiProfiles() {
  const root = document.getElementById('aiProfilesRoot');
  if (!root) return;
  const list = Array.isArray(state.aiProfiles) ? state.aiProfiles : [];
  if (list.length === 0) {
    root.innerHTML = `<div class="empty-state">${escapeHtml(t('aiProfEmpty'))}</div><div class="hygiene-note">ℹ️ ${escapeHtml(t('aiProfTip'))}</div>`;
    return;
  }
  const cards = list.map((p) => `
    <div class="profile-card">
      <div class="hygiene-card-head">
        <span>👤 ${escapeHtml(p.name)}</span>
        <span class="pill-sm ${p.hasAccount ? 'pill-warn' : 'pill-vpn'}">${escapeHtml(p.hasAccount ? t('aiProfBound') : t('aiProfFresh'))}</span>
      </div>
      <div class="small muted ip-mono">${escapeHtml(p.configDir)}</div>
      <div class="small muted">${formatBytes(p.bytes)} · ${p.files} files${p.useL7Proxy ? ' · 🛡️ L7 Proxy' : ''}</div>
      <div class="hygiene-inline-btns mt-6">
        <button type="button" class="btn-xs" data-copy-path="${escapeHtml(p.cliLauncherBat)}">${escapeHtml(t('aiProfCopyCli'))}</button>
        <button type="button" class="btn-xs" data-copy-path="${escapeHtml(p.desktopLauncherBat)}">${escapeHtml(t('aiProfCopyDesktop'))}</button>
        <button type="button" class="btn-xs" data-del-profile="${escapeHtml(p.slug)}" data-del-name="${escapeHtml(p.name)}">${escapeHtml(t('aiProfDelete'))}</button>
      </div>
    </div>
  `).join('');
  root.innerHTML = `<div class="profile-grid">${cards}</div><div class="hygiene-note">ℹ️ ${escapeHtml(t('aiProfTip'))}</div>`;
}

init();
