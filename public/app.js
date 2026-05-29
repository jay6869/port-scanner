const STORAGE_KEYS = {
  theme: 'portscan.theme',
  history: 'portscan.history',
  portscanConfig: 'portscan.portscanConfig',
  subdomainConfig: 'portscan.subdomainConfig',
  subdomainWordlist: 'portscan.subdomainWordlist',
  vhostConfig: 'portscan.vhostConfig',
  vhostWordlist: 'portscan.vhostWordlist',
};

const DEFAULT_PORTSCAN_CONFIG = {
  target: '127.0.0.1',
  startPort: 1,
  endPort: 1024,
  timeout: 1000,
  concurrency: 100,
  streamMode: false,
};

const DEFAULT_SUBDOMAIN_CONFIG = {
  domain: '',
  useCrtSh: true,
  useBruteforce: true,
  concurrency: 50,
  timeoutMs: 5000,
};

const DEFAULT_VHOST_CONFIG = {
  targetIp: '',
  port: 80,
  ssl: false,
  concurrency: 20,
  timeoutMs: 3000,
};

const DEFAULT_STATE = {
  currentTab: 'portscan',
  theme: 'dark',
  history: [],
  portscan: {
    config: { ...DEFAULT_PORTSCAN_CONFIG },
    scanning: false,
    progress: null,
    results: null,
    error: '',
  },
  subdomain: {
    config: { ...DEFAULT_SUBDOMAIN_CONFIG },
    wordlistText: '',
    scanning: false,
    results: null,
    error: '',
  },
  vhost: {
    config: { ...DEFAULT_VHOST_CONFIG },
    wordlistText: '',
    scanning: false,
    results: null,
    error: '',
  },
};

const SERVICE_MAP = {
  21: 'FTP',
  22: 'SSH',
  23: 'Telnet',
  25: 'SMTP',
  53: 'DNS',
  80: 'HTTP',
  110: 'POP3',
  143: 'IMAP',
  443: 'HTTPS',
  445: 'SMB',
  3306: 'MySQL',
  3389: 'RDP',
  5432: 'PostgreSQL',
  6379: 'Redis',
  8080: 'HTTP-Alt',
  8443: 'HTTPS-Alt',
  27017: 'MongoDB',
};

let appState = loadInitialState();
let refs = {};
let portscanAbortController = null;
let portscanEventSource = null;
let subdomainAbortController = null;
let vhostAbortController = null;

function loadJson(key, fallback) {
  try {
    const raw = localStorage.getItem(key);
    return raw ? JSON.parse(raw) : fallback;
  } catch {
    return fallback;
  }
}

function loadText(key) {
  try {
    return localStorage.getItem(key) || '';
  } catch {
    return '';
  }
}

function loadInitialState() {
  const savedTheme = loadJson(STORAGE_KEYS.theme, DEFAULT_STATE.theme);
  const savedHistory = loadJson(STORAGE_KEYS.history, DEFAULT_STATE.history);
  const savedPortscan = loadJson(STORAGE_KEYS.portscanConfig, DEFAULT_STATE.portscan.config);
  const savedSubdomain = loadJson(STORAGE_KEYS.subdomainConfig, DEFAULT_STATE.subdomain.config);
  const savedSubdomainWordlist = loadText(STORAGE_KEYS.subdomainWordlist);
  const savedVhost = loadJson(STORAGE_KEYS.vhostConfig, DEFAULT_STATE.vhost.config);
  const savedVhostWordlist = loadText(STORAGE_KEYS.vhostWordlist);

  return {
    ...DEFAULT_STATE,
    theme: savedTheme,
    history: Array.isArray(savedHistory) ? savedHistory.slice(0, 25) : [],
    portscan: {
      ...DEFAULT_STATE.portscan,
      config: { ...DEFAULT_STATE.portscan.config, ...savedPortscan },
    },
    subdomain: {
      ...DEFAULT_STATE.subdomain,
      config: { ...DEFAULT_STATE.subdomain.config, ...savedSubdomain },
      wordlistText: savedSubdomainWordlist,
    },
    vhost: {
      ...DEFAULT_STATE.vhost,
      config: { ...DEFAULT_STATE.vhost.config, ...savedVhost },
      wordlistText: savedVhostWordlist,
    },
  };
}

function saveJson(key, value) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // Ignore persistence failures in private browsing modes.
  }
}

function saveText(key, value) {
  try {
    localStorage.setItem(key, value);
  } catch {
    // Ignore persistence failures in private browsing modes.
  }
}

function setState(patch) {
  appState = {
    ...appState,
    ...patch,
    portscan: patch.portscan ? { ...appState.portscan, ...patch.portscan } : appState.portscan,
    subdomain: patch.subdomain ? { ...appState.subdomain, ...patch.subdomain } : appState.subdomain,
    vhost: patch.vhost ? { ...appState.vhost, ...patch.vhost } : appState.vhost,
  };

  saveJson(STORAGE_KEYS.theme, appState.theme);
  saveJson(STORAGE_KEYS.history, appState.history);
  saveJson(STORAGE_KEYS.portscanConfig, appState.portscan.config);
  saveJson(STORAGE_KEYS.subdomainConfig, appState.subdomain.config);
  saveJson(STORAGE_KEYS.vhostConfig, appState.vhost.config);
  saveText(STORAGE_KEYS.subdomainWordlist, appState.subdomain.wordlistText || '');
  saveText(STORAGE_KEYS.vhostWordlist, appState.vhost.wordlistText || '');

  render();
}

function $(selector) {
  return document.querySelector(selector);
}

function $all(selector) {
  return Array.from(document.querySelectorAll(selector));
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatDuration(ms) {
  if (!Number.isFinite(ms)) {
    return '0ms';
  }
  if (ms < 1000) {
    return `${Math.round(ms)}ms`;
  }
  return `${(ms / 1000).toFixed(ms >= 10000 ? 0 : 1)}s`;
}

function formatTimestamp(value) {
  return new Date(value).toLocaleString();
}

function buildCsv(rows, headers) {
  const escapeCell = (value) => `"${String(value ?? '').replace(/"/g, '""')}"`;
  return [
    headers.map((header) => escapeCell(header.label)).join(','),
    ...rows.map((row) => headers.map((header) => escapeCell(header.get(row))).join(',')),
  ].join('\n');
}

function downloadText(filename, content, type = 'text/plain') {
  const blob = new Blob([content], { type: `${type};charset=utf-8` });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 0);
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

function parseWordlistText(text) {
  return String(text || '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
}

function validateInteger(value, min, max) {
  const parsed = Number(value);
  return Number.isInteger(parsed) && parsed >= min && parsed <= max;
}

function validateIpAddress(value) {
  return /^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.|$)){4}$/.test(String(value || '').trim());
}

function validateDomain(value) {
  return /^(?=.{1,253}$)(?:[a-z0-9-]+\.)+[a-z]{2,}$/i.test(String(value || '').trim());
}

function getPortscanFormState() {
  return {
    target: $('#scanTarget').value.trim(),
    startPort: Number($('#startPort').value),
    endPort: Number($('#endPort').value),
    timeout: Number($('#timeout').value),
    concurrency: Number($('#concurrency').value),
    streamMode: $('#streamMode').checked,
  };
}

function getSubdomainFormState() {
  return {
    domain: $('#subdomainDomain').value.trim().toLowerCase().replace(/\.$/, ''),
    useCrtSh: $('#subdomainUseCrtSh').checked,
    useBruteforce: $('#subdomainUseBruteforce').checked,
    concurrency: Number($('#subdomainConcurrency').value),
    timeoutMs: Number($('#subdomainTimeout').value),
    wordlistText: $('#subdomainWordlist').value,
  };
}

function getVhostFormState() {
  return {
    targetIp: $('#vhostTargetIp').value.trim(),
    port: Number($('#vhostPort').value),
    ssl: $('#vhostSsl').checked,
    concurrency: Number($('#vhostConcurrency').value),
    timeoutMs: Number($('#vhostTimeout').value),
    wordlistText: $('#vhostWordlist').value,
  };
}

function updateHistory(entry) {
  const next = [entry, ...appState.history].slice(0, 25);
  setState({ history: next });
}

function applyTheme() {
  document.body.dataset.theme = appState.theme;
  if (refs.themeToggle) {
    refs.themeToggle.textContent = appState.theme === 'dark' ? 'Light Mode' : 'Dark Mode';
  }
}

function renderTabs() {
  $all('[data-tab]').forEach((button) => {
    button.classList.toggle('active', button.dataset.tab === appState.currentTab);
  });
  $all('[data-pane]').forEach((pane) => {
    pane.classList.toggle('active', pane.dataset.pane === appState.currentTab);
  });
}

function renderPortscan() {
  const { portscan } = appState;
  if (refs.scanTarget) refs.scanTarget.value = portscan.config.target;
  if (refs.startPort) refs.startPort.value = portscan.config.startPort;
  if (refs.endPort) refs.endPort.value = portscan.config.endPort;
  if (refs.timeout) refs.timeout.value = portscan.config.timeout;
  if (refs.concurrency) refs.concurrency.value = portscan.config.concurrency;
  if (refs.streamMode) refs.streamMode.checked = Boolean(portscan.config.streamMode);
  if (refs.scanStatus) {
    refs.scanStatus.textContent = portscan.scanning ? 'Scanning' : 'Ready';
  }
  if (refs.scanError) {
    refs.scanError.textContent = portscan.error || '';
    refs.scanError.hidden = !portscan.error;
  }
  if (refs.scanButton) refs.scanButton.disabled = portscan.scanning;
  if (refs.scanCancelButton) refs.scanCancelButton.disabled = !portscan.scanning;

  if (refs.scanProgress) {
    if (portscan.progress) {
      refs.scanProgress.hidden = false;
      const progress = Math.max(0, Math.min(100, Math.round((portscan.progress.scanned / portscan.progress.total) * 100)));
      refs.scanProgressBar.style.width = `${progress}%`;
      refs.scanProgressLabel.textContent = `${portscan.progress.scanned} / ${portscan.progress.total} ports`;
    } else {
      refs.scanProgress.hidden = true;
      refs.scanProgressBar.style.width = '0%';
      refs.scanProgressLabel.textContent = '';
    }
  }

  renderSummaryCards('scanSummaryCards', portscan.results, 'scan');
  renderPortscanResults();
}

function renderSummaryCards(containerId, results, kind) {
  const container = document.getElementById(containerId);
  if (!container) {
    return;
  }

  if (!results) {
    container.innerHTML = `<div class="empty-state">${kind === 'scan' ? 'Run a scan to see live summary data.' : 'Run discovery to populate the summary.'}</div>`;
    return;
  }

  const cards = [];
  if (kind === 'scan') {
    cards.push(
      { label: 'Target', value: results.target },
      { label: 'Ports Scanned', value: results.totalScanned },
      { label: 'Open Ports', value: results.openPorts.length },
      { label: 'Duration', value: formatDuration(results.durationMs) },
    );
  } else if (kind === 'subdomain') {
    cards.push(
      { label: 'Domain', value: results.domain },
      { label: 'Candidates', value: results.stats.totalCandidates },
      { label: 'Resolved', value: results.found.length },
      { label: 'Duration', value: formatDuration(results.stats.durationMs) },
    );
  } else if (kind === 'vhost') {
    cards.push(
      { label: 'Target IP', value: results.targetIp },
      { label: 'Ports Checked', value: results.stats.totalTested },
      { label: 'VHosts Found', value: results.found.length },
      { label: 'Duration', value: formatDuration(results.stats.durationMs) },
    );
  }

  container.innerHTML = cards.map((card) => `
    <article class="summary-card compact">
      <span>${escapeHtml(card.label)}</span>
      <strong>${escapeHtml(card.value)}</strong>
    </article>
  `).join('');
}

function renderPortscanResults() {
  const tableBody = refs.scanBody;
  if (!tableBody) {
    return;
  }

  const rows = (appState.portscan.results?.allResults || []).filter((row) => row.status === 'open');
  if (rows.length === 0) {
    tableBody.innerHTML = '<tr><td colspan="4"><div class="empty-state inline">No open ports found yet.</div></td></tr>';
    return;
  }

  tableBody.innerHTML = rows.map((row) => `
    <tr class="row-open">
      <td>${escapeHtml(row.port)}</td>
      <td><span class="status-pill open">open</span></td>
      <td>${escapeHtml(row.service || 'Unknown')}</td>
      <td>${escapeHtml(row.status === 'open' ? 'Responding' : 'No response')}</td>
    </tr>
  `).join('');
}

function renderSubdomain() {
  const { subdomain } = appState;
  if (refs.subdomainDomain) refs.subdomainDomain.value = subdomain.config.domain;
  if (refs.subdomainUseCrtSh) refs.subdomainUseCrtSh.checked = subdomain.config.useCrtSh;
  if (refs.subdomainUseBruteforce) refs.subdomainUseBruteforce.checked = subdomain.config.useBruteforce;
  if (refs.subdomainConcurrency) refs.subdomainConcurrency.value = subdomain.config.concurrency;
  if (refs.subdomainTimeout) refs.subdomainTimeout.value = subdomain.config.timeoutMs;
  if (refs.subdomainWordlist) refs.subdomainWordlist.value = subdomain.wordlistText;
  if (refs.subdomainStatus) refs.subdomainStatus.textContent = subdomain.scanning ? 'Discovering' : 'Ready';
  if (refs.subdomainError) {
    refs.subdomainError.textContent = subdomain.error || '';
    refs.subdomainError.hidden = !subdomain.error;
  }
  if (refs.subdomainStartButton) refs.subdomainStartButton.disabled = subdomain.scanning;
  if (refs.subdomainCancelButton) refs.subdomainCancelButton.disabled = !subdomain.scanning;
  renderSummaryCards('subdomainSummaryCards', subdomain.results, 'subdomain');
  renderSubdomainResults();
}

function renderSubdomainResults() {
  const body = refs.subdomainBody;
  if (!body) {
    return;
  }

  const rows = appState.subdomain.results?.found || [];
  if (rows.length === 0) {
    body.innerHTML = '<tr><td colspan="3"><div class="empty-state inline">No subdomains discovered yet.</div></td></tr>';
    return;
  }

  body.innerHTML = rows.map((row) => `
    <tr>
      <td>${escapeHtml(row.subdomain)}</td>
      <td>${escapeHtml(row.ips.join(', '))}</td>
      <td>${escapeHtml(row.ips.length)}</td>
    </tr>
  `).join('');
}

function renderVhost() {
  const { vhost } = appState;
  if (refs.vhostTargetIp) refs.vhostTargetIp.value = vhost.config.targetIp;
  if (refs.vhostPort) refs.vhostPort.value = vhost.config.port;
  if (refs.vhostSsl) refs.vhostSsl.checked = vhost.config.ssl;
  if (refs.vhostConcurrency) refs.vhostConcurrency.value = vhost.config.concurrency;
  if (refs.vhostTimeout) refs.vhostTimeout.value = vhost.config.timeoutMs;
  if (refs.vhostWordlist) refs.vhostWordlist.value = vhost.wordlistText;
  if (refs.vhostStatus) refs.vhostStatus.textContent = vhost.scanning ? 'Probing' : 'Ready';
  if (refs.vhostError) {
    refs.vhostError.textContent = vhost.error || '';
    refs.vhostError.hidden = !vhost.error;
  }
  if (refs.vhostStartButton) refs.vhostStartButton.disabled = vhost.scanning;
  if (refs.vhostCancelButton) refs.vhostCancelButton.disabled = !vhost.scanning;
  renderSummaryCards('vhostSummaryCards', vhost.results, 'vhost');
  renderVhostResults();
}

function renderVhostResults() {
  const body = refs.vhostBody;
  if (!body) {
    return;
  }

  const rows = appState.vhost.results?.found || [];
  if (rows.length === 0) {
    body.innerHTML = '<tr><td colspan="6"><div class="empty-state inline">No virtual hosts discovered yet.</div></td></tr>';
    return;
  }

  body.innerHTML = rows.map((row) => `
    <tr>
      <td>${escapeHtml(row.hostname)}</td>
      <td>${escapeHtml(row.statusCode)}</td>
      <td>${escapeHtml(row.confidence)}</td>
      <td>${escapeHtml(row.title || '—')}</td>
      <td>${escapeHtml(row.serverHeader || '—')}</td>
      <td>${escapeHtml(row.responseTimeMs)}ms</td>
    </tr>
  `).join('');
}

function renderHistory() {
  if (!refs.historyList) {
    return;
  }

  if (appState.history.length === 0) {
    refs.historyList.innerHTML = '<div class="empty-state">No scans or discovery jobs have been run yet.</div>';
    return;
  }

  refs.historyList.innerHTML = appState.history.map((entry, index) => `
    <article class="history-item">
      <div>
        <strong>${escapeHtml(entry.type)}</strong>
        <p>${escapeHtml(entry.title)}</p>
      </div>
      <div class="history-meta">
        <span>${escapeHtml(entry.summary)}</span>
        <time>${escapeHtml(formatTimestamp(entry.timestamp))}</time>
      </div>
      <button class="ghost-button history-action" type="button" data-history-index="${index}">Restore</button>
    </article>
  `).join('');
}

function render() {
  applyTheme();
  renderTabs();
  renderPortscan();
  renderSubdomain();
  renderVhost();
  renderHistory();
}

function setPortscanRunning(value) {
  setState({
    portscan: {
      ...appState.portscan,
      scanning: value,
      error: value ? '' : appState.portscan.error,
    },
  });
}

function setSubdomainRunning(value) {
  setState({
    subdomain: {
      ...appState.subdomain,
      scanning: value,
      error: value ? '' : appState.subdomain.error,
    },
  });
}

function setVhostRunning(value) {
  setState({
    vhost: {
      ...appState.vhost,
      scanning: value,
      error: value ? '' : appState.vhost.error,
    },
  });
}

async function startPortscanBatch(config) {
  portscanAbortController = new AbortController();
  setPortscanRunning(true);

  try {
    const response = await fetch('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(config),
      signal: portscanAbortController.signal,
    });

    const payload = await response.json();
    if (!response.ok) {
      throw new Error(payload.error || 'Scan failed.');
    }

    const results = {
      target: payload.target,
      totalScanned: payload.totalScanned,
      openPorts: payload.openPorts || [],
      allResults: payload.allResults || [],
      durationMs: payload.durationMs || 0,
    };

    setState({
      portscan: {
        ...appState.portscan,
        config: config,
        scanning: false,
        progress: null,
        results,
        error: '',
      },
    });

    updateHistory({
      type: 'Port Scan',
      title: config.target,
      summary: `${results.openPorts.length} open of ${results.totalScanned} ports`,
      timestamp: Date.now(),
    });
  } catch (error) {
    if (error.name !== 'AbortError') {
      setState({
        portscan: {
          ...appState.portscan,
          scanning: false,
          error: error.message || 'Failed to run scan.',
        },
      });
    } else {
      setPortscanRunning(false);
    }
  } finally {
    portscanAbortController = null;
  }
}

async function startPortscanStream(config) {
  setPortscanRunning(true);
  portscanEventSource = new EventSource(`/api/scan/stream?${new URLSearchParams({
    target: config.target,
    startPort: String(config.startPort),
    endPort: String(config.endPort),
    timeout: String(config.timeout),
    concurrency: String(config.concurrency),
  }).toString()}`);

  const progress = { scanned: 0, total: Math.max(1, config.endPort - config.startPort + 1) };

  portscanEventSource.onmessage = (event) => {
    const payload = JSON.parse(event.data);
    if (payload.type === 'progress') {
      progress.scanned = payload.scanned;
      progress.total = payload.total;
      setState({
        portscan: {
          ...appState.portscan,
          config,
          scanning: true,
          progress: { ...progress },
        },
      });
      return;
    }

    if (payload.type === 'done') {
      const results = {
        target: payload.target,
        totalScanned: payload.totalScanned,
        openPorts: payload.openPorts || [],
        allResults: payload.allResults || [],
        durationMs: payload.durationMs || 0,
      };

      setState({
        portscan: {
          ...appState.portscan,
          config,
          scanning: false,
          progress: null,
          results,
          error: '',
        },
      });

      updateHistory({
        type: 'Port Scan',
        title: config.target,
        summary: `${results.openPorts.length} open of ${results.totalScanned} ports`,
        timestamp: Date.now(),
      });

      if (portscanEventSource) {
        portscanEventSource.close();
        portscanEventSource = null;
      }
      return;
    }

    if (payload.type === 'error') {
      setState({
        portscan: {
          ...appState.portscan,
          scanning: false,
          progress: null,
          error: payload.message || 'Streaming scan failed.',
        },
      });
      if (portscanEventSource) {
        portscanEventSource.close();
        portscanEventSource = null;
      }
    }
  };

  portscanEventSource.onerror = () => {
    if (appState.portscan.scanning) {
      setState({
        portscan: {
          ...appState.portscan,
          scanning: false,
          progress: null,
          error: 'Streaming connection lost.',
        },
      });
    }
    if (portscanEventSource) {
      portscanEventSource.close();
      portscanEventSource = null;
    }
  };
}

function cancelPortscan() {
  if (portscanEventSource) {
    portscanEventSource.close();
    portscanEventSource = null;
  }
  if (portscanAbortController) {
    portscanAbortController.abort();
    portscanAbortController = null;
  }
  setState({
    portscan: {
      ...appState.portscan,
      scanning: false,
      progress: null,
      error: 'Scan cancelled.',
    },
  });
}

async function submitPortscan(event) {
  event.preventDefault();
  if (appState.portscan.scanning) {
    return;
  }

  const config = getPortscanFormState();
  if (!config.target) {
    setState({ portscan: { ...appState.portscan, error: 'Target host is required.' } });
    return;
  }
  if (!validateInteger(config.startPort, 1, 65535) || !validateInteger(config.endPort, 1, 65535) || config.startPort > config.endPort) {
    setState({ portscan: { ...appState.portscan, error: 'Port range is invalid.' } });
    return;
  }
  if (!validateInteger(config.timeout, 100, 10000) || !validateInteger(config.concurrency, 1, 500)) {
    setState({ portscan: { ...appState.portscan, error: 'Timeout or concurrency is out of range.' } });
    return;
  }

  setState({
    portscan: {
      ...appState.portscan,
      config,
      error: '',
      progress: null,
      results: null,
    },
  });

  if (config.streamMode) {
    await startPortscanStream(config);
  } else {
    await startPortscanBatch(config);
  }
}

function exportPortscanJson() {
  const results = appState.portscan.results;
  if (!results) return;
  downloadText(`portscan-${results.target}.json`, JSON.stringify(results, null, 2), 'application/json');
}

function exportPortscanCsv() {
  const results = appState.portscan.results;
  if (!results) return;
  const csv = buildCsv(results.allResults, [
    { label: 'Port', get: (row) => row.port },
    { label: 'Status', get: (row) => row.status },
    { label: 'Service', get: (row) => row.service || '' },
  ]);
  downloadText(`portscan-${results.target}.csv`, csv, 'text/csv');
}

async function copyPortscanSummary() {
  const results = appState.portscan.results;
  if (!results) return;
  const text = `${results.target}: ${results.openPorts.length} open ports out of ${results.totalScanned} scanned.`;
  await copyText(text);
}

async function submitSubdomain(event) {
  event.preventDefault();
  if (appState.subdomain.scanning) {
    return;
  }

  const config = getSubdomainFormState();
  if (!validateDomain(config.domain)) {
    setState({ subdomain: { ...appState.subdomain, error: 'Enter a valid domain name.' } });
    return;
  }
  if (!validateInteger(config.concurrency, 1, 500) || !validateInteger(config.timeoutMs, 100, 30000)) {
    setState({ subdomain: { ...appState.subdomain, error: 'Concurrency or timeout is out of range.' } });
    return;
  }
  if (!config.useCrtSh && !config.useBruteforce) {
    setState({ subdomain: { ...appState.subdomain, error: 'Enable crt.sh or brute-force discovery.' } });
    return;
  }

  const wordlist = parseWordlistText(config.wordlistText);
  subdomainAbortController = new AbortController();
  setSubdomainRunning(true);

  try {
    const response = await fetch('/api/subdomains', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        domain: config.domain,
        useCrtSh: config.useCrtSh,
        useBruteforce: config.useBruteforce,
        concurrency: config.concurrency,
        timeoutMs: config.timeoutMs,
        wordlist: wordlist.length > 0 ? wordlist : undefined,
      }),
      signal: subdomainAbortController.signal,
    });

    const payload = await response.json();
    if (!response.ok) {
      throw new Error(payload.error || 'Discovery failed.');
    }

    setState({
      subdomain: {
        ...appState.subdomain,
        config,
        wordlistText: config.wordlistText,
        scanning: false,
        results: payload,
        error: '',
      },
    });

    updateHistory({
      type: 'Subdomain Discovery',
      title: config.domain,
      summary: `${payload.found.length} resolved subdomains`,
      timestamp: Date.now(),
    });
  } catch (error) {
    if (error.name !== 'AbortError') {
      setState({
        subdomain: {
          ...appState.subdomain,
          scanning: false,
          error: error.message || 'Discovery failed.',
        },
      });
    } else {
      setSubdomainRunning(false);
    }
  } finally {
    subdomainAbortController = null;
  }
}

function cancelSubdomain() {
  if (subdomainAbortController) {
    subdomainAbortController.abort();
    subdomainAbortController = null;
  }
  setState({
    subdomain: {
      ...appState.subdomain,
      scanning: false,
      error: 'Discovery cancelled.',
    },
  });
}

function exportSubdomainJson() {
  const results = appState.subdomain.results;
  if (!results) return;
  downloadText(`subdomains-${results.domain}.json`, JSON.stringify(results, null, 2), 'application/json');
}

function exportSubdomainCsv() {
  const results = appState.subdomain.results;
  if (!results) return;
  const csv = buildCsv(results.found, [
    { label: 'Subdomain', get: (row) => row.subdomain },
    { label: 'IPs', get: (row) => row.ips.join(', ') },
    { label: 'IP Count', get: (row) => row.ips.length },
  ]);
  downloadText(`subdomains-${results.domain}.csv`, csv, 'text/csv');
}

async function copySubdomainSummary() {
  const results = appState.subdomain.results;
  if (!results) return;
  const text = `${results.domain}: ${results.found.length} resolved subdomains from ${results.stats.totalCandidates} candidates.`;
  await copyText(text);
}

async function submitVhost(event) {
  event.preventDefault();
  if (appState.vhost.scanning) {
    return;
  }

  const config = getVhostFormState();
  if (!validateIpAddress(config.targetIp)) {
    setState({ vhost: { ...appState.vhost, error: 'Enter a valid target IP address.' } });
    return;
  }
  if (!validateInteger(config.port, 1, 65535) || !validateInteger(config.concurrency, 1, 500) || !validateInteger(config.timeoutMs, 100, 5000)) {
    setState({ vhost: { ...appState.vhost, error: 'Port, concurrency, or timeout is out of range.' } });
    return;
  }

  const wordlist = parseWordlistText(config.wordlistText);
  vhostAbortController = new AbortController();
  setVhostRunning(true);

  try {
    const response = await fetch('/api/vhosts', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        targetIp: config.targetIp,
        port: config.port,
        ssl: config.ssl,
        concurrency: config.concurrency,
        timeoutMs: config.timeoutMs,
        wordlist: wordlist.length > 0 ? wordlist : undefined,
      }),
      signal: vhostAbortController.signal,
    });

    const payload = await response.json();
    if (!response.ok) {
      throw new Error(payload.error || 'Discovery failed.');
    }

    setState({
      vhost: {
        ...appState.vhost,
        config,
        wordlistText: config.wordlistText,
        scanning: false,
        results: payload,
        error: '',
      },
    });

    updateHistory({
      type: 'Virtual Host Discovery',
      title: config.targetIp,
      summary: `${payload.found.length} candidates on port ${config.port}`,
      timestamp: Date.now(),
    });
  } catch (error) {
    if (error.name !== 'AbortError') {
      setState({
        vhost: {
          ...appState.vhost,
          scanning: false,
          error: error.message || 'Discovery failed.',
        },
      });
    } else {
      setVhostRunning(false);
    }
  } finally {
    vhostAbortController = null;
  }
}

function cancelVhost() {
  if (vhostAbortController) {
    vhostAbortController.abort();
    vhostAbortController = null;
  }
  setState({
    vhost: {
      ...appState.vhost,
      scanning: false,
      error: 'Discovery cancelled.',
    },
  });
}

function exportVhostJson() {
  const results = appState.vhost.results;
  if (!results) return;
  downloadText(`vhosts-${results.targetIp}.json`, JSON.stringify(results, null, 2), 'application/json');
}

function exportVhostCsv() {
  const results = appState.vhost.results;
  if (!results) return;
  const csv = buildCsv(results.found, [
    { label: 'Hostname', get: (row) => row.hostname },
    { label: 'Status Code', get: (row) => row.statusCode },
    { label: 'Confidence', get: (row) => row.confidence },
    { label: 'Title', get: (row) => row.title || '' },
    { label: 'Server Header', get: (row) => row.serverHeader || '' },
  ]);
  downloadText(`vhosts-${results.targetIp}.csv`, csv, 'text/csv');
}

async function copyVhostSummary() {
  const results = appState.vhost.results;
  if (!results) return;
  const text = `${results.targetIp}:${results.port} -> ${results.found.length} likely vhosts.`;
  await copyText(text);
}

function restoreHistory(index) {
  const entry = appState.history[index];
  if (!entry) return;

  if (entry.type === 'Port Scan') {
    setState({ currentTab: 'portscan' });
    $('#scanTarget').value = entry.title;
  }
  if (entry.type === 'Subdomain Discovery') {
    setState({ currentTab: 'subdomain' });
    $('#subdomainDomain').value = entry.title;
  }
  if (entry.type === 'Virtual Host Discovery') {
    setState({ currentTab: 'vhost' });
    $('#vhostTargetIp').value = entry.title;
  }
}

function syncFormConfig() {
  const portscan = getPortscanFormState();
  const subdomain = getSubdomainFormState();
  const vhost = getVhostFormState();

  appState = {
    ...appState,
    portscan: { ...appState.portscan, config: portscan },
    subdomain: { ...appState.subdomain, config: subdomain, wordlistText: subdomain.wordlistText },
    vhost: { ...appState.vhost, config: vhost, wordlistText: vhost.wordlistText },
  };

  saveJson(STORAGE_KEYS.portscanConfig, appState.portscan.config);
  saveJson(STORAGE_KEYS.subdomainConfig, appState.subdomain.config);
  saveJson(STORAGE_KEYS.vhostConfig, appState.vhost.config);
  saveText(STORAGE_KEYS.subdomainWordlist, appState.subdomain.wordlistText || '');
  saveText(STORAGE_KEYS.vhostWordlist, appState.vhost.wordlistText || '');
}

function wireEvents() {
  $all('[data-tab]').forEach((button) => {
    button.addEventListener('click', () => setState({ currentTab: button.dataset.tab }));
  });

  refs.themeToggle.addEventListener('click', () => {
    setState({ theme: appState.theme === 'dark' ? 'light' : 'dark' });
  });

  refs.portscanForm.addEventListener('submit', submitPortscan);
  refs.scanCancelButton.addEventListener('click', cancelPortscan);
  refs.scanExportJson.addEventListener('click', exportPortscanJson);
  refs.scanExportCsv.addEventListener('click', exportPortscanCsv);
  refs.scanCopySummary.addEventListener('click', copyPortscanSummary);

  refs.subdomainForm.addEventListener('submit', submitSubdomain);
  refs.subdomainCancelButton.addEventListener('click', cancelSubdomain);
  refs.subdomainExportJson.addEventListener('click', exportSubdomainJson);
  refs.subdomainExportCsv.addEventListener('click', exportSubdomainCsv);
  refs.subdomainCopySummary.addEventListener('click', copySubdomainSummary);

  refs.vhostForm.addEventListener('submit', submitVhost);
  refs.vhostCancelButton.addEventListener('click', cancelVhost);
  refs.vhostExportJson.addEventListener('click', exportVhostJson);
  refs.vhostExportCsv.addEventListener('click', exportVhostCsv);
  refs.vhostCopySummary.addEventListener('click', copyVhostSummary);

  refs.historyList.addEventListener('click', (event) => {
    const button = event.target.closest('[data-history-index]');
    if (!button) return;
    restoreHistory(Number(button.dataset.historyIndex));
  });

  ['scanTarget', 'startPort', 'endPort', 'timeout', 'concurrency', 'streamMode', 'subdomainDomain', 'subdomainUseCrtSh', 'subdomainUseBruteforce', 'subdomainConcurrency', 'subdomainTimeout', 'subdomainWordlist', 'vhostTargetIp', 'vhostPort', 'vhostSsl', 'vhostConcurrency', 'vhostTimeout', 'vhostWordlist']
    .map((id) => document.getElementById(id))
    .filter(Boolean)
    .forEach((element) => {
      const eventName = element.tagName === 'TEXTAREA' ? 'input' : 'change';
      element.addEventListener(eventName, syncFormConfig);
    });
}

function bootstrapRefs() {
  refs = {
    themeToggle: $('#themeToggle'),
    portscanForm: $('#portscanForm'),
    scanTarget: $('#scanTarget'),
    startPort: $('#startPort'),
    endPort: $('#endPort'),
    timeout: $('#timeout'),
    concurrency: $('#concurrency'),
    streamMode: $('#streamMode'),
    scanStatus: $('#scanStatus'),
    scanError: $('#scanError'),
    scanButton: $('#scanButton'),
    scanCancelButton: $('#scanCancelButton'),
    scanExportJson: $('#scanExportJson'),
    scanExportCsv: $('#scanExportCsv'),
    scanCopySummary: $('#scanCopySummary'),
    scanProgress: $('#scanProgress'),
    scanProgressBar: $('#scanProgressBar'),
    scanProgressLabel: $('#scanProgressLabel'),
    scanSummaryCards: $('#scanSummaryCards'),
    scanBody: $('#scanBody'),
    subdomainForm: $('#subdomainForm'),
    subdomainDomain: $('#subdomainDomain'),
    subdomainUseCrtSh: $('#subdomainUseCrtSh'),
    subdomainUseBruteforce: $('#subdomainUseBruteforce'),
    subdomainConcurrency: $('#subdomainConcurrency'),
    subdomainTimeout: $('#subdomainTimeout'),
    subdomainWordlist: $('#subdomainWordlist'),
    subdomainStatus: $('#subdomainStatus'),
    subdomainError: $('#subdomainError'),
    subdomainStartButton: $('#subdomainStartButton'),
    subdomainCancelButton: $('#subdomainCancelButton'),
    subdomainExportJson: $('#subdomainExportJson'),
    subdomainExportCsv: $('#subdomainExportCsv'),
    subdomainCopySummary: $('#subdomainCopySummary'),
    subdomainSummaryCards: $('#subdomainSummaryCards'),
    subdomainBody: $('#subdomainBody'),
    vhostForm: $('#vhostForm'),
    vhostTargetIp: $('#vhostTargetIp'),
    vhostPort: $('#vhostPort'),
    vhostSsl: $('#vhostSsl'),
    vhostConcurrency: $('#vhostConcurrency'),
    vhostTimeout: $('#vhostTimeout'),
    vhostWordlist: $('#vhostWordlist'),
    vhostStatus: $('#vhostStatus'),
    vhostError: $('#vhostError'),
    vhostStartButton: $('#vhostStartButton'),
    vhostCancelButton: $('#vhostCancelButton'),
    vhostExportJson: $('#vhostExportJson'),
    vhostExportCsv: $('#vhostExportCsv'),
    vhostCopySummary: $('#vhostCopySummary'),
    vhostSummaryCards: $('#vhostSummaryCards'),
    vhostBody: $('#vhostBody'),
    historyList: $('#historyList'),
  };
}

function bootstrap() {
  bootstrapRefs();
  wireEvents();
  render();
}

document.addEventListener('DOMContentLoaded', bootstrap);