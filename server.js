const express = require('express');
const net = require('net');
const dns = require('dns').promises;
const http = require('http');
const https = require('https');
const path = require('path');
const crypto = require('crypto');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const MAX_PORTS_PER_SCAN = Number(process.env.PORTSCAN_MAX_PORTS_PER_SCAN) || 2048;
const MAX_SUBDOMAIN_WORDLIST = Number(process.env.PORTSCAN_MAX_SUBDOMAIN_WORDLIST) || 200;
const MAX_VHOST_WORDLIST = Number(process.env.PORTSCAN_MAX_VHOST_WORDLIST) || 200;
const REQUEST_BODY_LIMIT = process.env.PORTSCAN_BODY_LIMIT || '32kb';
const REQUEST_TIMEOUT_MS = 60000;
const RATE_LIMIT_WINDOW_MS = Number(process.env.PORTSCAN_RATE_LIMIT_WINDOW_MS) || 60000;
const RATE_LIMIT_MAX = Number(process.env.PORTSCAN_RATE_LIMIT_MAX) || 20;
const AUTH_USER = process.env.PORTSCAN_BASIC_AUTH_USER || '';
const AUTH_PASSWORD = process.env.PORTSCAN_BASIC_AUTH_PASSWORD || '';
const AUTH_ENABLED = Boolean(AUTH_USER && AUTH_PASSWORD);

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

const DEFAULT_SUBDOMAIN_WORDLIST = [
  'www', 'mail', 'admin', 'api', 'dev', 'test', 'blog', 'ftp', 'ns1', 'ns2',
  'webmail', 'mysql', 'dashboard', 'cdn', 'static', 'app', 'staging', 'shop',
  'forum', 'support', 'portal', 'm', 'beta', 'old', 'new', 'vpn', 'intranet',
  'secure', 'auth', 'login', 'status', 'help', 'docs', 'files', 'assets', 'images',
  'img', 'video', 'media', 'download', 'uploads', 'cpanel', 'direct', 'gateway',
  'gw', 'smtp', 'imap', 'pop', 'pop3', 'exchange', 'git', 'repo', 'source', 'ci',
  'build', 'jenkins', 'grafana', 'prometheus', 'monitor', 'metrics', 'logs', 'elk',
  'kibana', 'elastic', 'search', 'redis', 'cache', 'queue', 'rabbitmq', 'mq',
  'calendar', 'hr', 'crm', 'erp', 'billing', 'pay', 'payments', 'sandbox', 'uat',
  'demo', 'preview', 'marketing', 'edge', 'origin', 'proxy', 'reverse', 'lb',
  'loadbalancer', 'api1', 'api2', 'api3', 'v1', 'v2', 'v3', 'secure2', 'admin2',
  'test1', 'test2', 'stage', 'staging2',
];

const DEFAULT_VHOST_WORDLIST = [
  'www', 'admin', 'internal', 'mail', 'dev', 'staging', 'test', 'api', 'dashboard',
  'cdn', 'static', 'app', 'shop', 'forum', 'support', 'mysql', 'phpmyadmin',
  'webmail', 'backup', 'proxy', 'portal', 'intranet', 'beta', 'demo', 'preview',
  'secure', 'auth', 'login', 'status', 'help', 'docs', 'files', 'assets', 'images',
  'img', 'video', 'media', 'download', 'uploads', 'git', 'repo', 'source', 'ci',
  'build', 'monitor', 'metrics', 'logs', 'search', 'cache', 'queue',
];

const activeControllers = new Set();
const rateLimitBuckets = new Map();
const REQUEST_LIMITED_PATHS = new Set(['/health']);

function readIntegerEnv(value, fallback) {
  const parsed = Number(value);
  return Number.isInteger(parsed) && parsed > 0 ? parsed : fallback;
}

function getClientIp(req) {
  const forwarded = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  if (forwarded) {
    return forwarded;
  }

  const remoteAddress = req.socket?.remoteAddress || req.ip || 'unknown';
  return remoteAddress.startsWith('::ffff:') ? remoteAddress.slice(7) : remoteAddress;
}

function timingSafeEqualString(left, right) {
  const leftBuffer = Buffer.from(String(left));
  const rightBuffer = Buffer.from(String(right));
  if (leftBuffer.length !== rightBuffer.length) {
    return false;
  }
  return crypto.timingSafeEqual(leftBuffer, rightBuffer);
}

function parseBasicAuthHeader(header) {
  if (!header || !header.startsWith('Basic ')) {
    return null;
  }

  try {
    const decoded = Buffer.from(header.slice(6), 'base64').toString('utf8');
    const separator = decoded.indexOf(':');
    if (separator < 0) {
      return null;
    }

    return {
      username: decoded.slice(0, separator),
      password: decoded.slice(separator + 1),
    };
  } catch {
    return null;
  }
}

function checkBasicAuth(req, res, next) {
  if (!AUTH_ENABLED || REQUEST_LIMITED_PATHS.has(req.path) || req.method === 'OPTIONS') {
    next();
    return;
  }

  const credentials = parseBasicAuthHeader(req.headers.authorization);
  const usernameMatches = credentials && timingSafeEqualString(credentials.username, AUTH_USER);
  const passwordMatches = credentials && timingSafeEqualString(credentials.password, AUTH_PASSWORD);

  if (usernameMatches && passwordMatches) {
    next();
    return;
  }

  res.setHeader('WWW-Authenticate', 'Basic realm="PortScan", charset="UTF-8"');
  res.status(401).json({ error: 'Authentication required.' });
}

function rateLimitRequest(req, res, next) {
  if (REQUEST_LIMITED_PATHS.has(req.path) || req.method === 'OPTIONS') {
    next();
    return;
  }

  const clientIp = getClientIp(req);
  const now = Date.now();

  for (const [bucketIp, bucket] of rateLimitBuckets.entries()) {
    if (now > bucket.resetAt) {
      rateLimitBuckets.delete(bucketIp);
    }
  }

  const bucket = rateLimitBuckets.get(clientIp) || { count: 0, resetAt: now + RATE_LIMIT_WINDOW_MS };

  if (now > bucket.resetAt) {
    bucket.count = 0;
    bucket.resetAt = now + RATE_LIMIT_WINDOW_MS;
  }

  bucket.count += 1;
  rateLimitBuckets.set(clientIp, bucket);

  if (bucket.count > RATE_LIMIT_MAX) {
    res.setHeader('Retry-After', String(Math.ceil((bucket.resetAt - now) / 1000)));
    res.status(429).json({ error: 'Too many requests. Please wait and try again.' });
    return;
  }

  next();
}

function applySecurityHeaders(req, res, next) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  next();
}

function enforceWordlistLimit(wordlist, maxItems, label) {
  if (!Array.isArray(wordlist)) {
    return undefined;
  }

  if (wordlist.length > maxItems) {
    const error = new Error(`${label} must not exceed ${maxItems} entries.`);
    error.statusCode = 400;
    throw error;
  }

  return wordlist;
}

function enforceDiscoveryLimits(body) {
  if (Array.isArray(body.wordlist) && body.wordlist.length > MAX_SUBDOMAIN_WORDLIST) {
    const error = new Error(`wordlist must not exceed ${MAX_SUBDOMAIN_WORDLIST} entries.`);
    error.statusCode = 400;
    throw error;
  }
}

function enforceVhostLimits(body) {
  if (Array.isArray(body.wordlist) && body.wordlist.length > MAX_VHOST_WORDLIST) {
    const error = new Error(`wordlist must not exceed ${MAX_VHOST_WORDLIST} entries.`);
    error.statusCode = 400;
    throw error;
  }
}

function timestamp() {
  return new Date().toISOString();
}

function logError(error) {
  console.error(`[${timestamp()}]`, error);
}

function logWarning(message) {
  console.warn(`[${timestamp()}] ${message}`);
}

function warnOnPublicTarget(target) {
  const normalized = String(target || '').trim();
  if (!normalized) {
    return;
  }

  const isLocalhost = ['localhost', '127.0.0.1', '::1'].includes(normalized.toLowerCase());
  if (isLocalhost) {
    return;
  }

  const ipv4Match = normalized.match(/^([0-9]{1,3})(?:\.([0-9]{1,3})){3}$/);
  if (ipv4Match) {
    const parts = normalized.split('.').map(Number);
    const [a, b] = parts;
    const isPrivate =
      a === 10 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      a === 127;
    if (!isPrivate) {
      logWarning(`Warning: scanning public IP target "${normalized}".`);
    }
    return;
  }

  logWarning(`Warning: scanning non-local target "${normalized}".`);
}

function parseInteger(value) {
  if (typeof value === 'number' && Number.isInteger(value)) {
    return value;
  }
  if (typeof value === 'string' && value.trim() !== '') {
    const parsed = Number(value);
    if (Number.isInteger(parsed)) {
      return parsed;
    }
  }
  return NaN;
}

function isValidDomain(domain) {
  if (typeof domain !== 'string') {
    return false;
  }
  const normalized = domain.trim().toLowerCase().replace(/\.$/, '');
  if (!normalized || normalized.length > 253) {
    return false;
  }
  if (net.isIP(normalized)) {
    return false;
  }
  return /^(?=.{1,253}$)(?:[a-z0-9-]+\.)+[a-z]{2,}$/i.test(normalized);
}

function isValidIpAddress(ipAddress) {
  return net.isIP(String(ipAddress || '').trim()) !== 0;
}

function normalizeWordlist(wordlist, fallbackList) {
  const source = Array.isArray(wordlist) && wordlist.length > 0 ? wordlist : fallbackList;
  const unique = new Set();
  for (const item of source) {
    const value = String(item || '').trim();
    if (value) {
      unique.add(value);
    }
  }
  return Array.from(unique);
}

function validateScanInput(input) {
  const errors = [];
  const target = typeof input.target === 'string' ? input.target.trim() : '';
  const startPort = parseInteger(input.startPort);
  const endPort = parseInteger(input.endPort);
  const timeout = input.timeout === undefined ? 1000 : parseInteger(input.timeout);
  const concurrency = input.concurrency === undefined ? 50 : parseInteger(input.concurrency);

  if (!target) {
    errors.push('Target host must be a non-empty string.');
  }
  if (!Number.isInteger(startPort) || startPort < 1 || startPort > 65535) {
    errors.push('startPort must be an integer between 1 and 65535.');
  }
  if (!Number.isInteger(endPort) || endPort < 1 || endPort > 65535) {
    errors.push('endPort must be an integer between 1 and 65535.');
  }
  if (Number.isInteger(startPort) && Number.isInteger(endPort) && startPort > endPort) {
    errors.push('startPort must be less than or equal to endPort.');
  }
  if (Number.isInteger(startPort) && Number.isInteger(endPort) && endPort - startPort > MAX_PORTS_PER_SCAN) {
    errors.push(`Port range must not exceed ${MAX_PORTS_PER_SCAN} ports.`);
  }
  if (!Number.isInteger(timeout) || timeout < 100 || timeout > 10000) {
    errors.push('timeout must be an integer between 100 and 10000 ms.');
  }
  if (!Number.isInteger(concurrency) || concurrency < 1 || concurrency > 100) {
    errors.push('concurrency must be an integer between 1 and 100.');
  }

  return {
    errors,
    value: { target, startPort, endPort, timeout, concurrency },
  };
}

function bindClientAbort(req, res, controller) {
  req.on('aborted', () => controller.abort());
  res.on('close', () => {
    if (!res.writableEnded) {
      controller.abort();
    }
  });
}

function createOperationController(req, res) {
  const controller = new AbortController();
  activeControllers.add(controller);
  bindClientAbort(req, res, controller);
  return {
    controller,
    cleanup: () => activeControllers.delete(controller),
  };
}

function createAbortError(message = 'Aborted') {
  const error = new Error(message);
  error.name = 'AbortError';
  return error;
}

async function mapWithConcurrency(items, concurrency, iterator, signal) {
  const results = new Array(items.length);
  let index = 0;

  async function worker() {
    while (true) {
      if (signal?.aborted) {
        return;
      }
      const currentIndex = index;
      index += 1;
      if (currentIndex >= items.length) {
        return;
      }
      results[currentIndex] = await iterator(items[currentIndex], currentIndex);
    }
  }

  const workerCount = Math.max(1, Math.min(concurrency, items.length || 1));
  await Promise.all(Array.from({ length: workerCount }, () => worker()));
  return results;
}

function scanPort(host, port, timeout = 1000, signal) {
  return new Promise((resolve) => {
    let settled = false;
    const socket = net.createConnection({ host, port });

    const finish = (status) => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      socket.removeAllListeners();
      socket.destroy();
      if (signal) {
        signal.removeEventListener('abort', onAbort);
      }
      resolve({ port, status });
    };

    const onAbort = () => finish('filtered');
    const timer = setTimeout(() => finish('filtered'), timeout);

    socket.setNoDelay(true);
    socket.setTimeout(timeout);
    socket.once('connect', () => finish('open'));
    socket.once('timeout', () => finish('filtered'));
    socket.once('error', (error) => {
      if (error && error.code === 'ECONNREFUSED') {
        finish('closed');
        return;
      }
      finish('filtered');
    });

    if (signal) {
      if (signal.aborted) {
        finish('filtered');
        return;
      }
      signal.addEventListener('abort', onAbort, { once: true });
    }
  });
}

async function runScan(host, startPort, endPort, timeout, concurrency, options = {}) {
  const signal = options.signal;
  const onProgress = options.onProgress;
  const ports = [];
  for (let port = startPort; port <= endPort; port += 1) {
    ports.push(port);
  }

  const allResults = [];
  const openPorts = [];
  const startedAt = Date.now();
  let scanned = 0;

  for (let index = 0; index < ports.length; index += concurrency) {
    if (signal?.aborted) {
      break;
    }

    const batch = ports.slice(index, index + concurrency);
    const batchResults = await Promise.all(batch.map((port) => scanPort(host, port, timeout, signal)));

    for (const result of batchResults) {
      const service = SERVICE_MAP[result.port] || '';
      const enriched = service ? { ...result, service } : { ...result };
      allResults.push(enriched);
      if (result.status === 'open') {
        openPorts.push(enriched);
      }
      scanned += 1;
      if (typeof onProgress === 'function') {
        onProgress(enriched, scanned, ports.length, openPorts.slice());
      }
    }
  }

  return {
    allResults,
    openPorts,
    durationMs: Date.now() - startedAt,
    totalScanned: allResults.length,
  };
}

function toResponsePayload(target, scanResult) {
  return {
    target,
    totalScanned: scanResult.totalScanned,
    openPorts: scanResult.openPorts,
    allResults: scanResult.allResults,
    durationMs: scanResult.durationMs,
  };
}

function fetchTextWithTimeout(url, timeoutMs, signal) {
  const controller = new AbortController();
  const onAbort = () => controller.abort();

  if (signal) {
    if (signal.aborted) {
      return Promise.reject(createAbortError());
    }
    signal.addEventListener('abort', onAbort, { once: true });
  }

  const timer = setTimeout(() => controller.abort(), timeoutMs);

  return fetch(url, {
    signal: controller.signal,
    headers: {
      'User-Agent': 'PortScan/1.0',
      Accept: 'application/json, text/plain, */*',
    },
  })
    .then((response) => response.text())
    .finally(() => {
      clearTimeout(timer);
      if (signal) {
        signal.removeEventListener('abort', onAbort);
      }
    });
}

function normalizeSubdomainCandidate(candidate, domain) {
  const cleaned = String(candidate || '')
    .trim()
    .toLowerCase()
    .replace(/^\*\./, '')
    .replace(/\.$/, '');

  if (!cleaned || cleaned === domain) {
    return null;
  }
  return cleaned.endsWith(`.${domain}`) ? cleaned : null;
}

function parseCrtShPayload(text, domain) {
  const candidates = new Set();
  if (!text || !text.trim()) {
    return candidates;
  }

  let payload;
  try {
    payload = JSON.parse(text);
  } catch {
    logWarning(`crt.sh response for ${domain} could not be parsed as JSON.`);
    return candidates;
  }

  if (!Array.isArray(payload)) {
    return candidates;
  }

  for (const entry of payload) {
    const rawNames = String(entry?.name_value || '')
      .split(/\r?\n/)
      .map((item) => item.trim())
      .filter(Boolean);
    for (const name of rawNames) {
      const normalized = normalizeSubdomainCandidate(name, domain);
      if (normalized) {
        candidates.add(normalized);
      }
    }
  }

  return candidates;
}

async function resolveHostname(hostname, timeoutMs, signal) {
  if (signal?.aborted) {
    return null;
  }

  let timeoutId;
  let removeAbortListener = () => {};
  const lookupPromise = dns.lookup(hostname, { all: true, verbatim: true });
  const timeoutPromise = new Promise((_, reject) => {
    timeoutId = setTimeout(() => reject(new Error('Timeout exceeded')), timeoutMs);
  });
  const abortPromise = signal
    ? new Promise((_, reject) => {
        const onAbort = () => reject(createAbortError());
        signal.addEventListener('abort', onAbort, { once: true });
        removeAbortListener = () => signal.removeEventListener('abort', onAbort);
      })
    : null;

  try {
    const result = await Promise.race([lookupPromise, timeoutPromise, abortPromise].filter(Boolean));
    return result;
  } catch {
    return null;
  } finally {
    clearTimeout(timeoutId);
    removeAbortListener();
  }
}

function extractTitle(bodyText) {
  const match = bodyText.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  if (!match) {
    return '';
  }
  return match[1].replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim();
}

function probeVirtualHost({ protocol, targetIp, port, hostname, timeoutMs, signal }) {
  return new Promise((resolve) => {
    const client = protocol === 'https:' ? https : http;
    const requestStart = Date.now();
    const chunks = [];
    let settled = false;
    let req;

    const finalize = (result) => {
      if (settled) {
        return;
      }
      settled = true;
      if (signal) {
        signal.removeEventListener('abort', onAbort);
      }
      resolve(result);
    };

    const onAbort = () => {
      if (req) {
        req.destroy(createAbortError());
      }
      finalize(null);
    };

    req = client.request(
      {
        protocol,
        hostname: targetIp,
        port,
        method: 'GET',
        path: '/',
        headers: {
          Host: hostname,
          'User-Agent': 'PortScan/1.0',
          Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        },
        rejectUnauthorized: false,
        signal,
      },
      (response) => {
        response.on('data', (chunk) => chunks.push(chunk));
        response.on('end', () => {
          const bodyBuffer = Buffer.concat(chunks);
          const bodyText = bodyBuffer.toString('utf8');
          finalize({
            statusCode: response.statusCode || 0,
            contentLength: bodyBuffer.length,
            responseTimeMs: Date.now() - requestStart,
            serverHeader: String(response.headers.server || ''),
            title: extractTitle(bodyText),
            bodyText,
          });
        });
      }
    );

    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error('Timeout exceeded'));
      finalize(null);
    });

    req.on('error', () => finalize(null));

    if (signal) {
      if (signal.aborted) {
        onAbort();
        return;
      }
      signal.addEventListener('abort', onAbort, { once: true });
    }

    req.end();
  });
}

function scoreVhostConfidence(result, baseline) {
  if ([200, 301, 302, 401, 403].includes(result.statusCode)) {
    return 'high';
  }

  if (baseline) {
    const lengthDiff = baseline.contentLength > 0
      ? Math.abs(result.contentLength - baseline.contentLength) / baseline.contentLength
      : result.contentLength > 0;

    if (result.title && baseline.title && result.title !== baseline.title && lengthDiff) {
      return 'medium';
    }

    if (lengthDiff && lengthDiff > 0.2) {
      return 'medium';
    }

    if (result.serverHeader && baseline.serverHeader && result.serverHeader !== baseline.serverHeader) {
      return 'low';
    }
  }

  return 'low';
}

function isVhostActive(result, baseline) {
  if (!result) {
    return false;
  }

  if ([200, 301, 302, 401, 403].includes(result.statusCode)) {
    return true;
  }

  if (!baseline) {
    return false;
  }

  const lengthDiff = baseline.contentLength > 0
    ? Math.abs(result.contentLength - baseline.contentLength) / baseline.contentLength
    : result.contentLength > 0;

  if (lengthDiff && lengthDiff > 0.2) {
    return true;
  }

  if (result.title && baseline.title && result.title !== baseline.title) {
    return true;
  }

  if (result.serverHeader && baseline.serverHeader && result.serverHeader !== baseline.serverHeader) {
    return true;
  }

  return false;
}

async function runSubdomainDiscovery({ domain, wordlist, useCrtSh, useBruteforce, concurrency, timeoutMs, signal }) {
  const normalizedDomain = String(domain).trim().toLowerCase().replace(/\.$/, '');
  const candidates = new Set();
  let fromCrtSh = 0;
  let fromBruteforce = 0;

  if (useCrtSh) {
    try {
      const url = new URL('https://crt.sh/');
      url.searchParams.set('q', `%.${normalizedDomain}`);
      url.searchParams.set('output', 'json');
      const text = await fetchTextWithTimeout(url, 10000, signal);
      const crtCandidates = parseCrtShPayload(text, normalizedDomain);
      for (const candidate of crtCandidates) {
        if (!candidates.has(candidate)) {
          candidates.add(candidate);
          fromCrtSh += 1;
        }
      }
    } catch {
      logWarning(`crt.sh lookup failed for ${normalizedDomain}; continuing with brute-force.`);
    }
  }

  if (useBruteforce) {
    const prefixes = normalizeWordlist(wordlist, DEFAULT_SUBDOMAIN_WORDLIST);
    for (const prefix of prefixes) {
      const candidate = `${prefix}.${normalizedDomain}`.toLowerCase();
      if (!candidates.has(candidate)) {
        candidates.add(candidate);
        fromBruteforce += 1;
      }
    }
  }

  const lookupTimeout = Math.min(Math.max(timeoutMs, 100), 30000);
  const candidatesArray = Array.from(candidates).sort((left, right) => left.localeCompare(right));
  const resolved = await mapWithConcurrency(
    candidatesArray,
    concurrency,
    async (candidate) => {
      if (signal?.aborted) {
        return null;
      }
      const lookupResults = await resolveHostname(candidate, lookupTimeout, signal);
      if (!lookupResults || lookupResults.length === 0) {
        return null;
      }
      const ips = Array.from(new Set(lookupResults.map((item) => item.address))).sort((left, right) => left.localeCompare(right));
      return ips.length > 0 ? { subdomain: candidate, ips } : null;
    },
    signal
  );

  const found = resolved.filter(Boolean).sort((left, right) => left.subdomain.localeCompare(right.subdomain));
  return {
    domain: normalizedDomain,
    found,
    stats: {
      totalCandidates: candidatesArray.length,
      resolved: found.length,
      fromCrtSh,
      fromBruteforce,
      durationMs: 0,
    },
  };
}

async function runVhostDiscovery({ targetIp, port, ssl, wordlist, concurrency, timeoutMs, signal }) {
  const protocol = ssl ? 'https:' : 'http:';
  const hosts = normalizeWordlist(wordlist, DEFAULT_VHOST_WORDLIST);
  const baseTimeout = Math.min(Math.max(timeoutMs, 100), 5000);

  const baseline = await probeVirtualHost({
    protocol,
    targetIp,
    port,
    hostname: targetIp,
    timeoutMs: baseTimeout,
    signal,
  });

  const results = await mapWithConcurrency(
    hosts,
    concurrency,
    async (hostname) => {
      if (signal?.aborted) {
        return null;
      }
      const result = await probeVirtualHost({
        protocol,
        targetIp,
        port,
        hostname,
        timeoutMs: baseTimeout,
        signal,
      });
      if (!isVhostActive(result, baseline)) {
        return null;
      }
      return {
        hostname,
        statusCode: result.statusCode,
        contentLength: result.contentLength,
        responseTimeMs: result.responseTimeMs,
        serverHeader: result.serverHeader,
        title: result.title,
        confidence: scoreVhostConfidence(result, baseline),
      };
    },
    signal
  );

  const found = results.filter(Boolean).sort((left, right) => left.hostname.localeCompare(right.hostname));
  return {
    targetIp,
    port,
    ssl,
    found,
    stats: {
      totalTested: hosts.length,
      active: found.length,
      durationMs: 0,
    },
  };
}

function sendJsonError(res, statusCode, message) {
  res.status(statusCode).json({ error: message });
}

app.use(applySecurityHeaders);
app.use(rateLimitRequest);
app.use(checkBasicAuth);

app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  if (req.method === 'OPTIONS') {
    res.sendStatus(204);
    return;
  }
  next();
});

app.use(express.json({ limit: REQUEST_BODY_LIMIT }));
app.use(express.static(path.join(__dirname, 'public')));

app.get('/health', (req, res) => {
  try {
    res.json({ status: 'ok', uptime: Math.round(process.uptime()) });
  } catch (error) {
    logError(error);
    sendJsonError(res, 500, 'Failed to read health status.');
  }
});

app.get('/api/services', (req, res) => {
  try {
    res.json(SERVICE_MAP);
  } catch (error) {
    logError(error);
    sendJsonError(res, 500, 'Failed to load services.');
  }
});

app.post('/api/scan', async (req, res) => {
  const { controller, cleanup } = createOperationController(req, res);
  const startedAt = Date.now();

  try {
    const validation = validateScanInput(req.body || {});
    if (validation.errors.length > 0) {
      sendJsonError(res, 400, validation.errors.join(' '));
      return;
    }

    const { target, startPort, endPort, timeout, concurrency } = validation.value;
    warnOnPublicTarget(target);

    const scanResult = await runScan(target, startPort, endPort, timeout, concurrency, {
      signal: controller.signal,
    });

    if (controller.signal.aborted) {
      if (!res.headersSent) {
        sendJsonError(res, 499, 'Scan cancelled.');
      }
      return;
    }

    res.json({
      ...toResponsePayload(target, scanResult),
      durationMs: Date.now() - startedAt,
    });
  } catch (error) {
    logError(error);
    if (!res.headersSent) {
      sendJsonError(res, 500, error.message || 'Failed to complete scan.');
    }
  } finally {
    cleanup();
  }
});

app.get('/api/scan/stream', async (req, res) => {
  const validation = validateScanInput(req.query || {});
  if (validation.errors.length > 0) {
    sendJsonError(res, 400, validation.errors.join(' '));
    return;
  }

  const { target, startPort, endPort, timeout, concurrency } = validation.value;
  warnOnPublicTarget(target);

  const { controller, cleanup } = createOperationController(req, res);
  const startedAt = Date.now();

  res.status(200);
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders();

  const writeEvent = (payload) => {
    if (controller.signal.aborted || res.writableEnded) {
      return;
    }
    res.write(`data: ${JSON.stringify(payload)}\n\n`);
  };

  try {
    const scanResult = await runScan(target, startPort, endPort, timeout, concurrency, {
      signal: controller.signal,
      onProgress: (result, scanned, total) => {
        writeEvent({
          type: 'progress',
          port: result.port,
          status: result.status,
          scanned,
          total,
          service: result.service || '',
        });
      },
    });

    if (controller.signal.aborted) {
      if (!res.writableEnded) {
        res.end();
      }
      return;
    }

    writeEvent({
      type: 'done',
      target,
      openPorts: scanResult.openPorts,
      allResults: scanResult.allResults,
      totalScanned: scanResult.totalScanned,
      durationMs: Date.now() - startedAt,
    });
    res.end();
  } catch (error) {
    logError(error);
    if (!controller.signal.aborted) {
      writeEvent({ type: 'error', message: error.message || 'Scan failed.' });
      res.end();
    }
  } finally {
    cleanup();
  }
});

app.post('/api/subdomains', async (req, res) => {
  const { controller, cleanup } = createOperationController(req, res);
  const startedAt = Date.now();
  const requestTimeout = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

  try {
    const body = req.body || {};
    enforceDiscoveryLimits(body);
    const domain = typeof body.domain === 'string' ? body.domain.trim().toLowerCase().replace(/\.$/, '') : '';
    if (!isValidDomain(domain)) {
      sendJsonError(res, 400, 'domain must be a valid domain name.');
      return;
    }

    const useCrtSh = body.useCrtSh !== false;
    const useBruteforce = body.useBruteforce !== false;
    const concurrency = parseInteger(body.concurrency) || 50;
    const timeoutMs = parseInteger(body.timeoutMs) || 5000;
    if (concurrency < 1 || concurrency > 100) {
      sendJsonError(res, 400, 'concurrency must be between 1 and 100.');
      return;
    }
    if (timeoutMs < 100 || timeoutMs > 30000) {
      sendJsonError(res, 400, 'timeoutMs must be between 100 and 30000.');
      return;
    }

    const discovery = await runSubdomainDiscovery({
      domain,
      wordlist: Array.isArray(body.wordlist) ? body.wordlist : undefined,
      useCrtSh,
      useBruteforce,
      concurrency,
      timeoutMs,
      signal: controller.signal,
    });

    if (controller.signal.aborted) {
      sendJsonError(res, 499, 'Discovery cancelled.');
      return;
    }

    res.json({
      domain,
      found: discovery.found,
      stats: {
        ...discovery.stats,
        durationMs: Date.now() - startedAt,
      },
    });
  } catch (error) {
    logError(error);
    if (!res.headersSent) {
      sendJsonError(res, error.statusCode || 500, error.message || 'Failed to discover subdomains.');
    }
  } finally {
    clearTimeout(requestTimeout);
    cleanup();
  }
});

app.post('/api/vhosts', async (req, res) => {
  const { controller, cleanup } = createOperationController(req, res);
  const startedAt = Date.now();
  const requestTimeout = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

  try {
    const body = req.body || {};
    enforceVhostLimits(body);
    const targetIp = typeof body.targetIp === 'string' ? body.targetIp.trim() : '';
    if (!isValidIpAddress(targetIp)) {
      sendJsonError(res, 400, 'targetIp must be a valid IP address.');
      return;
    }

    const port = parseInteger(body.port) || 80;
    const ssl = Boolean(body.ssl);
    const concurrency = parseInteger(body.concurrency) || 20;
    const timeoutMs = parseInteger(body.timeoutMs) || 3000;
    if (port < 1 || port > 65535) {
      sendJsonError(res, 400, 'port must be between 1 and 65535.');
      return;
    }
    if (concurrency < 1 || concurrency > 50) {
      sendJsonError(res, 400, 'concurrency must be between 1 and 50.');
      return;
    }
    if (timeoutMs < 100 || timeoutMs > 5000) {
      sendJsonError(res, 400, 'timeoutMs must be between 100 and 5000.');
      return;
    }

    const discovery = await runVhostDiscovery({
      targetIp,
      port,
      ssl,
      wordlist: Array.isArray(body.wordlist) ? body.wordlist : undefined,
      concurrency,
      timeoutMs,
      signal: controller.signal,
    });

    if (controller.signal.aborted) {
      sendJsonError(res, 499, 'Discovery cancelled.');
      return;
    }

    res.json({
      targetIp,
      port,
      ssl,
      found: discovery.found,
      stats: {
        ...discovery.stats,
        durationMs: Date.now() - startedAt,
      },
    });
  } catch (error) {
    logError(error);
    if (!res.headersSent) {
      sendJsonError(res, error.statusCode || 500, error.message || 'Failed to discover virtual hosts.');
    }
  } finally {
    clearTimeout(requestTimeout);
    cleanup();
  }
});

app.use((error, req, res, next) => {
  logError(error);
  if (res.headersSent) {
    next(error);
    return;
  }
  sendJsonError(res, 500, 'Unexpected server error.');
});

let server;

function startServer() {
  if (server) {
    return server;
  }

  server = app.listen(PORT, () => {
    console.log(`PortScan running at http://localhost:${PORT}`);
    console.log(`Auth: ${AUTH_ENABLED ? 'enabled' : 'disabled'}, rate limit: ${RATE_LIMIT_MAX}/${RATE_LIMIT_WINDOW_MS}ms, max ports per scan: ${MAX_PORTS_PER_SCAN}`);
  });

  const shutdown = () => {
    console.log('Shutting down server...');
    for (const controller of activeControllers) {
      controller.abort();
    }
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(1), 5000).unref();
  };

  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);

  return server;
}

if (require.main === module) {
  startServer();
}

module.exports = {
  app,
  startServer,
  scanPort,
  runScan,
  SERVICE_MAP,
  DEFAULT_SUBDOMAIN_WORDLIST,
  DEFAULT_VHOST_WORDLIST,
  validateScanInput,
};