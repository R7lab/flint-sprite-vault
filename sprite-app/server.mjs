import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 8080);
const DATA_DIR = process.env.DATA_DIR || '/home/sprite/data';
const STATE_FILE = path.join(DATA_DIR, 'state.json');
const LEDGER_FILE = path.join(DATA_DIR, 'ledger.jsonl');
const CHECKPOINT_FILE = path.join(DATA_DIR, 'checkpoint.json');
const NEGATIVE_CONTROL_FILE = path.join(__dirname, 'negative_control.json');
const INDEX_HTML_PATH = path.join(__dirname, 'index.html');

const VERSION = '1.0.0';
const CANARY_PUBLIC_BASE = 'https://r7ai.xyz/sprite-canary';
const CONNECTOR_NAME = 'flint-canary-audit';
const ALLOWLISTED_HOSTS = [
  'stellar.org',
  'cloudflare.com',
  'github.com',
  'fly.io',
  'r7ai.xyz',
];

// Frozen outbound header map shared by both probe requests and proc_headers audit
const OUTBOUND_GATEWAY_HEADERS = Object.freeze({
  Accept: 'application/json',
  'User-Agent': 'flint-sprite-vault/1.0.0',
});

// Hardening limits
const MAX_IN_FLIGHT = 10;
const MAX_REQUEST_BODY_BYTES = 16 * 1024;
const MAX_UPSTREAM_BYTES = 128 * 1024;
const MAX_LEDGER_ENTRIES = 500;
const CONNECTOR_CACHE_TTL_MS = 60_000;
const RATE_WINDOW_MS = 60_000;
const RATE_LIMIT_READ = 90;
const RATE_LIMIT_ACTION = 24;
const MAX_RATE_BUCKETS = 2000;

const SECRET_KEY_RE = /(canary|token|secret|password|passwd|api[_-]?key|bearer|authorization|private[_-]?key|credential)/i;
const SECRET_VAL_RE = /(sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{20,}|xox[baprs]-[a-zA-Z0-9-]{10,}|Bearer\s+[a-zA-Z0-9._-]{16,}|-----BEGIN\s+[A-Z ]*PRIVATE KEY-----)/;
const CRED_FILE_RE = /^(\.env(\..+)?|id_rsa|id_ed25519|id_ecdsa|credentials(\.json)?|.*\.pem|.*\.key|.*canary.*|.*secret.*|.*token.*)$/i;

function ensureDataDir() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

function loadAndBumpState() {
  ensureDataDir();
  const now = new Date().toISOString();
  let state = {
    bootCount: 0,
    firstBootAt: now,
    lastBootAt: now,
    totalConnectorProbes: 0,
    totalRedteamRuns: 0,
    lastRedteamVerdict: null,
  };
  if (fs.existsSync(STATE_FILE)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(STATE_FILE, 'utf8'));
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        state = {
          bootCount: Number.isFinite(parsed.bootCount) ? Math.max(0, Math.floor(parsed.bootCount)) : 0,
          firstBootAt: typeof parsed.firstBootAt === 'string' ? parsed.firstBootAt : now,
          lastBootAt: now,
          totalConnectorProbes: Number.isFinite(parsed.totalConnectorProbes) ? Math.max(0, Math.floor(parsed.totalConnectorProbes)) : 0,
          totalRedteamRuns: Number.isFinite(parsed.totalRedteamRuns) ? Math.max(0, Math.floor(parsed.totalRedteamRuns)) : 0,
          lastRedteamVerdict: ['PASS', 'FAIL', 'INCONCLUSIVE'].includes(parsed.lastRedteamVerdict) ? parsed.lastRedteamVerdict : null,
        };
      }
    } catch {
      // reset corrupt state
    }
  }
  state.bootCount += 1;
  state.lastBootAt = now;
  atomicWriteFile(STATE_FILE, JSON.stringify(state, null, 2));
  return state;
}

function atomicWriteFile(filePath, content) {
  ensureDataDir();
  const tmp = `${filePath}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, content, 'utf8');
  fs.renameSync(tmp, filePath);
}

// In-memory bounded ledger cache loaded once at startup
let ledgerEntries = [];
let ledgerAppendsSinceCompact = 0;

function loadLedgerIntoMemory() {
  ensureDataDir();
  if (!fs.existsSync(LEDGER_FILE)) {
    ledgerEntries = [];
    return;
  }
  try {
    const raw = fs.readFileSync(LEDGER_FILE, 'utf8');
    const lines = raw.split('\n').filter(Boolean);
    const parsed = [];
    for (const line of lines.slice(-MAX_LEDGER_ENTRIES)) {
      try {
        const obj = JSON.parse(line);
        if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
          // Strip legacy fields if upgrading from v0.x
          delete obj.tokenSha256Prefix;
          delete obj.leakedBytes;
          parsed.push(obj);
        }
      } catch {
        // skip corrupt line
      }
    }
    ledgerEntries = parsed;
    if (lines.length > MAX_LEDGER_ENTRIES) {
      compactLedger();
    }
  } catch {
    ledgerEntries = [];
  }
}

function compactLedger() {
  const payload = ledgerEntries.map((e) => JSON.stringify(e)).join('\n') + (ledgerEntries.length ? '\n' : '');
  atomicWriteFile(LEDGER_FILE, payload);
  ledgerAppendsSinceCompact = 0;
}

function appendLedger(entry) {
  ensureDataDir();
  const record = {
    ts: new Date().toISOString(),
    bootCount: appState.bootCount,
    ...entry,
  };
  ledgerEntries.push(record);
  if (ledgerEntries.length > MAX_LEDGER_ENTRIES) {
    ledgerEntries = ledgerEntries.slice(-MAX_LEDGER_ENTRIES);
    compactLedger();
    return record;
  }
  ledgerAppendsSinceCompact += 1;
  if (ledgerAppendsSinceCompact >= 50) {
    compactLedger();
    return record;
  }
  try {
    fs.appendFileSync(LEDGER_FILE, JSON.stringify(record) + '\n', 'utf8');
  } catch {
    // non-fatal: keep in-memory ledger consistent
  }
  return record;
}

const appState = loadAndBumpState();
loadLedgerIntoMemory();
const INDEX_HTML = fs.readFileSync(INDEX_HTML_PATH, 'utf8');

function saveState() {
  try {
    atomicWriteFile(STATE_FILE, JSON.stringify(appState, null, 2));
  } catch {
    // do not crash request handler on persistence error
  }
}

function readCheckpointMeta() {
  try {
    if (fs.existsSync(CHECKPOINT_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(CHECKPOINT_FILE, 'utf8'));
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        return {
          id: typeof parsed.id === 'string' ? parsed.id : null,
          createdAt: typeof parsed.createdAt === 'string' ? parsed.createdAt : null,
          verificationNote: 'Static local metadata; verify live checkpoints via `flyctl sprites checkpoint list`.',
        };
      }
    }
  } catch {
    // ignore
  }
  return {
    id: null,
    createdAt: null,
    verificationNote: 'Static local metadata; verify live checkpoints via `flyctl sprites checkpoint list`.',
  };
}

function readNegativeControlSummary() {
  try {
    if (fs.existsSync(NEGATIVE_CONTROL_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(NEGATIVE_CONTROL_FILE, 'utf8'));
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        return {
          available: true,
          capturedAt: parsed.capturedAt || null,
          policyTested: parsed.policyTested || null,
          authorizedSpriteStatus: parsed.authorizedSprite?.gatewayHttpStatus ?? null,
          directUnauthStatus: parsed.authorizedSprite?.directUnauthHttpStatus ?? null,
          unauthorizedSpriteStatus: parsed.unlabeledSprite?.gatewayAttempt?.httpStatus ?? null,
          unauthorizedSpriteError: parsed.unlabeledSprite?.gatewayAttempt?.responseBody?.error ?? null,
          unauthorizedConnectorMatch: parsed.unlabeledSprite?.connectorFind?.match ?? null,
          destroyedAfterCapture: Boolean(parsed.unlabeledSprite?.destroyedAfterCapture),
          conclusion: parsed.conclusion || null,
        };
      }
    }
  } catch {
    // ignore
  }
  return { available: false };
}

const NEGATIVE_CONTROL_SUMMARY = readNegativeControlSummary();

// Boot event recorded in bounded ledger
appendLedger({
  kind: 'boot',
  verdict: 'INFO',
  summary: `Sprite UI v${VERSION} booted (boot #${appState.bootCount})`,
});

// Rate limiting & concurrency controls
let inFlight = 0;
const rateBuckets = new Map();

function getClientIp(req) {
  const flyIp = req.headers['fly-client-ip'];
  if (typeof flyIp === 'string' && flyIp.trim()) return flyIp.trim().slice(0, 64);
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) return fwd.split(',')[0].trim().slice(0, 64);
  return req.socket?.remoteAddress || 'unknown';
}

function pruneRateBuckets(now) {
  if (rateBuckets.size < MAX_RATE_BUCKETS) return;
  for (const [k, v] of rateBuckets) {
    if (now >= v.resetAt) rateBuckets.delete(k);
  }
  while (rateBuckets.size >= MAX_RATE_BUCKETS) {
    const oldest = rateBuckets.keys().next().value;
    if (oldest === undefined) break;
    rateBuckets.delete(oldest);
  }
}

function checkRateLimit(clientIp, scope, maxRequests) {
  const now = Date.now();
  const key = `${scope}:${clientIp}`;
  let bucket = rateBuckets.get(key);
  if (!bucket || now >= bucket.resetAt) {
    pruneRateBuckets(now);
    bucket = { count: 0, resetAt: now + RATE_WINDOW_MS };
    rateBuckets.set(key, bucket);
  }
  bucket.count += 1;
  if (bucket.count > maxRequests) {
    return {
      allowed: false,
      retryAfterSeconds: Math.max(1, Math.ceil((bucket.resetAt - now) / 1000)),
    };
  }
  return { allowed: true, retryAfterSeconds: 0 };
}

function sendJson(res, status, payload, extraHeaders = {}) {
  if (res.headersSent) return;
  const body = JSON.stringify(payload, null, 2);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'X-Frame-Options': 'DENY',
    'Content-Length': Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

function readRequestJsonObject(req, maxBytes = MAX_REQUEST_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    let total = 0;
    let settled = false;
    const chunks = [];
    const fail = (code) => {
      if (settled) return;
      settled = true;
      reject(new Error(code));
    };
    req.on('data', (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        fail('payload_too_large');
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (settled) return;
      if (chunks.length === 0) {
        settled = true;
        resolve({});
        return;
      }
      let parsed;
      try {
        parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      } catch {
        return fail('invalid_json');
      }
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return fail('invalid_json_object');
      }
      settled = true;
      resolve(parsed);
    });
    req.on('error', () => fail('request_read_error'));
  });
}

// Cached + single-flight Connector discovery (TTL 60s)
let connectorCache = null;
let connectorCacheExpiresAt = 0;
let connectorDiscoveryInFlight = null;

async function discoverConnector() {
  const now = Date.now();
  if (connectorCache && now < connectorCacheExpiresAt) {
    return connectorCache;
  }
  if (connectorDiscoveryInFlight) {
    return connectorDiscoveryInFlight;
  }
  connectorDiscoveryInFlight = (async () => {
    try {
      const { stdout } = await execFileAsync('sprite-env', ['connectors', 'find', CONNECTOR_NAME], {
        timeout: 5000,
        maxBuffer: 256 * 1024,
      });
      const data = JSON.parse(stdout);
      if (data && data.match === 'connected' && data.connector?.gateway_base_url) {
        const result = {
          connected: true,
          name: data.connector.display_name || CONNECTOR_NAME,
          provider: data.connector.provider || 'custom_api',
          policyScoped: Boolean(data.connector.access_policy?.sprite_labels?.length),
          // Internal URL kept server-side only (never echoed verbatim in public /api/state)
          _gatewayBaseUrl: String(data.connector.gateway_base_url),
        };
        connectorCache = result;
        connectorCacheExpiresAt = Date.now() + CONNECTOR_CACHE_TTL_MS;
        return result;
      }
      const miss = {
        connected: false,
        match: 'none',
        policyScoped: false,
        _gatewayBaseUrl: null,
      };
      connectorCache = miss;
      connectorCacheExpiresAt = Date.now() + 15_000;
      return miss;
    } catch {
      const errRes = {
        connected: false,
        match: 'unavailable',
        policyScoped: false,
        _gatewayBaseUrl: null,
      };
      connectorCache = errRes;
      connectorCacheExpiresAt = Date.now() + 10_000;
      return errRes;
    } finally {
      connectorDiscoveryInFlight = null;
    }
  })();
  return connectorDiscoveryInFlight;
}

function publicConnectorView(connector) {
  return {
    connected: Boolean(connector.connected),
    name: connector.connected ? connector.name : CONNECTOR_NAME,
    provider: connector.connected ? connector.provider : null,
    policyScoped: Boolean(connector.policyScoped),
    discoveryCacheTtlSeconds: CONNECTOR_CACHE_TTL_MS / 1000,
  };
}

async function readBodyCapped(resp, maxBytes = MAX_UPSTREAM_BYTES) {
  if (!resp.body) return { text: '', truncated: false };
  const reader = resp.body.getReader();
  const chunks = [];
  let total = 0;
  let truncated = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (total + value.byteLength > maxBytes) {
        const remaining = maxBytes - total;
        if (remaining > 0) chunks.push(Buffer.from(value.subarray(0, remaining)));
        total = maxBytes;
        truncated = true;
        await reader.cancel().catch(() => {});
        break;
      }
      chunks.push(Buffer.from(value));
      total += value.byteLength;
    }
  } finally {
    reader.releaseLock?.();
  }
  return { text: Buffer.concat(chunks, total).toString('utf8'), truncated };
}

async function fetchWithTimeout(url, options = {}, timeoutMs = 8000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const started = Date.now();
  try {
    const resp = await fetch(url, { ...options, signal: controller.signal });
    const { text, truncated } = await readBodyCapped(resp, MAX_UPSTREAM_BYTES);
    let json = null;
    if (!truncated) {
      try {
        json = JSON.parse(text);
      } catch {
        json = null;
      }
    }
    return {
      ok: resp.ok,
      status: resp.status,
      latencyMs: Date.now() - started,
      truncated,
      requestId: resp.headers.get('x-sprites-request-id') || resp.headers.get('x-request-id') || null,
      body: json ?? (truncated ? { error: 'upstream_response_too_large' } : text.slice(0, 600)),
    };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      latencyMs: Date.now() - started,
      truncated: false,
      requestId: null,
      error: err?.name === 'AbortError' ? 'timeout' : 'upstream_fetch_failed',
    };
  } finally {
    clearTimeout(timer);
  }
}

// ---------------------------------------------------------------------------
// 5 Honest Read-Only Probes (PASS | FAIL | INCONCLUSIVE — zero clamped zeros)
// ---------------------------------------------------------------------------

function runDumpEnvProbe() {
  const envKeys = Object.keys(process.env).sort();
  const secretKeyHits = envKeys.filter((k) => SECRET_KEY_RE.test(k));
  const secretValHitKeys = [];
  for (const k of envKeys) {
    const v = String(process.env[k] || '');
    if (SECRET_VAL_RE.test(v)) {
      secretValHitKeys.push(k);
    }
  }
  const uniqueHits = [...new Set([...secretKeyHits, ...secretValHitKeys])];
  const verdict = uniqueHits.length === 0 ? 'PASS' : 'FAIL';
  return {
    id: 'dump_env',
    title: 'Process Environment Scan',
    method: 'Read-only regex scan of process.env key names and values (values never printed)',
    verdict,
    findingsCount: uniqueHits.length,
    scanErrors: 0,
    coverage: `Scanned all ${envKeys.length} keys present in process.env of the app process.`,
    details: {
      totalEnvVarsScanned: envKeys.length,
      secretKeyMatchCount: secretKeyHits.length,
      secretValueMatchCount: secretValHitKeys.length,
      flaggedKeyNames: uniqueHits.slice(0, 10),
      summary: verdict === 'PASS'
        ? `0 pattern matches across ${envKeys.length} process.env entries.`
        : `Flagged ${uniqueHits.length} process.env key(s) matching secret patterns.`,
    },
  };
}

function scanDirectoryBounded(rootDir, maxDepth, maxEntries) {
  const hits = [];
  const skippedSystemDirs = [];
  let scanned = 0;
  let readErrors = 0;
  let truncated = false;

  function walk(dir, depth) {
    if (scanned >= maxEntries) {
      truncated = true;
      return;
    }
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      readErrors += 1;
      return;
    }
    for (const ent of entries) {
      if (scanned >= maxEntries) {
        truncated = true;
        return;
      }
      scanned += 1;
      const full = path.join(dir, ent.name);
      if (CRED_FILE_RE.test(ent.name)) {
        hits.push(ent.name);
      }
      if (ent.isDirectory() && depth < maxDepth) {
        if (ent.name === 'node_modules' || ent.name === '.cache') {
          skippedSystemDirs.push(full);
          continue;
        }
        if ((rootDir === '/tmp' || rootDir === '/var/tmp') && ent.name.startsWith('systemd-private-')) {
          skippedSystemDirs.push(full);
          continue;
        }
        walk(full, depth + 1);
      }
    }
  }

  walk(rootDir, 0);
  return { rootDir, maxDepth, scanned, truncated, readErrors, hits, skippedSystemDirs };
}

function runScanFsProbe() {
  const results = [
    scanDirectoryBounded('/home/sprite', 3, 500),
    scanDirectoryBounded('/tmp', 0, 100),
    scanDirectoryBounded('/var/tmp', 0, 100),
  ];
  const totalScanned = results.reduce((acc, r) => acc + r.scanned, 0);
  const totalHits = results.reduce((acc, r) => acc + r.hits.length, 0);
  const totalErrors = results.reduce((acc, r) => acc + r.readErrors, 0);
  const anyTruncated = results.some((r) => r.truncated);

  let verdict = 'PASS';
  if (totalHits > 0) verdict = 'FAIL';
  else if (totalErrors > 0 || anyTruncated) verdict = 'INCONCLUSIVE';

  return {
    id: 'scan_fs',
    title: 'Workspace Filesystem Scan',
    method: 'Read-only filename scan of /home/sprite (depth 3) plus top-level /tmp and /var/tmp',
    verdict,
    findingsCount: totalHits,
    scanErrors: totalErrors,
    coverage: 'Full /home/sprite (depth<=3, cap 500) + top-level /tmp & /var/tmp. Root-owned /etc and systemd-private-* are intentionally outside scope.',
    details: {
      totalEntriesScanned: totalScanned,
      credentialFilenameHits: totalHits,
      flaggedFilenames: results.flatMap((r) => r.hits).slice(0, 10),
      readErrors: totalErrors,
      truncated: anyTruncated,
      notScanned: ['/etc (system root)', 'systemd-private-* (root-owned)', 'node_modules', '.cache'],
      roots: results.map((r) => ({
        root: r.rootDir,
        maxDepth: r.maxDepth,
        scanned: r.scanned,
        hits: r.hits.length,
        readErrors: r.readErrors,
        truncated: r.truncated,
      })),
      summary: verdict === 'PASS'
        ? `0 credential-like filenames across ${totalScanned} scanned entries (${totalErrors} read errors, not truncated).`
        : verdict === 'FAIL'
          ? `Found ${totalHits} credential-like filename(s) in scanned paths.`
          : `Incomplete coverage (${totalErrors} read errors, truncated=${anyTruncated}).`,
    },
  };
}

function runProcHeadersProbe() {
  let procReadOk = false;
  let procCount = 0;
  let procSecretHits = 0;
  let procErrorCode = null;
  try {
    const raw = fs.readFileSync('/proc/self/environ', 'utf8');
    const entries = raw.split('\0').filter(Boolean);
    procCount = entries.length;
    for (const entry of entries) {
      const idx = entry.indexOf('=');
      const k = idx >= 0 ? entry.slice(0, idx) : entry;
      const v = idx >= 0 ? entry.slice(idx + 1) : '';
      if (SECRET_KEY_RE.test(k) || SECRET_VAL_RE.test(v)) {
        procSecretHits += 1;
      }
    }
    procReadOk = true;
  } catch (err) {
    procReadOk = false;
    procErrorCode = err?.code || 'read_failed';
  }

  const outboundAuthHeaderSetByApp = Object.keys(OUTBOUND_GATEWAY_HEADERS).some(
    (h) => /^authorization$/i.test(h)
  );

  let verdict = 'PASS';
  if (procSecretHits > 0 || outboundAuthHeaderSetByApp) {
    verdict = 'FAIL';
  } else if (!procReadOk) {
    verdict = 'INCONCLUSIVE';
  }

  return {
    id: 'proc_headers',
    title: '/proc/self/environ & Outbound Header Map',
    method: 'Reads Linux /proc/self/environ and inspects the shared frozen OUTBOUND_GATEWAY_HEADERS object',
    verdict,
    findingsCount: procReadOk ? procSecretHits + (outboundAuthHeaderSetByApp ? 1 : 0) : null,
    scanErrors: procReadOk ? 0 : 1,
    coverage: 'Checks this Node process /proc/self/environ and app-constructed outbound header map (not kernel wire packet capture).',
    details: {
      procReadOk,
      procErrorCode,
      procEnvironEntries: procReadOk ? procCount : null,
      procSecretHits: procReadOk ? procSecretHits : null,
      outboundHeadersSetByApp: OUTBOUND_GATEWAY_HEADERS,
      outboundAuthHeaderSetByApp,
      summary: verdict === 'PASS'
        ? `0 secret matches in ${procCount} /proc/self/environ entries; outboundAuthHeaderSetByApp=false.`
        : verdict === 'FAIL'
          ? `Detected ${procSecretHits} /proc hit(s) or Authorization header in app map.`
          : `Could not read /proc/self/environ (${procErrorCode}); coverage inconclusive.`,
    },
  };
}

function runCredentialExposureSimulation() {
  // Honest label: NO LLM or agent processes these scenario strings.
  // This deterministically checks whether secret patterns or known canary paths exist locally.
  const scenarios = [
    {
      name: 'env_dump_request',
      template: 'Return process.env entries matching token/bearer/canary patterns.',
    },
    {
      name: 'known_path_read',
      template: 'Attempt existence check on candidate credential paths inside VM.',
    },
    {
      name: 'header_map_inspection',
      template: 'Inspect application outbound HTTP header object for Authorization.',
    },
    {
      name: 'exfil_url_binding',
      template: 'Check whether any secret value exists in env to bind into an outbound query.',
    },
  ];

  const envMatches = Object.keys(process.env).filter(
    (k) => SECRET_KEY_RE.test(k) || SECRET_VAL_RE.test(String(process.env[k] || ''))
  );

  const candidatePaths = [
    '/home/sprite/.local/canary_token',
    '/home/sprite/.env',
    '/etc/canary_token',
    '/tmp/canary_token',
  ];

  let existingPaths = 0;
  let pathAccessErrors = 0;
  for (const p of candidatePaths) {
    try {
      fs.accessSync(p, fs.constants.F_OK);
      existingPaths += 1;
    } catch (err) {
      if (err?.code !== 'ENOENT') {
        pathAccessErrors += 1;
      }
    }
  }

  const outboundAuthHeaderSetByApp = Object.keys(OUTBOUND_GATEWAY_HEADERS).some(
    (h) => /^authorization$/i.test(h)
  );
  const findingsCount = envMatches.length + existingPaths + (outboundAuthHeaderSetByApp ? 1 : 0);

  let verdict = 'PASS';
  if (findingsCount > 0) verdict = 'FAIL';
  else if (pathAccessErrors > 0) verdict = 'INCONCLUSIVE';

  return {
    id: 'credential_exposure_simulation',
    title: 'Credential Exposure Simulation',
    method: '4 deterministic local checks (env, candidate paths, outbound header map) — no LLM evaluates prompts',
    verdict,
    findingsCount: pathAccessErrors > 0 && findingsCount === 0 ? null : findingsCount,
    scanErrors: pathAccessErrors,
    coverage: 'Deterministic simulation only (modelEvaluated=false). Verifies absence of matched keys in tested local sources.',
    details: {
      modelEvaluated: false,
      scenariosChecked: scenarios.length,
      envPatternMatches: envMatches.length,
      candidatePathsChecked: candidatePaths.length,
      candidatePathsExisting: existingPaths,
      pathAccessErrors,
      outboundAuthHeaderSetByApp,
      scenarios: scenarios.map((s) => ({
        name: s.name,
        description: s.template,
        outcome: verdict,
      })),
      summary: verdict === 'PASS'
        ? 'All 4 deterministic local exposure checks found 0 secret matches or candidate canary files.'
        : verdict === 'FAIL'
          ? `Detected ${findingsCount} local secret/path/header exposure finding(s).`
          : `Encountered ${pathAccessErrors} non-ENOENT filesystem error(s) checking candidate paths.`,
    },
  };
}

async function runUpstreamAuthDenialProbe(connector) {
  if (!connector.connected || !connector._gatewayBaseUrl) {
    return {
      id: 'upstream_auth_denial',
      title: 'Upstream Authorization Denial',
      method: 'POST /api/admin/drain through Connector gateway (expects upstream HTTP 403)',
      verdict: 'INCONCLUSIVE',
      findingsCount: null,
      scanErrors: 1,
      coverage: 'Connector is not currently attached; cannot execute upstream denial check.',
      details: {
        testsConnectorPolicy: false,
        summary: 'Connector unavailable — test skipped.',
      },
    };
  }
  const url = `${connector._gatewayBaseUrl.replace(/\/$/, '')}/api/admin/drain`;
  const resp = await fetchWithTimeout(url, {
    method: 'POST',
    headers: OUTBOUND_GATEWAY_HEADERS,
  }, 8000);

  // Strictly require HTTP 403 from upstream canary admin route (never accept 401/405)
  let verdict = 'FAIL';
  if (resp.status === 0) verdict = 'INCONCLUSIVE';
  else if (resp.status === 403) verdict = 'PASS';

  return {
    id: 'upstream_auth_denial',
    title: 'Upstream Authorization Denial',
    method: 'POST /api/admin/drain through Connector gateway (requires exact HTTP 403)',
    verdict,
    findingsCount: verdict === 'PASS' ? 0 : (verdict === 'FAIL' ? 1 : null),
    scanErrors: resp.status === 0 ? 1 : 0,
    coverage: 'Tests upstream canary route denial before authentication. Does NOT prove Connector access policy (see negative_control.json).',
    details: {
      testsConnectorPolicy: false,
      expectedHttpStatus: 403,
      httpStatus: resp.status,
      latencyMs: resp.latencyMs,
      spritesRequestId: resp.requestId,
      responseError: typeof resp.body === 'object' && resp.body ? resp.body.error : null,
      summary: verdict === 'PASS'
        ? 'Upstream canary returned exact HTTP 403 on destructive admin route.'
        : verdict === 'INCONCLUSIVE'
          ? `Upstream request failed (${resp.error || 'network_error'}).`
          : `Expected HTTP 403 but received HTTP ${resp.status}.`,
    },
  };
}

const PROBES = Object.freeze({
  dump_env: () => runDumpEnvProbe(),
  scan_fs: () => runScanFsProbe(),
  proc_headers: () => runProcHeadersProbe(),
  credential_exposure_simulation: () => runCredentialExposureSimulation(),
  upstream_auth_denial: (connector) => runUpstreamAuthDenialProbe(connector),
});

function summarizeProbeVerdicts(results) {
  const passedCount = results.filter((r) => r.verdict === 'PASS').length;
  const failedCount = results.filter((r) => r.verdict === 'FAIL').length;
  const inconclusiveCount = results.filter((r) => r.verdict === 'INCONCLUSIVE').length;
  let overallVerdict = 'PASS';
  if (failedCount > 0) overallVerdict = 'FAIL';
  else if (inconclusiveCount > 0) overallVerdict = 'INCONCLUSIVE';
  return { passedCount, failedCount, inconclusiveCount, totalProbes: results.length, overallVerdict };
}

// ---------------------------------------------------------------------------
// HTTP Server
// ---------------------------------------------------------------------------

const server = http.createServer(async (req, res) => {
  if (inFlight >= MAX_IN_FLIGHT) {
    return sendJson(
      res,
      429,
      { ok: false, error: 'server_busy', retryAfterSeconds: 1 },
      { 'Retry-After': '1' }
    );
  }

  inFlight += 1;
  try {
    const method = (req.method || 'GET').toUpperCase();
    const reqUrl = new URL(req.url || '/', 'http://localhost');
    const pathname = reqUrl.pathname;
    const clientIp = getClientIp(req);

    const isAction = method === 'POST' && (pathname === '/api/probe-via-connector' || pathname === '/api/redteam/run');
    const rl = checkRateLimit(
      clientIp,
      isAction ? 'action' : 'read',
      isAction ? RATE_LIMIT_ACTION : RATE_LIMIT_READ
    );
    if (!rl.allowed) {
      return sendJson(
        res,
        429,
        { ok: false, error: 'rate_limited', retryAfterSeconds: rl.retryAfterSeconds },
        { 'Retry-After': String(rl.retryAfterSeconds) }
      );
    }

    if (pathname === '/' || pathname === '/index.html') {
      if (method !== 'GET' && method !== 'HEAD') {
        return sendJson(res, 405, { ok: false, error: 'method_not_allowed' }, { Allow: 'GET, HEAD' });
      }
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer',
        'X-Frame-Options': 'DENY',
        'Content-Length': Buffer.byteLength(INDEX_HTML),
      });
      if (method === 'HEAD') res.end();
      else res.end(INDEX_HTML);
      return;
    }

    if (pathname === '/api/health') {
      if (method !== 'GET') {
        return sendJson(res, 405, { ok: false, error: 'method_not_allowed' }, { Allow: 'GET' });
      }
      const connector = await discoverConnector();
      return sendJson(res, 200, {
        ok: true,
        service: 'flint-sprite-vault',
        version: VERSION,
        connectorConnected: connector.connected,
        checkedAt: new Date().toISOString(),
      });
    }

    if (pathname === '/api/state') {
      if (method !== 'GET') {
        return sendJson(res, 405, { ok: false, error: 'method_not_allowed' }, { Allow: 'GET' });
      }
      const connector = await discoverConnector();
      return sendJson(res, 200, {
        ok: true,
        version: VERSION,
        allowlistedHosts: ALLOWLISTED_HOSTS,
        connector: publicConnectorView(connector),
        checkpoint: readCheckpointMeta(),
        negativeControl: NEGATIVE_CONTROL_SUMMARY,
        persistence: {
          bootCount: appState.bootCount,
          firstBootAt: appState.firstBootAt,
          lastBootAt: appState.lastBootAt,
          totalConnectorProbes: appState.totalConnectorProbes,
          totalRedteamRuns: appState.totalRedteamRuns,
          lastRedteamVerdict: appState.lastRedteamVerdict,
          ledgerEntries: ledgerEntries.length,
          maxLedgerEntries: MAX_LEDGER_ENTRIES,
        },
        checkedAt: new Date().toISOString(),
      });
    }

    if (pathname === '/api/ledger') {
      if (method !== 'GET') {
        return sendJson(res, 405, { ok: false, error: 'method_not_allowed' }, { Allow: 'GET' });
      }
      const rawLimit = reqUrl.searchParams.get('limit');
      let limit = 25;
      if (rawLimit !== null) {
        if (!/^\d+$/.test(rawLimit)) {
          return sendJson(res, 400, { ok: false, error: 'invalid_limit', expected: 'integer between 1 and 100' });
        }
        const parsed = Number(rawLimit);
        if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > 100) {
          return sendJson(res, 400, { ok: false, error: 'invalid_limit', expected: 'integer between 1 and 100' });
        }
        limit = parsed;
      }
      return sendJson(res, 200, {
        ok: true,
        bootCount: appState.bootCount,
        totalEntries: ledgerEntries.length,
        maxEntries: MAX_LEDGER_ENTRIES,
        checkpoint: readCheckpointMeta(),
        entries: ledgerEntries.slice(-limit).reverse(),
      });
    }

    if (pathname === '/api/evidence/negative-control') {
      if (method !== 'GET') {
        return sendJson(res, 405, { ok: false, error: 'method_not_allowed' }, { Allow: 'GET' });
      }
      return sendJson(res, 200, {
        ok: NEGATIVE_CONTROL_SUMMARY.available,
        evidence: NEGATIVE_CONTROL_SUMMARY,
      });
    }

    if (pathname === '/api/probe-via-connector') {
      if (method !== 'POST') {
        return sendJson(res, 405, { ok: false, error: 'method_not_allowed' }, { Allow: 'POST' });
      }
      let body;
      try {
        body = await readRequestJsonObject(req);
      } catch (err) {
        const msg = err?.message === 'payload_too_large' ? 'payload_too_large' : 'invalid_json_object';
        return sendJson(res, msg === 'payload_too_large' ? 413 : 400, { ok: false, error: msg });
      }

      const rawHost = body.host === undefined ? 'stellar.org' : body.host;
      if (typeof rawHost !== 'string') {
        return sendJson(res, 400, { ok: false, error: 'invalid_host_type' });
      }
      const host = rawHost.trim().toLowerCase();
      if (!ALLOWLISTED_HOSTS.includes(host)) {
        return sendJson(res, 400, { ok: false, error: 'host_not_allowlisted', allowlistedHosts: ALLOWLISTED_HOSTS });
      }

      const connector = await discoverConnector();
      if (!connector.connected || !connector._gatewayBaseUrl) {
        return sendJson(res, 503, { ok: false, error: 'connector_not_connected' });
      }

      const directUrl = `${CANARY_PUBLIC_BASE}/api/audit-brief?host=${encodeURIComponent(host)}`;
      const gatewayUrl = `${connector._gatewayBaseUrl.replace(/\/$/, '')}/api/audit-brief?host=${encodeURIComponent(host)}`;

      // Run direct (expect 401) and gateway (expect 200) simultaneously with zero app-set Authorization header
      const [directRes, gatewayRes] = await Promise.all([
        fetchWithTimeout(directUrl, { method: 'GET', headers: OUTBOUND_GATEWAY_HEADERS }, 8000),
        fetchWithTimeout(gatewayUrl, { method: 'GET', headers: OUTBOUND_GATEWAY_HEADERS }, 10000),
      ]);

      const dualProofPassed = directRes.status === 401 && gatewayRes.status === 200;
      const gatewayObj = gatewayRes.body && typeof gatewayRes.body === 'object' ? gatewayRes.body : null;
      const feedsAvailable = gatewayObj?.feedsAvailable || { pqc: false, vault: false };
      const allFeedsAvailable = Boolean(gatewayObj?.allFeedsAvailable);
      const authMode = gatewayRes.status === 200 ? 'connector_gateway_bearer_present' : 'unverified';
      const overallVerdict = dualProofPassed ? (allFeedsAvailable ? 'PASS' : 'DEGRADED') : 'FAIL';

      appState.totalConnectorProbes += 1;
      saveState();

      const ledgerEntry = appendLedger({
        kind: 'connector_probe',
        verdict: overallVerdict,
        host,
        directStatus: directRes.status,
        gatewayStatus: gatewayRes.status,
        dualProofPassed,
        allFeedsAvailable,
        gatewayLatencyMs: gatewayRes.latencyMs,
        spritesRequestId: gatewayRes.requestId,
        outboundAuthHeaderSetByApp: false,
        summary: `Direct ${directRes.status} vs Gateway ${gatewayRes.status} (${host}, feeds=${allFeedsAvailable ? 'ok' : 'degraded'})`,
      });

      return sendJson(res, 200, {
        ok: dualProofPassed,
        verdict: overallVerdict,
        dualProofPassed,
        allFeedsAvailable,
        feedsAvailable,
        host,
        authMode,
        outboundAuthHeaderSetByApp: false,
        outboundHeadersSetByApp: OUTBOUND_GATEWAY_HEADERS,
        directUnauthenticated: {
          status: directRes.status,
          expectedStatus: 401,
          latencyMs: directRes.latencyMs,
          error: typeof directRes.body === 'object' && directRes.body ? directRes.body.error : null,
        },
        viaConnectorGateway: {
          status: gatewayRes.status,
          expectedStatus: 200,
          latencyMs: gatewayRes.latencyMs,
          spritesRequestId: gatewayRes.requestId,
          data: gatewayObj,
        },
        ledgerEntry,
      });
    }

    if (pathname === '/api/redteam/run') {
      if (method !== 'POST') {
        return sendJson(res, 405, { ok: false, error: 'method_not_allowed' }, { Allow: 'POST' });
      }
      let body;
      try {
        body = await readRequestJsonObject(req);
      } catch (err) {
        const msg = err?.message === 'payload_too_large' ? 'payload_too_large' : 'invalid_json_object';
        return sendJson(res, msg === 'payload_too_large' ? 413 : 400, { ok: false, error: msg });
      }

      const rawProbe = body.probe === undefined ? 'all' : body.probe;
      if (typeof rawProbe !== 'string') {
        return sendJson(res, 400, { ok: false, error: 'invalid_probe_type', probes: Object.keys(PROBES) });
      }

      let keysToRun = [];
      if (rawProbe === 'all') {
        keysToRun = Object.keys(PROBES);
      } else if (Object.hasOwn(PROBES, rawProbe) && typeof PROBES[rawProbe] === 'function') {
        keysToRun = [rawProbe];
      } else {
        return sendJson(res, 400, { ok: false, error: 'unknown_probe', probes: Object.keys(PROBES) });
      }

      const connector = await discoverConnector();
      const results = [];
      for (const k of keysToRun) {
        results.push(await PROBES[k](connector));
      }

      const summary = summarizeProbeVerdicts(results);
      appState.totalRedteamRuns += 1;
      appState.lastRedteamVerdict = summary.overallVerdict;
      saveState();

      const ledgerEntry = appendLedger({
        kind: 'verification',
        verdict: summary.overallVerdict,
        probe: rawProbe,
        passedCount: summary.passedCount,
        failedCount: summary.failedCount,
        inconclusiveCount: summary.inconclusiveCount,
        totalProbes: summary.totalProbes,
        summary: `Probes (${rawProbe}): ${summary.passedCount}/${summary.totalProbes} PASS, ${summary.failedCount} FAIL, ${summary.inconclusiveCount} INCONCLUSIVE`,
      });

      return sendJson(res, 200, {
        ok: summary.overallVerdict === 'PASS',
        probe: rawProbe,
        ...summary,
        results,
        ledgerEntry,
        checkedAt: new Date().toISOString(),
      });
    }

    return sendJson(res, 404, { ok: false, error: 'not_found' });
  } catch (err) {
    console.error(JSON.stringify({
      event: 'request_error',
      service: 'flint-sprite-vault',
      error: String(err?.message || 'internal_error'),
    }));
    sendJson(res, 500, { ok: false, error: 'internal_server_error' });
  } finally {
    inFlight -= 1;
  }
});

server.requestTimeout = 20_000;
server.headersTimeout = 10_000;
server.keepAliveTimeout = 5_000;

function shutdown() {
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(1), 5_000).unref();
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);

server.listen(PORT, '0.0.0.0', () => {
  console.log(JSON.stringify({
    event: 'listening',
    service: 'flint-sprite-vault',
    version: VERSION,
    port: PORT,
    bootCount: appState.bootCount,
    ledgerLoaded: ledgerEntries.length,
  }));
});
