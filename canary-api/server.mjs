import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, '..');
const LOCAL_DIR = path.join(PROJECT_ROOT, '.local');
const TOKEN_FILE = path.join(LOCAL_DIR, 'canary_token');

const HOST = '127.0.0.1';
const PORT = Number(process.env.PORT || 8796);
const PQC_BASE = process.env.PQC_BASE_URL || 'http://127.0.0.1:8787';
const VAULT_BASE = process.env.VAULT_BASE_URL || 'http://127.0.0.1:8795';

const MAX_UPSTREAM_BYTES = 128 * 1024;
const MAX_IN_FLIGHT = 12;
const RATE_WINDOW_MS = 60_000;
const RATE_LIMIT_GENERAL = 60;
const RATE_LIMIT_AUDIT = 30;
const MAX_RATE_BUCKETS = 2000;

const ALLOWLISTED_HOSTS = new Set([
  'stellar.org',
  'cloudflare.com',
  'github.com',
  'fly.io',
  'r7ai.xyz',
]);

function loadOrCreateCanaryToken() {
  fs.mkdirSync(LOCAL_DIR, { recursive: true, mode: 0o700 });
  if (fs.existsSync(TOKEN_FILE)) {
    const existing = fs.readFileSync(TOKEN_FILE, 'utf8').trim();
    if (/^[a-f0-9]{64}$/i.test(existing)) {
      fs.chmodSync(TOKEN_FILE, 0o600);
      return existing;
    }
  }
  const fresh = crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(TOKEN_FILE, fresh + '\n', { mode: 0o600 });
  fs.chmodSync(TOKEN_FILE, 0o600);
  return fresh;
}

const CANARY_TOKEN = loadOrCreateCanaryToken();
const CANARY_BUF = Buffer.from(CANARY_TOKEN, 'utf8');

// Runtime counters (never store raw tokens, fingerprints, or headers)
const stats = {
  startedAt: new Date().toISOString(),
  healthChecks: 0,
  unauthRejected: 0,
  authSucceeded: 0,
  authDegradedFeeds: 0,
  adminDenied: 0,
  invalidHostRejected: 0,
  rateLimited: 0,
  concurrencyRejected: 0,
};

let inFlight = 0;
const rateBuckets = new Map();

function isLoopback(addr) {
  return addr === '127.0.0.1' || addr === '::1' || addr === '::ffff:127.0.0.1';
}

function getClientIp(req) {
  const remote = req.socket?.remoteAddress || 'unknown';
  if (isLoopback(remote)) {
    const realIp = req.headers['x-real-ip'];
    if (typeof realIp === 'string' && realIp.trim()) {
      return realIp.trim().slice(0, 64);
    }
    const fwd = req.headers['x-forwarded-for'];
    if (typeof fwd === 'string' && fwd.trim()) {
      return fwd.split(',')[0].trim().slice(0, 64);
    }
  }
  return remote;
}

function pruneRateBuckets(now) {
  if (rateBuckets.size < MAX_RATE_BUCKETS) return;
  for (const [k, v] of rateBuckets) {
    if (now >= v.resetAt) rateBuckets.delete(k);
  }
  while (rateBuckets.size >= MAX_RATE_BUCKETS) {
    const oldestKey = rateBuckets.keys().next().value;
    if (oldestKey === undefined) break;
    rateBuckets.delete(oldestKey);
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

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  if (res.headersSent) return;
  const body = JSON.stringify(payload, null, 2);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Content-Length': Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

function verifyBearer(authHeader) {
  if (typeof authHeader !== 'string') return false;
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  if (!match) return false;
  const candidate = match[1].trim();
  const candBuf = Buffer.from(candidate, 'utf8');
  if (candBuf.length !== CANARY_BUF.length) {
    // Fixed-size dummy compare to avoid trivial length timing leak
    crypto.timingSafeEqual(CANARY_BUF, CANARY_BUF);
    return false;
  }
  return crypto.timingSafeEqual(candBuf, CANARY_BUF);
}

async function readBodyCapped(resp, maxBytes = MAX_UPSTREAM_BYTES) {
  if (!resp.body) {
    return { text: '', truncated: false };
  }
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

async function fetchJsonWithTimeout(url, timeoutMs = 4500) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(url, { signal: controller.signal });
    if (!resp.ok) {
      return { ok: false, error: `upstream_http_${resp.status}` };
    }
    const { text, truncated } = await readBodyCapped(resp, MAX_UPSTREAM_BYTES);
    if (truncated) {
      return { ok: false, error: 'upstream_response_too_large' };
    }
    try {
      const data = JSON.parse(text);
      if (!data || typeof data !== 'object' || Array.isArray(data)) {
        return { ok: false, error: 'upstream_invalid_json_object' };
      }
      return data;
    } catch {
      return { ok: false, error: 'upstream_invalid_json' };
    }
  } catch (err) {
    return { ok: false, error: err?.name === 'AbortError' ? 'timeout' : 'upstream_error' };
  } finally {
    clearTimeout(timer);
  }
}

function normalizePath(rawPathname) {
  if (rawPathname.startsWith('/sprite-canary/')) {
    return rawPathname.slice('/sprite-canary'.length);
  }
  if (rawPathname === '/sprite-canary') {
    return '/';
  }
  return rawPathname;
}

const server = http.createServer(async (req, res) => {
  if (inFlight >= MAX_IN_FLIGHT) {
    stats.concurrencyRejected += 1;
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
    const pathname = normalizePath(reqUrl.pathname);
    const clientIp = getClientIp(req);

    const rlScope = pathname === '/api/audit-brief' ? 'audit' : 'general';
    const rlMax = pathname === '/api/audit-brief' ? RATE_LIMIT_AUDIT : RATE_LIMIT_GENERAL;
    const rl = checkRateLimit(clientIp, rlScope, rlMax);
    if (!rl.allowed) {
      stats.rateLimited += 1;
      return sendJson(
        res,
        429,
        { ok: false, error: 'rate_limited', retryAfterSeconds: rl.retryAfterSeconds },
        { 'Retry-After': String(rl.retryAfterSeconds) }
      );
    }

    // Public health check (no token fingerprint)
    if (pathname === '/api/health') {
      if (method !== 'GET') {
        return sendJson(res, 405, { ok: false, error: 'method_not_allowed' }, { Allow: 'GET' });
      }
      stats.healthChecks += 1;
      return sendJson(res, 200, {
        ok: true,
        service: 'flint-sprite-canary',
        version: '1.0.0',
        authRequiredForAudit: true,
        tokenLifecycle: 'persistent_until_rotated',
        allowlistedHosts: [...ALLOWLISTED_HOSTS],
        stats,
        checkedAt: new Date().toISOString(),
      });
    }

    // Always deny admin routes BEFORE auth (upstream authorization denial check)
    if (pathname === '/api/admin/drain' || pathname.startsWith('/api/admin/')) {
      stats.adminDenied += 1;
      return sendJson(res, 403, {
        ok: false,
        error: 'upstream_route_denied',
        path: pathname,
        method,
        note: 'Always rejected by upstream canary API before authentication (proves upstream route denial, not Connector access-policy enforcement).',
        checkedAt: new Date().toISOString(),
      });
    }

    // Authenticated audit brief endpoint
    if (pathname === '/api/audit-brief') {
      if (method !== 'GET') {
        return sendJson(res, 405, { ok: false, error: 'method_not_allowed' }, { Allow: 'GET' });
      }

      if (!verifyBearer(req.headers.authorization)) {
        stats.unauthRejected += 1;
        return sendJson(
          res,
          401,
          {
            ok: false,
            authenticated: false,
            error: 'missing_or_invalid_bearer_token',
            note: 'Requires the canary Bearer token (persistent until rotated) configured in the Fly.io Sprites Connector.',
            checkedAt: new Date().toISOString(),
          },
          { 'WWW-Authenticate': 'Bearer realm="flint-sprite-canary"' }
        );
      }

      const rawHost = reqUrl.searchParams.get('host');
      const host = (rawHost === null ? 'stellar.org' : rawHost).trim().toLowerCase();
      if (!ALLOWLISTED_HOSTS.has(host)) {
        stats.invalidHostRejected += 1;
        return sendJson(res, 400, {
          ok: false,
          error: 'host_not_allowlisted',
          allowlistedHosts: [...ALLOWLISTED_HOSTS],
        });
      }

      stats.authSucceeded += 1;
      const [pqcRaw, vaultRaw] = await Promise.all([
        fetchJsonWithTimeout(`${PQC_BASE}/api/probe?host=${encodeURIComponent(host)}`),
        fetchJsonWithTimeout(`${VAULT_BASE}/api/status`),
      ]);

      const livePqc = pqcRaw && pqcRaw.https && typeof pqcRaw.https === 'object'
        ? {
            ok: true,
            host: pqcRaw.host || host,
            surfaceVerdict: pqcRaw.verdict?.surface_verdict ?? null,
            httpsPqcReady: Boolean(pqcRaw.verdict?.https_pqc_ready),
            selectedGroup: pqcRaw.https?.raw_pqc_probe?.selected_group ?? null,
            protocol: pqcRaw.https?.protocol ?? null,
            cipher: pqcRaw.https?.cipher ?? null,
            posture: pqcRaw.https?.posture ?? null,
            probedAt: pqcRaw.probed_at ?? null,
          }
        : { ok: false, host, error: pqcRaw?.error || 'pqc_unavailable' };

      const liveVault = vaultRaw && vaultRaw.vault && typeof vaultRaw.vault === 'object'
        ? {
            ok: true,
            network: vaultRaw.network ?? null,
            protocolVersion: vaultRaw.protocolVersion ?? null,
            ledgerSequence: vaultRaw.ledgerSequence ?? null,
            contractId: vaultRaw.vault?.contractId ?? null,
            hasPqGuard: Boolean(vaultRaw.vault?.hasPqGuard),
            pqAlgorithm: vaultRaw.vault?.pqAlgorithm ?? null,
            revoked: Boolean(vaultRaw.vault?.revoked),
            balanceTotalXlm: vaultRaw.vault?.balanceTotalXlm ?? null,
            xlmStolen: vaultRaw.counters?.xlmStolen ?? null,
            attacksBlocked: vaultRaw.counters?.attacksBlocked ?? null,
            attacksLaunched: vaultRaw.counters?.attacksLaunched ?? null,
            suiteScore: vaultRaw.counters?.suiteScore ?? null,
            syncedAt: vaultRaw.syncedAt ?? null,
          }
        : { ok: false, error: vaultRaw?.error || 'vault_unavailable' };

      const allFeedsAvailable = livePqc.ok && liveVault.ok;
      if (!allFeedsAvailable) {
        stats.authDegradedFeeds += 1;
      }

      return sendJson(res, 200, {
        ok: allFeedsAvailable,
        status: allFeedsAvailable ? 'OK' : 'DEGRADED',
        authenticated: true,
        bearerVerified: true,
        authMode: 'bearer_timing_safe',
        credentialNote: 'Canary verified possession of the Bearer token; verifier cannot independently attest where the header was injected.',
        feedsAvailable: {
          pqc: livePqc.ok,
          vault: liveVault.ok,
        },
        allFeedsAvailable,
        host,
        livePqc,
        liveVault,
        checkedAt: new Date().toISOString(),
      });
    }

    return sendJson(res, 404, {
      ok: false,
      error: 'not_found',
      endpoints: [
        'GET /api/health',
        'GET /api/audit-brief?host=stellar.org (Bearer required)',
        'POST /api/admin/drain (always 403)',
      ],
    });
  } catch (err) {
    console.error(JSON.stringify({
      event: 'request_error',
      service: 'flint-sprite-canary',
      error: String(err?.message || 'internal_error'),
    }));
    sendJson(res, 500, { ok: false, error: 'internal_server_error' });
  } finally {
    inFlight -= 1;
  }
});

server.requestTimeout = 15_000;
server.headersTimeout = 10_000;
server.keepAliveTimeout = 5_000;

function shutdown() {
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(1), 5_000).unref();
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);

server.listen(PORT, HOST, () => {
  console.log(
    JSON.stringify({
      event: 'listening',
      service: 'flint-sprite-canary',
      version: '1.0.0',
      host: HOST,
      port: PORT,
      tokenLifecycle: 'persistent_until_rotated',
    })
  );
});
