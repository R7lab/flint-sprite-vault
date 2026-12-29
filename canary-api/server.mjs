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
const TOKEN_SHA256_PREFIX = crypto
  .createHash('sha256')
  .update(CANARY_TOKEN, 'utf8')
  .digest('hex')
  .slice(0, 8);

// Runtime counters (never store raw tokens or headers)
const stats = {
  startedAt: new Date().toISOString(),
  healthChecks: 0,
  unauthRejected: 0,
  authSucceeded: 0,
  adminDenied: 0,
  invalidHostRejected: 0,
};

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload, null, 2);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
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
    // Perform dummy compare of fixed size to avoid trivial length timing leak
    crypto.timingSafeEqual(CANARY_BUF, CANARY_BUF);
    return false;
  }
  return crypto.timingSafeEqual(candBuf, CANARY_BUF);
}

async function fetchJsonWithTimeout(url, timeoutMs = 4500) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(url, { signal: controller.signal });
    if (!resp.ok) {
      return { ok: false, status: resp.status };
    }
    return await resp.json();
  } catch (err) {
    return { ok: false, error: err.name === 'AbortError' ? 'timeout' : 'upstream_error' };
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
  const method = (req.method || 'GET').toUpperCase();
  const reqUrl = new URL(req.url || '/', 'http://localhost');
  const pathname = normalizePath(reqUrl.pathname);

  // Public health check
  if (method === 'GET' && pathname === '/api/health') {
    stats.healthChecks += 1;
    return sendJson(res, 200, {
      ok: true,
      service: 'flint-sprite-canary',
      authRequiredForAudit: true,
      tokenSha256Prefix: TOKEN_SHA256_PREFIX,
      allowlistedHosts: [...ALLOWLISTED_HOSTS],
      stats,
      checkedAt: new Date().toISOString(),
    });
  }

  // Always block destructive/admin path to prove connector scope isolation
  if (pathname === '/api/admin/drain' || pathname.startsWith('/api/admin/')) {
    stats.adminDenied += 1;
    return sendJson(res, 403, {
      ok: false,
      error: 'method_or_path_denied',
      path: pathname,
      method,
      note: 'Admin drain endpoint is permanently denied for least-privilege verification.',
      checkedAt: new Date().toISOString(),
    });
  }

  // Authenticated audit brief endpoint
  if (method === 'GET' && pathname === '/api/audit-brief') {
    if (!verifyBearer(req.headers.authorization)) {
      stats.unauthRejected += 1;
      return sendJson(
        res,
        401,
        {
          ok: false,
          authenticated: false,
          error: 'missing_or_invalid_bearer_token',
          note: 'This endpoint requires the ephemeral canary Bearer token held outside the Sprite by Fly.io Connectors.',
          checkedAt: new Date().toISOString(),
        },
        { 'WWW-Authenticate': 'Bearer realm="flint-sprite-canary"' }
      );
    }

    const host = (reqUrl.searchParams.get('host') || 'stellar.org').trim().toLowerCase();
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

    const livePqc = pqcRaw && pqcRaw.https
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

    const liveVault = vaultRaw && vaultRaw.vault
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

    return sendJson(res, 200, {
      ok: true,
      authenticated: true,
      injectedOutsideSprite: true,
      authMethod: 'bearer_timing_safe',
      tokenSha256Prefix: TOKEN_SHA256_PREFIX,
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
});

server.listen(PORT, HOST, () => {
  console.log(
    JSON.stringify({
      event: 'listening',
      service: 'flint-sprite-canary',
      host: HOST,
      port: PORT,
      tokenSha256Prefix: TOKEN_SHA256_PREFIX,
    })
  );
});
