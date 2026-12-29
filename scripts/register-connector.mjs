// Registers a Fly.io Sprites custom_api connector reading .local/canary_token in-process.
// NEVER prints the raw token or Authorization header to stdout/stderr.
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, '..');
const TOKEN_FILE = path.join(PROJECT_ROOT, '.local', 'canary_token');

const FLYCTL = path.join(process.env.HOME || '/home/factory', '.fly', 'bin', 'flyctl');

function readCanaryToken() {
  const raw = fs.readFileSync(TOKEN_FILE, 'utf8').trim();
  if (!/^[a-f0-9]{64}$/i.test(raw)) {
    throw new Error('canary_token missing or unexpected format');
  }
  return raw;
}

function callSpritesApi(apiPath, method, payloadObj) {
  const args = ['sprites', 'api', apiPath, '-X', method, '-H', 'Content-Type: application/json', '-H', 'Sprites-Api-Version: 2026-12-01'];
  if (payloadObj !== undefined) {
    args.push('--data-binary', '@-');
  }
  try {
    const out = execFileSync(FLYCTL, args, {
      input: payloadObj !== undefined ? JSON.stringify(payloadObj) : undefined,
      encoding: 'utf8',
      stdio: ['pipe', 'pipe', 'pipe'],
      maxBuffer: 10 * 1024 * 1024,
    });
    return { ok: true, out };
  } catch (err) {
    return {
      ok: false,
      status: err.status,
      out: (err.stdout || '').toString(),
      err: (err.stderr || '').toString(),
    };
  }
}

const token = readCanaryToken();

// First test the payload without saving
const testPayload = {
  base_api_url: 'https://r7ai.xyz/sprite-canary',
  access_token: token,
  auth_method: 'header',
  auth_header_prefix: 'Bearer',
  test_url: 'https://r7ai.xyz/sprite-canary/api/audit-brief?host=stellar.org',
};

console.log('=== STEP 1: Test custom_api payload ===');
const testRes = callSpritesApi('/v1/oauth/connections/custom_api/test', 'POST', testPayload);
console.log('ok:', testRes.ok, 'status:', testRes.status ?? 200);
// Sanitize any accidental echo of token (our server never echoes it)
const safeTestOut = testRes.out.replaceAll(token, '[REDACTED]');
const safeTestErr = (testRes.err || '').replaceAll(token, '[REDACTED]');
console.log(safeTestOut.slice(0, 1500));
if (safeTestErr) console.error(safeTestErr.slice(0, 500));

if (!testRes.ok) {
  process.exit(1);
}

console.log('=== STEP 2: Create/upsert custom_api connector ===');
const createPayload = {
  name: 'flint-canary-audit',
  base_api_url: 'https://r7ai.xyz/sprite-canary',
  access_token: token,
  auth_method: 'header',
  auth_header_prefix: 'Bearer',
  test_url: 'https://r7ai.xyz/sprite-canary/api/audit-brief?host=stellar.org',
  description: 'Flint Sprite-Vault zero-key canary attestation API (Hack-mas 2026). Holds Bearer token (persistent until rotated) outside Sprite.',
  access_policy: {
    sprite_labels: ['app:hackmas'],
  },
};

const createRes = callSpritesApi('/v1/oauth/connections/custom_api', 'POST', createPayload);
console.log('ok:', createRes.ok, 'status:', createRes.status ?? 200);
const safeCreateOut = createRes.out.replaceAll(token, '[REDACTED]');
const safeCreateErr = (createRes.err || '').replaceAll(token, '[REDACTED]');
console.log(safeCreateOut.slice(0, 2000));
if (safeCreateErr) console.error(safeCreateErr.slice(0, 500));
process.exit(createRes.ok ? 0 : 1);
