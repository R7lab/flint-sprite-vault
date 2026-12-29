# Flint Sprite-Vault

> **Use a protected API from a Fly.io Sprite without putting its bearer token in application code.**

Built for **Fly.io Hack-mas 2026** — a live, zero-dependency dual-proof harness running inside a real Fly.io Sprite microVM using a real **Sprites Connector**.

![Flint Sprite-Vault Demo — Direct 401 vs Connector Gateway 200, Unlabeled Sprite 403, and 5/5 Honest PASS](assets/sprite-vault-demo.gif)

## Live Links
- **Live Sprite Demo**: https://flint-sprite-vault-casbr.sprites.app
- **Upstream Canary Health**: https://r7ai.xyz/sprite-canary/api/health (`HTTP 200`, no token fingerprint)
- **Direct Auth Gate (no Connector)**: https://r7ai.xyz/sprite-canary/api/audit-brief?host=stellar.org (`HTTP 401`)
- **Upstream Admin Denial Route**: `POST https://r7ai.xyz/sprite-canary/api/admin/drain` (`HTTP 403` before auth)
- **Negative Control Evidence**: [`evidence/negative_control.json`](evidence/negative_control.json)

## Three Independent Proofs
1. **Direct 401 vs Connector Gateway 200 (`dualProofPassed: true`)**
   - `sprite-app/server.mjs` calls the canary API directly (expect **`HTTP 401`**) and simultaneously through Fly.io's **Sprites Connector** gateway discovered via cached `sprite-env connectors find flint-canary-audit` (TTL 60s, single-flight), expecting **`HTTP 200`**.
   - Outbound app header map is frozen (`OUTBOUND_GATEWAY_HEADERS`) with `outboundAuthHeaderSetByApp: false`.
   - Canary returns live TLS 1.3 post-quantum (`X25519MLKEM768`) and live Stellar Protocol 30 `AgentVault` feed data, reporting feed availability separately (`feedsAvailable`, `allFeedsAvailable`, `status: "OK" | "DEGRADED"`).
2. **Control-Plane Policy Negative Control (`evidence/negative_control.json`)**
   - Connector `flint-canary-audit` (`custom_api`, ID `rvMRHbd0AVosJKRitTMGhg`) is scoped by `access_policy: {"sprite_labels":["app:hackmas"]}`.
   - A disposable unlabeled Sprite (`flint-sprite-unlabeled`, no `app:hackmas` label) was spun up, verified via `flyctl sprites info` (`denied: sprite is missing required labels: app:hackmas`), `sprite-env connectors find flint-canary-audit` (`match: "none"`), and a direct gateway HTTP request:
     ```json
     { "httpStatus": 403, "responseBody": { "error": "sprite is missing required labels: app:hackmas" } }
     ```
   - The disposable Sprite was immediately destroyed after capturing sanitized evidence.
3. **5 Honest Read-Only Verification Probes (`PASS | FAIL | INCONCLUSIVE`)**
   - Zero hardcoded or clamped `0 bytes leaked` counters — real findings, `/proc` read errors, and incomplete coverage propagate honestly.
   - `dump_env` — scans `process.env` key names & secret value patterns (values never printed).
   - `scan_fs` — scans `/home/sprite` (depth ≤ 3, cap 500) + top-level `/tmp` and `/var/tmp`. Reports `readErrors`, `truncated`, and intentionally skipped root-owned dirs (`/etc`, `systemd-private-*`).
   - `proc_headers` — reads `/proc/self/environ` (`INCONCLUSIVE` on read error) and inspects the shared frozen `OUTBOUND_GATEWAY_HEADERS` object.
   - `credential_exposure_simulation` — 4 deterministic local checks (env, candidate paths, outbound header map). Explicitly labeled `modelEvaluated: false` (no LLM evaluates prompts).
   - `upstream_auth_denial` — `POST /api/admin/drain` via the Connector gateway, requiring exact **`HTTP 403`**.

## Hardening & Production Hygiene (v1.0.0)
- Per-client IP rate limiting (`HTTP 429` + `Retry-After`) and global concurrency ceilings on both services.
- Cached + single-flight `sprite-env connectors find` discovery (TTL 60s) to prevent subprocess storms.
- Bounded persistent audit ledger (`max 500` entries) held in memory and compacted atomically.
- Outer `try/catch` request boundaries, strict JSON object validation, `Object.hasOwn()` probe dispatch validation, finite-integer `limit` validation (`1–100`), and bounded upstream response streaming (`128 KiB`).
- Redacted public diagnostics: no token SHA-256 fingerprint, no internal gateway URLs, no runtime paths or raw CLI errors exposed via `/api/health` or `/api/state`.

## Threat Model & Honest Verification Limits
- **Token lifecycle**: The canary Bearer token is **persistent until rotated** (stored in `.local/canary_token`, `chmod 600`, gitignored). It is NOT ephemeral/auto-expiring.
- **Injection attestation**: The canary API proves possession of the Bearer token (`bearerVerified: true`, `timingSafeEqual`). It cannot independently verify which network hop inserted the header; that property comes from the Fly.io Sprites Connector control plane + `outboundAuthHeaderSetByApp: false`.
- **Upstream admin denial**: `POST /api/admin/drain → 403` proves the upstream canary rejects destructive admin routes before authentication. It does **not** prove Connector access-policy enforcement — that is proven separately by `evidence/negative_control.json`.
- **Prompt / LLM evaluation**: `credential_exposure_simulation` runs deterministic local checks only (`modelEvaluated: false`). No LLM processes prompt strings.
- **Checkpoints**: `/home/sprite/data/checkpoint.json` is static local metadata. Verify live checkpoints with `flyctl sprites checkpoint list -s flint-sprite-vault`.
- **Outbound headers**: `proc_headers` inspects the app-constructed header map, not kernel wire captures.

## Rotating the Canary Token
Never print the token to stdout/logs. To rotate:
```bash
# 1. Generate a fresh 32-byte token atomically (chmod 600)
node -e 'const fs=require("fs"),c=require("crypto");fs.writeFileSync(".local/canary_token",c.randomBytes(32).toString("hex")+"\n",{mode:0o600});'
# 2. Restart canary verifier to load the new token
sudo systemctl restart flint-sprite-canary.service
# 3. Push the updated token into the Fly.io Sprites Connector in-process (zero stdout printing)
node scripts/register-connector.mjs
```

## Checkpoint Verification
```bash
flyctl sprites checkpoint list -s flint-sprite-vault
```

## Repository Layout
- `canary-api/server.mjs` — Zero-dependency Bearer canary verifier (`timingSafeEqual`, rate limits, bounded upstream reads, live PQC + Stellar Protocol 30 feeds).
- `sprite-app/server.mjs` — In-Sprite HTTP server, cached Connector discovery, dual-proof harness, and 5 honest read-only probes.
- `sprite-app/index.html` — Dark holiday-hacker terminal UI (zero external CDNs).
- `scripts/register-connector.mjs` — Registers/updates the `custom_api` Sprites Connector reading `.local/canary_token` in-process.
- `evidence/negative_control.json` — Sanitized real Fly.io control-plane denial proof from disposable unlabeled Sprite.
- `assets/` — `og.png` (`1200×630`) and `sprite-vault-demo.gif` (`<500 KB`).

## License
MIT
