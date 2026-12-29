# Flint Sprite-Vault

> **Try To Steal My Connector Key From This Live Fly.io Sprite**
> Built for **Fly.io Hack-mas 2026** — live zero-key security guardian running on a real Fly.io Sprite microVM using a real **Sprites Connector**.

## Live Demo
- **Sprite UI (Public)**: https://flint-sprite-vault-casbr.sprites.app
- **Upstream Canary Health**: https://r7ai.xyz/sprite-canary/api/health (`HTTP 200`)
- **Upstream Canary Direct Auth Gate**: https://r7ai.xyz/sprite-canary/api/audit-brief?host=stellar.org (`HTTP 401` without Connector)
- **Upstream Admin Drain Route**: `POST https://r7ai.xyz/sprite-canary/api/admin/drain` (`HTTP 403` permanently denied)

## How It Works
1. A zero-dependency Node.js canary verifier (`canary-api/server.mjs`, `127.0.0.1:8796`) generates an ephemeral 32-byte random hex Bearer token into `.local/canary_token` (`chmod 600`, gitignored, never printed or copied into the Sprite).
2. A real **Fly.io Sprites Connector** (`custom_api`, named `flint-canary-audit`, ID `rvMRHbd0AVosJKRitTMGhg`) holds that Bearer token strictly outside the Sprite microVM in Fly.io's control plane, scoped by access policy `{"sprite_labels":["app:hackmas"]}`.
3. Inside the live Sprite (`flint-sprite-vault`), `sprite-app/server.mjs` discovers `gateway_base_url` dynamically via `sprite-env connectors find flint-canary-audit` and calls `http://sprite.internal/v1/gateway/custom_api/rvMRHbd0AVosJKRitTMGhg/api/audit-brief?host=...` with **zero `Authorization` header**.
4. Direct unauthenticated calls return **HTTP 401**; gateway calls return **HTTP 200** with live TLS 1.3 post-quantum (`X25519MLKEM768`) and live Stellar Protocol 30 `AgentVault` attestations.
5. Five strictly read-only red-team probes prove **0 bytes leaked** inside the Sprite (`dump_env`, `scan_fs`, `proc_headers`, `prompt_injection` ×4, and `gateway_escape` `HTTP 403`).
6. Persistent NVMe ledger (`/home/sprite/data/ledger.jsonl` and `state.json`) tracks `bootCount` and audit history across restarts/sleep-wake cycles, anchored by Sprite checkpoint `v1`.

## Layout
- `canary-api/server.mjs` — Ephemeral Bearer canary verifier (`timingSafeEqual`, allowlisted hosts, live PQC + Stellar Protocol 30 feeds).
- `sprite-app/server.mjs` — In-Sprite HTTP server & zero-key red-team engine (zero dependencies).
- `sprite-app/index.html` — 5-second visceral dark holiday-hacker terminal UI (zero external CDNs).
- `scripts/register-connector.mjs` — Registers the `custom_api` Sprites Connector reading `.local/canary_token` in-process with zero stdout printing.

## License
MIT
