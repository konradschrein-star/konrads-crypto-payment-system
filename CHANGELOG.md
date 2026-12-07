# Changelog

All notable changes to **Schreiner Payment System** are documented in this file.

## [1.1.0] - 2026-12-08

### Added
- **Interactive Watch-Only Sandbox (`GET /sandbox`)**: Zero-build browser launcher to create watch-only checkouts across enabled chains, inspect derived HD paths, and jump directly into `/pay/{id}`.
- **Opt-In Demo SSE Settlement Simulator (`SCHREINER_PAY_DEMO_MODE=true`)**: `POST /api/v1/demo/checkouts/{id}/simulate` steps a checkout through `confirming -> confirmed` over live Server-Sent Events and enqueues signed webhooks (returns `404` when disabled in production).
- **`Idempotency-Key` Deduplication (`POST /api/v1/checkouts`)**: Safely replays identical checkout creation requests without incrementing HD derivation indices and rejects key reuse with mismatched parameters (`HTTP 409`).
- **Webhook SSRF Protection**: Blocks loopback, link-local metadata (`169.254.169.254`), and private RFC1918 webhook targets by default (`SCHREINER_PAY_ALLOW_PRIVATE_WEBHOOKS=false`).
- **HTTP Security Headers Middleware**: Sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Permissions-Policy`.
- **CLI Utilities**: Added `schreiner-pay check-config [--json]` and `schreiner-pay verify-webhook`.
- **Runnable Examples**: Added `examples/python_fastapi_merchant.py` and zero-dependency `examples/node_webhook_receiver.mjs`.

## [1.0.0] - 2026-12-07

### Added
- Pure-Python watch-only BIP-32 `xpub` derivation (`secp256k1`, `keccak256`, `ripemd160` fallback, EIP-55, Tron `0x41`) and Solana Pay 32-byte non-signing `reference` keys.
- Startup Anti-Private-Key Firewall blocking 9 secret formats.
- Single-file SQLite WAL database with global `claimed_txs` anti-replay lock and transactional HMAC-SHA256 webhook outbox with dead-letter replay.
- Async multi-chain watchers (EVM `eth_getLogs`, Solana Pay `getSignaturesForAddress`, TronGrid TRC-20), zero-build `/pay/{id}` checkout UI with pure-Python ISO-18004 SVG QR codes, real-time SSE confirmations, and Prometheus `/metrics`.
