# Security Policy

## Watch-Only Threat Model

Schreiner Payment System is architected so that a full server compromise can **never** steal merchant funds:

1. **Zero Private Keys on Disk or in Memory**: Schreiner Payment System only accepts watch-only BIP-32 extended public keys (`xpub`/`tpub`) for EVM and Tron chains, and a 32-byte Base58 public recipient address for Solana.
2. **Startup Anti-Private-Key Firewall**: `schreiner_pay.hd.assert_watch_only_material` inspects every configured wallet input and refuses to boot (`PrivateKeyForbiddenError`) if it detects:
   - Extended private keys (`xprv`, `yprv`, `zprv`, `tprv`, `uprv`, `vprv`, or matching BIP-32 version bytes)
   - Raw 64-character hex private keys (with or without `0x`)
   - BIP-39 mnemonic phrases (12, 15, 18, 21, or 24 words)
   - WIF private keys (`5`, `K`, `L`, `9`, `c`)
   - Solana CLI JSON secret keypair byte arrays (`[...]` of 32 or 64 bytes) or 64-byte Base58 keypairs
   - PEM-encoded private key blocks
3. **Pinned Official Stablecoin Contracts**: Only hardcoded official Circle USDC and Tether USDT contracts/mints in `src/schreiner_pay/chains.py` are accepted. Counterfeit tokens transferring identical amounts to the checkout address are explicitly rejected (`HTTP 422`) and counted via `schreiner_pay_counterfeit_token_rejected_total`.
4. **Global Anti-Replay Lock**: `claimed_txs` enforces `tx_hash TEXT PRIMARY KEY` inside a serialized SQLite `BEGIN IMMEDIATE` transaction. Submitting a transaction hash already credited to another checkout fails immediately with `HTTP 409 Conflict`.
5. **Signed Transactional Webhook Outbox**: Every state transition writes its outbound event in the same SQLite transaction as the checkout update. Payloads are signed with HMAC-SHA256 (`X-Schreiner-Pay-Timestamp` + `X-Schreiner-Pay-Signature: v1=...`) and verified in constant time with replay-window enforcement.

## Production Hardening Checklist

- Export your `xpub` directly from an offline hardware wallet (Ledger, Trezor, Keystone, Safe) and never copy private keys to the server.
- Always set a strong random `SCHREINER_PAY_API_KEY` and `SCHREINER_PAY_WEBHOOK_SECRET` in production.
- Terminate TLS in front of Schreiner Payment System (Caddy, Nginx, Cloudflare Tunnel, or load balancer) and set `SCHREINER_PAY_BASE_URL` to your `https://` origin.
- Use dedicated RPC endpoints (`SCHREINER_PAY_RPC_BASE`, `SCHREINER_PAY_RPC_ARBITRUM`, `SCHREINER_PAY_RPC_SOLANA`, etc.) for predictable rate limits and low latency.
- Back up the SQLite WAL file (`schreiner-pay.db`) with `sqlite3 schreiner-pay.db ".backup '/backups/schreiner-pay.db'"` so `claimed_txs` and `hd_cursors` remain monotonic across restores.

## Reporting a Vulnerability

Please report suspected security issues privately via **GitHub Security Advisories** on this repository (`Security` tab -> `Report a vulnerability`) rather than opening a public issue. Include reproduction steps, affected component, and suggested remediation if available.
