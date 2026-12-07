# Schreiner Payment System

Zero private keys. Zero third-party custody. Zero external databases. Six settlement chains.

Schreiner Payment System is a standalone, production-grade Python/FastAPI checkout engine that lets any merchant accept **official Circle USDC and Tether USDT** directly into their own hardware wallet or cold treasury across **Base, Arbitrum, Ethereum, Polygon, Solana, and Tron**, backed by a single **SQLite WAL** file, background async on-chain watchers, real-time **Server-Sent Events (SSE)**, and a durable **HMAC-SHA256 webhook outbox**.

Part of the [Schreiner Content Systems](https://schreinercontentsystems.com/systems/schreiner-payment-system) open-source stack.

## Self-Hosted UI Preview

| Hosted Checkout (Dark Mode) | Live SSE Confirmed (Light Mode) |
| :---: | :---: |
| ![Hosted Checkout Dark](docs/assets/checkout-dark.png) | ![Hosted Checkout Confirmed Light](docs/assets/checkout-confirmed-light.png) |

### Interactive Watch-Only Sandbox (`GET /sandbox`)

![Watch-Only Sandbox](docs/assets/sandbox-dark.png)

## Architecture

```mermaid
flowchart LR
    Merchant["Merchant Backend"] -->|"POST /api/v1/checkouts"| API["FastAPI Server (schreiner-pay)"]
    API -->|"Atomic HD index + checkout"| DB[("SQLite WAL (schreiner-pay.db)")]
    API -->|"Watch-only BIP-32 xpub / Solana ref"| HD["Pure-Python Crypto + Anti-Private-Key Firewall"]
    Buyer["Customer Wallet"] -->|"Scan EIP-681 / Solana Pay QR"| UI["Self-Hosted Checkout (/pay/id)"]
    UI <-->|"EventSource (/stream)"| SSE["Async SSE Event Bus"]
    Watcher["Async Chain Watcher (eth_getLogs / Solana Pay / TronGrid)"] -->|"Pinned USDC/USDT logs + finality"| RPC["Chain RPC Nodes"]
    Watcher -->|"Atomic claim in claimed_txs + outbox"| DB
    Watcher -->|"Live confirmation progress"| SSE
    Outbox["Webhook Retry Worker (Exponential Backoff)"] -->|"Read pending deliveries"| DB
    Outbox -->|"HMAC-SHA256 X-Schreiner-Pay-Signature"| Merchant
```

## Key Capabilities

- **Strictly Watch-Only Cryptography (`src/schreiner_pay/hd.py`)**: Pure-Python `secp256k1`, Ethereum `keccak256`, BIP-32 unhardened `xpub` derivation, EIP-55 EVM addresses, Tron Base58Check (`0x41`), and Solana Pay 32-byte non-signing `reference` keys. Zero heavy native crypto extensions.
- **Startup Anti-Private-Key Firewall**: Refuses to boot if an `xprv`, `zprv`, raw 64-hex private key, WIF key, Solana CLI JSON secret array, PEM private key, or BIP-39 mnemonic phrase is supplied.
- **Autonomous Async Chain Watcher (`src/schreiner_pay/watcher.py`)**:
  - **EVM (Base, Arbitrum, Ethereum, Polygon)**: Rolling `eth_getLogs` ERC-20 `Transfer` block scanner with reorg overlap and automatic confirmation tracking.
  - **Solana**: Solana Pay unique `reference` pubkey discovery via `getSignaturesForAddress` + `getTransaction` SPL token balance delta verification.
  - **Tron**: TronGrid TRC-20 incoming transfer watcher + confirmation tracking.
  - **Optional TX Accelerator**: `POST /api/v1/checkouts/{id}/tx` lets impatient buyers paste a tx hash for immediate on-chain verification.
- **Anti-Spoof Official Contracts (`src/schreiner_pay/chains.py`)**: Hardcodes official Circle USDC and Tether USDT contracts/mints per network and rejects counterfeit tokens with `HTTP 422`.
- **Global `tx_hash` Anti-Replay Lock (`src/schreiner_pay/db.py`)**: Single-file SQLite WAL database enforcing `claimed_txs(tx_hash TEXT PRIMARY KEY)` inside serialized transactions (`HTTP 409 Conflict` on replay).
- **Zero-Build Hosted Checkout UI (`GET /pay/{checkout_id}`) & Sandbox (`GET /sandbox`)**: Served directly by FastAPI with light/dark neutral surfaces, pure-Python ISO-18004 inline SVG QR codes (EIP-681 & Solana Pay URIs), 1-click copy controls, live SSE confirmation progress bar, and an opt-in local demo settlement simulator (`SCHREINER_PAY_DEMO_MODE=true`).
- **Idempotent Checkout Creation & SSRF Guard**: Supports `Idempotency-Key` headers (replays without incrementing HD indices; rejects parameter mismatches with `HTTP 409`), enforces HTTP security headers, and blocks private/loopback/metadata webhook SSRF targets by default.
- **Durable Signed Webhook Outbox (`src/schreiner_pay/webhooks.py`)**: Transactional SQLite outbox with `X-Schreiner-Pay-Signature` (HMAC-SHA256) + `X-Schreiner-Pay-Timestamp`, exponential backoff retries, dead-letter queue, and one-click replay endpoint.
- **Prometheus Observability**: Native `/metrics` exposition covering created/confirmed/expired checkouts, blocked replays, rejected counterfeit tokens, watcher scans, webhook outcomes, active checkouts, and live SSE connections.

## 60-Second Quickstart

### Option A: Docker Compose (fastest)

```bash
git clone https://github.com/konradschrein-star/konrads-crypto-payment-system.git
cd konrads-crypto-payment-system
docker compose up --build
```

The server starts on `http://localhost:8000` with demo watch-only BIP-44 public keys and the interactive sandbox enabled. Open **`http://localhost:8000/sandbox`** in your browser to create a Base/Solana/Arbitrum/Tron checkout and click **Simulate on-chain settlement** to watch live SSE confirmations in real time.

### Option B: Local Python 3.11+

```bash
git clone https://github.com/konradschrein-star/konrads-crypto-payment-system.git
cd konrads-crypto-payment-system
python -m pip install -e ".[dev]"

# Copy demo watch-only config (or export SCHREINER_PAY_EVM_XPUB / SCHREINER_PAY_SOLANA_RECIPIENT)
cp .env.example .env
schreiner-pay check-config
uvicorn schreiner_pay.app:create_app --factory --host 0.0.0.0 --port 8000
```

Preview derived watch-only addresses or validate webhook signatures directly from the CLI:

```bash
schreiner-pay derive-preview --family evm --count 3 \
  --xpub xpub6DCoCpSuQZB2jawqnGMEPS63ePKWkwWPH4TU45Q7LPXWuNd8TMtVxRrgjtEshuqpK3mdhaWHPFsBngh5GFZaM6si3yZdUsT8ddYM3PwnATt

schreiner-pay check-config --json
```

Runnable merchant examples ship in [`examples/`](examples/):
- [`examples/python_fastapi_merchant.py`](examples/python_fastapi_merchant.py) (idempotent checkout creation + HMAC webhook verification)
- [`examples/node_webhook_receiver.mjs`](examples/node_webhook_receiver.mjs) (zero-dependency Node.js >= 20 timing-safe HMAC webhook receiver)

## API Reference

### 1. Create a Checkout

```bash
curl -s -X POST http://localhost:8000/api/v1/checkouts \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: order-2026-1001" \
  -d '{
    "chain": "base",
    "asset": "USDC",
    "amount_usd": "49.00",
    "merchant_order_id": "ORD-2026-1001",
    "webhook_url": "https://merchant.example/webhooks/schreiner-pay",
    "return_url": "https://merchant.example/orders/ORD-2026-1001"
  }' | python -m json.tool
```

Response includes:
- `deposit_address`: unique watch-only address derived from your `xpub` (or your Solana recipient + unique `solana_reference`)
- `payment_uri`: standard EIP-681 or Solana Pay wallet URI
- `checkout_url`: ready-to-share hosted checkout page (`/pay/{id}`)
- `stream_url`: live Server-Sent Events stream (`/api/v1/checkouts/{id}/stream`)
- `qr_url`: direct ISO-18004 SVG QR code (`/api/v1/checkouts/{id}/qr.svg`)

### 2. Stream Real-Time Confirmation Progress (SSE)

```bash
curl -N http://localhost:8000/api/v1/checkouts/chk_0123456789abcdef/stream
```

Emits `checkout.state` immediately followed by `checkout.update` frames as blocks confirm until terminal settlement (`confirmed` or `expired`).

### 3. Optional Transaction Hash Accelerator

```bash
curl -s -X POST http://localhost:8000/api/v1/checkouts/chk_0123456789abcdef/tx \
  -H "Content-Type: application/json" \
  -d '{"tx_hash": "0x..."}'
```

### 4. Inspect & Replay Dead-Letter Webhooks

```bash
curl -s "http://localhost:8000/api/v1/webhooks/deliveries?status=dead_letter"
curl -s -X POST "http://localhost:8000/api/v1/webhooks/deliveries/whd_.../replay"
```

### 5. Verify Webhook Signatures

Every webhook request includes:
- `X-Schreiner-Pay-Timestamp`: Unix epoch seconds
- `X-Schreiner-Pay-Signature`: `v1=<hex HMAC-SHA256(secret, f"{timestamp}.{raw_body}")>`
- `X-Schreiner-Pay-Event`: `checkout.confirming`, `checkout.confirmed`, `checkout.expired`, or `checkout.underpaid`
- `X-Schreiner-Pay-Delivery-Id`: unique delivery identifier

**Python verification:**

```python
from schreiner_pay import verify_webhook_signature

is_valid = verify_webhook_signature(
    secret=WEBHOOK_SECRET,
    raw_body=request.body,
    timestamp=request.headers["X-Schreiner-Pay-Timestamp"],
    signature=request.headers["X-Schreiner-Pay-Signature"],
)
```

**TypeScript / Node.js verification:**

```ts
import crypto from "node:crypto";

export function verifySchreinerPayWebhook(
  secret: string,
  rawBody: Buffer | string,
  timestamp: string,
  signature: string,
  toleranceSeconds = 300
): boolean {
  const ts = Number(timestamp);
  if (!Number.isFinite(ts) || Math.abs(Math.floor(Date.now() / 1000) - ts) > toleranceSeconds) {
    return false;
  }
  const expected =
    "v1=" +
    crypto
      .createHmac("sha256", secret)
      .update(`${ts}.`)
      .update(rawBody)
      .digest("hex");
  const a = Buffer.from(signature, "utf8");
  const b = Buffer.from(expected, "utf8");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
```

### Endpoint Index

| Method | Path | Auth | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | Public | Liveness, WAL status, enabled chains |
| `GET` | `/metrics` | Public | Prometheus exposition metrics |
| `GET` | `/api/v1/chains` | Public | Supported chains & pinned official contracts |
| `POST` | `/api/v1/checkouts` | API Key (if set) | Create checkout with unique HD address / Solana ref |
| `GET` | `/api/v1/checkouts` | API Key (if set) | List checkouts by status/chain |
| `GET` | `/api/v1/checkouts/{id}` | Public | Fetch checkout state |
| `GET` | `/api/v1/checkouts/{id}/qr.svg` | Public | Inline ISO-18004 SVG QR code |
| `GET` | `/api/v1/checkouts/{id}/stream` | Public | Live SSE confirmation stream |
| `POST` | `/api/v1/checkouts/{id}/tx` | Public | Optional TX hash verification accelerator |
| `GET` | `/api/v1/webhooks/deliveries` | API Key (if set) | Inspect outbox and dead-letter queue |
| `POST` | `/api/v1/webhooks/deliveries/{id}/replay` | API Key (if set) | Replay a failed/dead-letter webhook |
| `GET` | `/pay/{id}` | Public | Self-hosted zero-build checkout UI |
| `GET` | `/sandbox` | Public | Interactive watch-only checkout launcher & ledger |
| `POST` | `/api/v1/demo/checkouts/{id}/simulate` | Demo mode only | Simulates live SSE `confirming -> confirmed` (`404` when `SCHREINER_PAY_DEMO_MODE=false`) |

## Supported Networks & Pinned Contracts

| Network | Asset | Issuer | Required Confirmations | Official Contract / SPL Mint |
| :--- | :--- | :--- | :---: | :--- |
| Base (`8453`) | USDC | Circle | 2 | `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` |
| Base (`8453`) | USDT | Tether | 2 | `0xfde4C96c8593536E31F229EA8f37b2ADa2699bb2` |
| Arbitrum (`42161`) | USDC | Circle | 2 | `0xaf88d065e77c8cC2239327C5EDb3A432268e5831` |
| Arbitrum (`42161`) | USDT | Tether | 2 | `0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9` |
| Ethereum (`1`) | USDC | Circle | 3 | `0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48` |
| Ethereum (`1`) | USDT | Tether | 3 | `0xdAC17F958D2ee523a2206206994597C13D831ec7` |
| Polygon (`137`) | USDC | Circle | 15 | `0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359` |
| Polygon (`137`) | USDT | Tether | 15 | `0xc2132D05D31c914a87C6611C10748AEb04B58e8F` |
| Solana | USDC | Circle | 1 (finalized) | `EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v` |
| Solana | USDT | Tether | 1 (finalized) | `Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB` |
| Tron | USDT | Tether | 19 | `TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t` |
| Tron | USDC | Circle | 19 | `TEkxiTehnzSmSe2XqrBj4w32RUN966rdz8` |

## Comparison

| Feature | Schreiner Payment System | Hosted Crypto Gateways | Heavy Self-Hosted Node Stacks |
| :--- | :--- | :--- | :--- |
| Custody & settlement | Direct to your hardware wallet (`0%` fee) | Custodial / pooled (`0.5% - 1.5%` fee) | Self-custodial |
| Private keys on server | Never (enforced by startup firewall) | Held by third party | Often hot-wallet or complex HSM |
| Database footprint | Single SQLite WAL file (`schreiner-pay.db`) | SaaS managed | PostgreSQL + Redis + full nodes |
| Multi-chain stablecoins | Base, Arbitrum, Ethereum, Polygon, Solana, Tron | Varies, KYC gated | Usually single-chain focused |
| Real-time checkout updates | Native SSE + zero-build hosted UI | Hosted redirect | Requires separate frontend build |
| Counterfeit token defense | Hardcoded Circle/Tether contracts + 422 rejection | Provider dependent | Manual configuration |
| Replay protection | Global `claimed_txs` primary key lock (`409`) | Provider dependent | Custom implementation |
| Deployment time | Under 60 seconds (`docker compose up`) | Account review + KYB | Hours of infrastructure setup |

## Running Tests

```bash
pytest -v
```

The test suite runs offline using deterministic mock RPC/webhook transports and validates:
- Pure-Python Keccak-256 and official BIP-44 EVM & Tron derivation vectors
- Anti-Private-Key Firewall enforcement across `xprv`, `zprv`, raw hex keys, WIF, JSON keypairs, PEM, and BIP-39 mnemonics
- Pure-Python ISO-18004 QR code geometry, Reed-Solomon syndrome integrity, and SVG rendering
- Checkout creation with atomic per-checkout HD derivation and unique Solana Pay references
- Autonomous `eth_getLogs` watcher detection, confirmation progression, and Solana Pay `reference` SPL verification
- Counterfeit ERC-20 / SPL / TRC-20 contract rejection
- Global `tx_hash` anti-replay `409 Conflict` enforcement
- Transactional HMAC-SHA256 webhook delivery, exponential backoff retry, dead-lettering, and replay
- Self-hosted `/pay/{id}` UI rendering, real-time `/stream` SSE delivery, and Prometheus `/metrics`
- `Idempotency-Key` deduplication & conflict detection (`409`), webhook SSRF host blocking (`422`), HTTP security headers, `/sandbox` UI, CLI `check-config` / `verify-webhook`, and cross-language Python-to-Node.js HMAC webhook interoperability

## License

MIT License. Copyright (c) 2026 Konrad Schreiner. See [LICENSE](LICENSE), [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), and [CHANGELOG.md](CHANGELOG.md).
