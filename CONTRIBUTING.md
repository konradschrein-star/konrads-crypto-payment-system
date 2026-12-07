# Contributing to Schreiner Payment System

Thank you for helping improve Schreiner Payment System.

## Hard Architectural Invariants

All contributions must preserve these non-negotiable security invariants:

1. **Zero Private Keys on the Server**: Never accept, store, derive, or log `xprv`, `zprv`, raw hex private keys, WIF keys, PEM keys, Solana secret keypairs, or BIP-39 mnemonics.
2. **Pinned Official Stablecoin Contracts**: Never accept arbitrary ERC-20, SPL, or TRC-20 contracts for USD settlement. New chains or tokens must pin official issuer addresses verified with EIP-55 checksums (for EVM) or canonical Base58 mints.
3. **Global Anti-Replay**: Every settled transaction must claim its normalized `tx_hash` in `claimed_txs` inside a serialized SQLite transaction.
4. **Zero Heavy Native Crypto Dependencies**: Keep `src/schreiner_pay/hd.py` and `src/schreiner_pay/qr.py` pure Python so the server builds cleanly everywhere (`python:3.11-slim`, `python:3.12-slim`, Windows, macOS, ARM64).

## Development Setup

```bash
python -m pip install -e ".[dev]"
pytest -v
```

## Pull Request Checklist

- All existing tests pass (`pytest -v`).
- New behavior includes targeted unit or integration tests under `tests/`.
- No real secrets, private keys, or live wallet credentials appear anywhere in commits or fixtures.
- Public UI pages (`/pay/{id}`, `/sandbox`) remain self-contained (zero external CDN scripts/fonts required) and keyboard-accessible.
