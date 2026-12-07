"""Command-line interface for running and inspecting Schreiner Payment System."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import uvicorn

from schreiner_pay.chains import CHAINS
from schreiner_pay.config import Settings
from schreiner_pay.hd import PrivateKeyForbiddenError, derive_evm_address, derive_tron_address
from schreiner_pay.webhooks import verify_webhook_signature


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="schreiner-pay",
        description="Schreiner Payment System (self-custodial, watch-only crypto checkout).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    serve_cmd = sub.add_parser("serve", help="Run the Schreiner Payment System FastAPI server.")
    serve_cmd.add_argument("--host", default="0.0.0.0", help="Bind host (default: 0.0.0.0)")
    serve_cmd.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000)")
    serve_cmd.add_argument("--reload", action="store_true", help="Enable auto-reload")

    preview_cmd = sub.add_parser(
        "derive-preview",
        help="Preview deterministic watch-only deposit addresses from an xpub.",
    )
    preview_cmd.add_argument("--xpub", required=True, help="Watch-only BIP-32 account xpub")
    preview_cmd.add_argument(
        "--family", choices=("evm", "tron"), default="evm", help="Address family"
    )
    preview_cmd.add_argument("--count", type=int, default=5, help="Number of addresses")

    check_cmd = sub.add_parser(
        "check-config",
        help="Validate environment settings against the Anti-Private-Key Firewall.",
    )
    check_cmd.add_argument(
        "--json", dest="as_json", action="store_true", help="Output structured JSON report"
    )

    verify_cmd = sub.add_parser(
        "verify-webhook",
        help="Verify an X-Schreiner-Pay-Signature HMAC-SHA256 webhook header.",
    )
    verify_cmd.add_argument("--secret", required=True, help="Webhook signing secret")
    verify_cmd.add_argument("--timestamp", required=True, help="X-Schreiner-Pay-Timestamp header")
    verify_cmd.add_argument("--signature", required=True, help="X-Schreiner-Pay-Signature header")
    verify_cmd.add_argument("--body", default=None, help="Raw JSON payload string")
    verify_cmd.add_argument("--body-file", default=None, help="Path to raw JSON payload file")
    verify_cmd.add_argument(
        "--tolerance",
        type=int,
        default=300,
        help="Allowed replay window in seconds (0 disables timestamp age check)",
    )

    args = parser.parse_args(argv)

    if args.command == "serve":
        uvicorn.run(
            "schreiner_pay.app:create_app",
            factory=True,
            host=args.host,
            port=args.port,
            reload=args.reload,
        )
        return 0

    if args.command == "derive-preview":
        derive_fn = derive_evm_address if args.family == "evm" else derive_tron_address
        for i in range(max(1, args.count)):
            addr, path = derive_fn(args.xpub, i)
            print(f"{path:<8} {addr}")
        return 0

    if args.command == "check-config":
        try:
            cfg = Settings.from_env()
        except (PrivateKeyForbiddenError, ValueError) as exc:
            print(f"CONFIG ERROR: {exc}", file=sys.stderr)
            return 2

        enabled = [cid for cid in CHAINS if cfg.is_chain_enabled(cid)]
        previews: dict[str, str] = {}
        if cfg.evm_xpub:
            addr, path = derive_evm_address(cfg.evm_xpub, 0, change=cfg.hd_change_index)
            previews["evm"] = f"{path} -> {addr}"
        if cfg.tron_xpub:
            addr, path = derive_tron_address(cfg.tron_xpub, 0, change=cfg.hd_change_index)
            previews["tron"] = f"{path} -> {addr}"
        if cfg.solana_recipient:
            previews["solana"] = f"recipient -> {cfg.solana_recipient}"

        report = {
            "ok": True,
            "watch_only_firewall": "passed",
            "merchant_name": cfg.merchant_name,
            "db_path": cfg.db_path,
            "demo_mode": cfg.demo_mode,
            "allow_private_webhooks": cfg.allow_private_webhooks,
            "api_key_configured": bool(cfg.api_key),
            "enabled_chains": enabled,
            "sample_addresses": previews,
        }
        if args.as_json:
            print(json.dumps(report, indent=2))
        else:
            print("Schreiner Payment System config check: OK (0 private keys detected)")
            print(f"Enabled chains ({len(enabled)}): {', '.join(enabled) or 'none'}")
            for fam, line in previews.items():
                print(f"  {fam:<8} {line}")
        return 0

    if args.command == "verify-webhook":
        if args.body is None and args.body_file is None:
            print("Provide either --body or --body-file", file=sys.stderr)
            return 2
        raw_body = (
            Path(args.body_file).read_bytes()
            if args.body_file
            else str(args.body).encode("utf-8")
        )
        ok = verify_webhook_signature(
            secret=args.secret,
            timestamp=args.timestamp,
            signature=args.signature,
            raw_body=raw_body,
            tolerance_seconds=args.tolerance,
        )
        if ok:
            print("VALID signature")
            return 0
        print("INVALID signature", file=sys.stderr)
        return 1

    return 1


if __name__ == "__main__":
    sys.exit(main())
