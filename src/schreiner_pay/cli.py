"""Command-line interface for running and inspecting Schreiner Payment System."""

from __future__ import annotations

import argparse
import sys

import uvicorn

from schreiner_pay.hd import derive_evm_address, derive_tron_address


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

    return 1


if __name__ == "__main__":
    sys.exit(main())
