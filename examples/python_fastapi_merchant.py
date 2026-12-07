"""Minimal merchant integration example (Python + FastAPI).

Demonstrates:
1. Creating a watch-only Base USDC checkout with an Idempotency-Key header.
2. Receiving and verifying X-Schreiner-Pay-Signature webhooks in constant time.

Run:
    export SCHREINER_PAY_URL="http://127.0.0.1:8000"
    export SCHREINER_PAY_WEBHOOK_SECRET="schreiner-pay-dev-webhook-secret-change-me"
    uvicorn examples.python_fastapi_merchant:app --port 9000
"""

from __future__ import annotations

import json
import os
from typing import Any

import httpx
from fastapi import FastAPI, Header, HTTPException, Request, status

from schreiner_pay import verify_webhook_signature

SCHREINER_PAY_URL = os.getenv("SCHREINER_PAY_URL", "http://127.0.0.1:8000").rstrip("/")
SCHREINER_PAY_API_KEY = os.getenv("SCHREINER_PAY_API_KEY", "").strip()
WEBHOOK_SECRET = os.getenv(
    "SCHREINER_PAY_WEBHOOK_SECRET", "schreiner-pay-dev-webhook-secret-change-me"
)

app = FastAPI(title="Example Merchant Backend")


@app.post("/orders/{order_id}/pay")
async def start_crypto_checkout(
    order_id: str,
    amount_usd: str = "49.00",
    chain: str = "base",
    asset: str = "USDC",
) -> dict[str, Any]:
    headers: dict[str, str] = {
        "Content-Type": "application/json",
        # Retrying this order_id never double-allocates an HD derivation index
        "Idempotency-Key": f"order-{order_id}",
    }
    if SCHREINER_PAY_API_KEY:
        headers["Authorization"] = f"Bearer {SCHREINER_PAY_API_KEY}"

    payload = {
        "chain": chain,
        "asset": asset,
        "amount_usd": amount_usd,
        "merchant_order_id": order_id,
        "webhook_url": "https://merchant.example/webhooks/schreiner-pay",
        "return_url": f"https://merchant.example/orders/{order_id}",
    }
    async with httpx.AsyncClient(timeout=10.0) as client:
        res = await client.post(
            f"{SCHREINER_PAY_URL}/api/v1/checkouts",
            headers=headers,
            json=payload,
        )
        res.raise_for_status()
        checkout = res.json()

    return {
        "order_id": order_id,
        "checkout_id": checkout["id"],
        "checkout_url": checkout["checkout_url"],
        "deposit_address": checkout["deposit_address"],
    }


@app.post("/webhooks/schreiner-pay")
async def receive_webhook(
    request: Request,
    x_timestamp: str = Header(..., alias="X-Schreiner-Pay-Timestamp"),
    x_signature: str = Header(..., alias="X-Schreiner-Pay-Signature"),
    x_event: str = Header(default="unknown", alias="X-Schreiner-Pay-Event"),
) -> dict[str, Any]:
    raw_body = await request.body()
    if not verify_webhook_signature(
        secret=WEBHOOK_SECRET,
        timestamp=x_timestamp,
        signature=x_signature,
        raw_body=raw_body,
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid webhook signature",
        )

    event = json.loads(raw_body.decode("utf-8"))
    if x_event == "checkout.confirmed":
        # Fulfill order idempotently here using event["data"]["merchant_order_id"]
        return {
            "ok": True,
            "fulfilled_order": event.get("data", {}).get("merchant_order_id"),
            "tx_hash": event.get("data", {}).get("tx_hash"),
        }

    return {"ok": True, "ignored_event": x_event}
