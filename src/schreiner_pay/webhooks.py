"""Durable transactional HMAC-SHA256 webhook signer, verifier, and retry worker."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import time
from typing import Any

import httpx

from schreiner_pay.config import Settings
from schreiner_pay.db import Database
from schreiner_pay.metrics import MetricsRegistry

logger = logging.getLogger("schreiner_pay.webhooks")


def sign_webhook_payload(
    secret: str,
    raw_body: bytes | str,
    timestamp: int | None = None,
) -> tuple[str, str]:
    """Compute X-Schreiner-Pay-Timestamp and X-Schreiner-Pay-Signature (v1=<hmac-sha256-hex>)."""
    ts = int(time.time()) if timestamp is None else int(timestamp)
    body_bytes = raw_body.encode("utf-8") if isinstance(raw_body, str) else raw_body
    signing_input = f"{ts}.".encode("ascii") + body_bytes
    digest = hmac.new(
        secret.encode("utf-8"), signing_input, hashlib.sha256
    ).hexdigest()
    return str(ts), f"v1={digest}"


def verify_webhook_signature(
    secret: str,
    raw_body: bytes | str,
    timestamp: str | int,
    signature: str,
    *,
    tolerance_seconds: int = 300,
    now: int | None = None,
) -> bool:
    """Verify an incoming Schreiner Payment System webhook signature in constant time."""
    try:
        ts_int = int(str(timestamp).strip())
    except ValueError:
        return False

    if tolerance_seconds > 0:
        current = int(time.time()) if now is None else int(now)
        if abs(current - ts_int) > tolerance_seconds:
            return False

    sig_clean = signature.strip()
    if not sig_clean.startswith("v1="):
        return False

    _, expected = sign_webhook_payload(secret, raw_body, timestamp=ts_int)
    return hmac.compare_digest(sig_clean, expected)


class WebhookWorker:
    """Background outbox dispatcher with exponential backoff and dead-letter handling."""

    def __init__(
        self,
        *,
        db: Database,
        settings: Settings,
        metrics: MetricsRegistry,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.db = db
        self.settings = settings
        self.metrics = metrics
        self._external_client = http_client

    async def deliver_one(self, delivery: dict[str, Any]) -> dict[str, Any]:
        """Attempt HTTP delivery of a single outbox row and persist outcome."""
        raw_body = str(delivery["payload_json"]).encode("utf-8")
        ts, sig = sign_webhook_payload(self.settings.webhook_secret, raw_body)
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "Schreiner-Pay-Webhook/1.0",
            "X-Schreiner-Pay-Timestamp": ts,
            "X-Schreiner-Pay-Signature": sig,
            "X-Schreiner-Pay-Event": str(delivery["event_type"]),
            "X-Schreiner-Pay-Delivery-Id": str(delivery["id"]),
        }

        status_code: int | None = None
        error_msg: str | None = None
        try:
            if self._external_client is not None:
                resp = await self._external_client.post(
                    delivery["target_url"],
                    content=raw_body,
                    headers=headers,
                    timeout=self.settings.webhook_timeout_seconds,
                )
            else:
                async with httpx.AsyncClient(
                    timeout=self.settings.webhook_timeout_seconds
                ) as client:
                    resp = await client.post(
                        delivery["target_url"],
                        content=raw_body,
                        headers=headers,
                    )
            status_code = resp.status_code
            if 200 <= status_code < 300:
                updated = self.db.mark_webhook_delivered(delivery["id"], status_code)
                self.metrics.inc("schreiner_pay_webhook_deliveries_total", status="delivered")
                return updated
            error_msg = f"HTTP {status_code}: {resp.text[:240]}"
        except httpx.HTTPError as exc:
            error_msg = f"HTTP transport error: {exc}"
        except Exception as exc:
            error_msg = f"Unexpected webhook error: {exc}"

        updated = self.db.mark_webhook_failed(
            delivery["id"],
            status_code=status_code,
            error=error_msg or "Unknown webhook failure",
            backoff_base_seconds=self.settings.webhook_backoff_base_seconds,
        )
        self.metrics.inc(
            "schreiner_pay_webhook_deliveries_total",
            status="dead_letter" if updated["status"] == "dead_letter" else "retry",
        )
        return updated

    async def process_due(self, limit: int = 20) -> list[dict[str, Any]]:
        """Dispatch all currently due pending webhook deliveries."""
        due = self.db.list_due_webhooks(limit=limit)
        results: list[dict[str, Any]] = []
        for delivery in due:
            results.append(await self.deliver_one(delivery))
        return results

    async def replay_delivery(self, delivery_id: str) -> dict[str, Any] | None:
        """Reset a failed/dead-letter webhook delivery and attempt immediate dispatch."""
        reset = self.db.reset_webhook_for_replay(delivery_id)
        if reset is None:
            return None
        return await self.deliver_one(reset)

    async def run_forever(self) -> None:
        """Continuously drain due webhook deliveries until cancelled."""
        while True:
            try:
                await self.process_due()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Webhook worker loop error: %s", exc)
            await asyncio.sleep(self.settings.webhook_poll_interval_seconds)
