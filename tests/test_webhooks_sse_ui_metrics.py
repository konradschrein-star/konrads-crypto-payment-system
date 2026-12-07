"""Tests for signed webhook outbox + retry + replay, hosted checkout UI anti-slop checks,
real-time Server-Sent Events (/stream), and Prometheus /metrics."""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path

import httpx
import pytest

from schreiner_pay.app import create_app
from schreiner_pay.config import Settings
from schreiner_pay.watcher import serialize_sse_payload
from schreiner_pay.webhooks import sign_webhook_payload, verify_webhook_signature

ETH_XPUB = (
    "xpub6DCoCpSuQZB2jawqnGMEPS63ePKWkwWPH4TU45Q7LPXWuNd8TMtVxRrgjtEshuqp"
    "K3mdhaWHPFsBngh5GFZaM6si3yZdUsT8ddYM3PwnATt"
)
SOLANA_RECIPIENT = "CBnQHUNVvgAj6eZGYPfnjQhhWZCifKD2W2vj9AscxbCX"

_EMOJI_RE = re.compile(
    "["
    "\U0001F300-\U0001F9FF"
    "\U0001FA00-\U0001FAFF"
    "\u2600-\u27BF"
    "]",
    flags=re.UNICODE,
)


def _settings(tmp_path: Path, **overrides: object) -> Settings:
    params: dict[str, object] = {
        "merchant_name": "Acme Commerce",
        "db_path": str(tmp_path / "schreiner-pay.db"),
        "base_url": "https://pay.merchant.example",
        "evm_xpub": ETH_XPUB,
        "solana_recipient": SOLANA_RECIPIENT,
        "enable_watcher": False,
        "enable_webhook_worker": False,
        "webhook_secret": "whsec_live_987654321",
        "webhook_max_attempts": 2,
        "webhook_backoff_base_seconds": 0.0,
    }
    params.update(overrides)
    return Settings(**params)  # type: ignore[arg-type]


def test_hmac_webhook_signing_and_verification() -> None:
    secret = "whsec_demo_secret"
    body = b'{"event":"checkout.confirmed","data":{"checkout_id":"chk_1"}}'
    ts, sig = sign_webhook_payload(secret, body, timestamp=1_750_000_000)

    assert sig.startswith("v1=")
    assert verify_webhook_signature(secret, body, ts, sig, now=1_750_000_050) is True
    # Tampered payload fails
    assert verify_webhook_signature(secret, body + b" ", ts, sig, now=1_750_000_050) is False
    # Wrong secret fails
    assert verify_webhook_signature("wrong", body, ts, sig, now=1_750_000_050) is False
    # Replay outside tolerance window fails
    assert (
        verify_webhook_signature(
            secret, body, ts, sig, tolerance_seconds=300, now=1_750_000_500
        )
        is False
    )


@pytest.mark.asyncio
async def test_webhook_outbox_retry_dead_letter_and_replay(tmp_path: Path) -> None:
    received: list[dict[str, object]] = []
    mode = {"should_fail": True}

    def hook_handler(request: httpx.Request) -> httpx.Response:
        received.append(
            {
                "url": str(request.url),
                "body": request.content,
                "headers": dict(request.headers),
            }
        )
        if mode["should_fail"]:
            return httpx.Response(503, text="upstream temporarily unavailable")
        return httpx.Response(200, json={"ok": True})

    wh_client = httpx.AsyncClient(transport=httpx.MockTransport(hook_handler))
    cfg = _settings(tmp_path)
    app = create_app(cfg, webhook_client=wh_client)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        chk = (
            await client.post(
                "/api/v1/checkouts",
                json={
                    "chain": "base",
                    "asset": "USDC",
                    "amount_usd": "42.00",
                    "webhook_url": "https://merchant.example/webhooks/schreiner-pay",
                },
            )
        ).json()

        # Record confirmed settlement to enqueue transactional webhook
        app.state.schreiner_pay.db.record_payment_progress(
            checkout_id=chk["id"],
            tx_hash="0x" + "ef" * 32,
            received_minor=42_000_000,
            confirmations=3,
            max_webhook_attempts=cfg.webhook_max_attempts,
        )

        # Attempt 1 -> fails -> stays pending with retry scheduled
        res1 = await app.state.schreiner_pay.webhook_worker.process_due()
        assert len(res1) == 1
        assert res1[0]["status"] == "pending"
        assert res1[0]["attempts"] == 1

        # Attempt 2 -> hits max_attempts=2 -> transitions to dead_letter
        res2 = await app.state.schreiner_pay.webhook_worker.process_due()
        assert len(res2) == 1
        assert res2[0]["status"] == "dead_letter"
        delivery_id = res2[0]["id"]

        dlq = (
            await client.get("/api/v1/webhooks/deliveries?status=dead_letter")
        ).json()["deliveries"]
        assert len(dlq) == 1
        assert dlq[0]["id"] == delivery_id

        # Merchant recovers -> replay endpoint dispatches immediately with valid HMAC signature
        mode["should_fail"] = False
        replay = await client.post(
            f"/api/v1/webhooks/deliveries/{delivery_id}/replay"
        )
        assert replay.status_code == 200
        assert replay.json()["delivery"]["status"] == "delivered"

        last = received[-1]
        hdrs = last["headers"]
        assert isinstance(hdrs, dict)
        assert verify_webhook_signature(
            cfg.webhook_secret,
            last["body"],  # type: ignore[arg-type]
            hdrs["x-schreiner-pay-timestamp"],
            hdrs["x-schreiner-pay-signature"],
        )

    await wh_client.aclose()
    app.state.schreiner_pay.db.close()


@pytest.mark.asyncio
async def test_hosted_checkout_html_svg_qr_and_anti_slop_policy(tmp_path: Path) -> None:
    app = create_app(_settings(tmp_path))

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        chk = (
            await client.post(
                "/api/v1/checkouts",
                json={
                    "chain": "base",
                    "asset": "USDC",
                    "amount_usd": "19.50",
                    "merchant_order_id": "INV-9001",
                    "return_url": "https://merchant.example/thanks",
                },
            )
        ).json()

        page = await client.get(f"/pay/{chk['id']}")
        assert page.status_code == 200
        assert "text/html" in page.headers["content-type"]
        body = page.text

        # Required checkout UI elements & tokens
        assert "<svg " in body
        assert chk["deposit_address"] in body
        assert "19.50" in body
        assert "EventSource" in body
        assert "/api/v1/checkouts/" in body
        assert "tabular-nums" in body
        assert "#FCFCFC" in body
        assert "#08090A" in body
        assert "#4F6782" in body
        assert "#7A94B0" in body
        assert "#2F6A4C" in body
        assert "#93C2A6" in body
        assert "basescan.org/token/" in body

        # Strict anti-slop policy: zero purple/indigo/violet, zero emojis, zero em/en dashes
        lower = body.lower()
        for forbidden in (
            "indigo",
            "purple",
            "violet",
            "fuchsia",
            "#6366f1",
            "#8b5cf6",
            "#a855f7",
            "#4f46e5",
            "#818cf8",
            "bg-zinc-950",
            "bg-zinc-900",
        ):
            assert forbidden not in lower, f"Forbidden design token found: {forbidden}"

        assert "\u2014" not in body, "Em dash found in checkout HTML"
        assert "\u2013" not in body, "En dash found in checkout HTML"
        assert _EMOJI_RE.search(body) is None, "Emoji found in checkout HTML"

        # Direct SVG QR endpoint
        qr_res = await client.get(f"/api/v1/checkouts/{chk['id']}/qr.svg")
        assert qr_res.status_code == 200
        assert "image/svg+xml" in qr_res.headers["content-type"]
        assert "<svg " in qr_res.text

    app.state.schreiner_pay.db.close()


@pytest.mark.asyncio
async def test_sse_stream_pushes_live_confirmation_updates_and_metrics(
    tmp_path: Path,
) -> None:
    app = create_app(_settings(tmp_path))

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        chk = (
            await client.post(
                "/api/v1/checkouts",
                json={"chain": "base", "asset": "USDC", "amount_usd": "88.00"},
            )
        ).json()
        cid = chk["id"]

        # Quick snapshot mode (?once=1)
        snap = await client.get(f"/api/v1/checkouts/{cid}/stream?once=1")
        assert snap.status_code == 200
        assert "text/event-stream" in snap.headers["content-type"]
        assert "event: checkout.state" in snap.text
        assert '"status":"pending"' in snap.text

        # Full live multi-event SSE stream test: publish confirming -> confirmed while reading
        received_events: list[tuple[str, dict[str, object]]] = []

        async def publish_progress() -> None:
            # Wait briefly until subscriber attaches to event_bus
            for _ in range(50):
                if app.state.schreiner_pay.event_bus.active_subscriber_count() > 0:
                    break
                await asyncio.sleep(0.01)

            u1, _, _ = app.state.schreiner_pay.db.record_payment_progress(
                checkout_id=cid,
                tx_hash="0x" + "77" * 32,
                received_minor=88_000_000,
                confirmations=1,
            )
            app.state.schreiner_pay.event_bus.publish(cid, serialize_sse_payload(u1))
            await asyncio.sleep(0.02)

            u2, _, _ = app.state.schreiner_pay.db.record_payment_progress(
                checkout_id=cid,
                tx_hash="0x" + "77" * 32,
                received_minor=88_000_000,
                confirmations=2,
            )
            app.state.schreiner_pay.metrics.inc(
                "schreiner_pay_checkouts_confirmed_total", chain="base", asset="USDC"
            )
            app.state.schreiner_pay.event_bus.publish(cid, serialize_sse_payload(u2))

        pub_task = asyncio.create_task(publish_progress())
        current_event = ""
        async with client.stream("GET", f"/api/v1/checkouts/{cid}/stream") as stream:
            assert stream.status_code == 200
            async for line in stream.aiter_lines():
                if line.startswith("event: "):
                    current_event = line[7:].strip()
                elif line.startswith("data: "):
                    received_events.append((current_event, json.loads(line[6:])))
        await pub_task

        assert [e[0] for e in received_events] == [
            "checkout.state",
            "checkout.update",
            "checkout.update",
        ]
        assert [e[1]["status"] for e in received_events] == [
            "pending",
            "confirming",
            "confirmed",
        ]
        assert received_events[-1][1]["confirmations"] == 2
        assert received_events[-1][1]["explorer_url"] == f"https://basescan.org/tx/{'0x' + '77' * 32}"

        # Prometheus /metrics check
        metrics_res = await client.get("/metrics")
        assert metrics_res.status_code == 200
        assert "text/plain" in metrics_res.headers["content-type"]
        m = metrics_res.text
        assert 'schreiner_pay_checkouts_created_total{asset="USDC",chain="base"} 1' in m
        assert 'schreiner_pay_checkouts_confirmed_total{asset="USDC",chain="base"} 1' in m
        assert "schreiner_pay_active_checkouts 0" in m
        assert "schreiner_pay_sse_connections 0" in m

    app.state.schreiner_pay.db.close()
