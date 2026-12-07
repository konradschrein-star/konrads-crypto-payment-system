"""Tests for idempotency keys, SSRF guard, security headers, sandbox UI, demo simulator, and CLI."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import httpx
import pytest

from schreiner_pay.app import create_app
from schreiner_pay.cli import main as cli_main
from schreiner_pay.config import Settings
from schreiner_pay.webhooks import sign_webhook_payload

EVM_XPUB = (
    "xpub6DCoCpSuQZB2jawqnGMEPS63ePKWkwWPH4TU45Q7LPXWuNd8TMtVxRrgjtEshuqp"
    "K3mdhaWHPFsBngh5GFZaM6si3yZdUsT8ddYM3PwnATt"
)
TRON_XPUB = (
    "xpub6D1AabNHCupeiLM65ZR9UStMhJ1vCpyV4XbZdyhMZBiJXALQtmn9p42VTQckoHVn"
    "8WNqS7dqnJokZHAHcHGoaQgmv8D45oNUKx6DZMNZBCd"
)
SOLANA_RECIPIENT = "CBnQHUNVvgAj6eZGYPfnjQhhWZCifKD2W2vj9AscxbCX"


def _make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    params: dict[str, Any] = {
        "merchant_name": "Schreiner Test Shop",
        "db_path": str(tmp_path / "schreiner-pay.db"),
        "base_url": "https://pay.example",
        "evm_xpub": EVM_XPUB,
        "tron_xpub": TRON_XPUB,
        "solana_recipient": SOLANA_RECIPIENT,
        "webhook_secret": "test-hmac-secret",
        "enable_watcher": False,
        "enable_webhook_worker": False,
    }
    params.update(overrides)
    return Settings(**params)


@pytest.mark.asyncio
async def test_idempotency_key_replays_without_bumping_hd_index_and_detects_conflicts(
    tmp_path: Path,
) -> None:
    app = create_app(_make_settings(tmp_path))
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="https://pay.example") as client:
        payload = {
            "chain": "base",
            "asset": "USDC",
            "amount_usd": "29.50",
            "merchant_order_id": "ORD-IDEM-1",
        }
        r1 = await client.post(
            "/api/v1/checkouts",
            json=payload,
            headers={"Idempotency-Key": "idem-order-1"},
        )
        assert r1.status_code == 201
        c1 = r1.json()
        assert c1["derivation_index"] == 0

        # Exact replay returns 200 with X-Idempotency-Replayed: true and identical address
        r2 = await client.post(
            "/api/v1/checkouts",
            json=payload,
            headers={"Idempotency-Key": "idem-order-1"},
        )
        assert r2.status_code == 200
        assert r2.headers.get("x-idempotency-replayed") == "true"
        c2 = r2.json()
        assert c2["id"] == c1["id"]
        assert c2["deposit_address"] == c1["deposit_address"]
        assert c2["derivation_index"] == 0

        # Same key with different amount must fail with 409 Conflict
        r_conflict = await client.post(
            "/api/v1/checkouts",
            json={**payload, "amount_usd": "99.00"},
            headers={"Idempotency-Key": "idem-order-1"},
        )
        assert r_conflict.status_code == 409

        # Next fresh checkout allocates index 1 (proving replay did not burn an HD index)
        r3 = await client.post(
            "/api/v1/checkouts",
            json={**payload, "merchant_order_id": "ORD-IDEM-2"},
            headers={"Idempotency-Key": "idem-order-2"},
        )
        assert r3.status_code == 201
        assert r3.json()["derivation_index"] == 1
    app.state.schreiner_pay.db.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "bad_url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:9000/hook",
        "http://localhost:9000/hook",
        "http://10.0.0.4/webhook",
        "http://192.168.1.50/webhook",
        "http://service.internal/webhook",
    ],
)
async def test_webhook_ssrf_guard_blocks_private_and_metadata_hosts(
    tmp_path: Path, bad_url: str
) -> None:
    app = create_app(_make_settings(tmp_path, allow_private_webhooks=False))
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="https://pay.example") as client:
        res = await client.post(
            "/api/v1/checkouts",
            json={
                "chain": "base",
                "asset": "USDC",
                "amount_usd": "10.00",
                "webhook_url": bad_url,
            },
        )
        assert res.status_code == 422
    app.state.schreiner_pay.db.close()


@pytest.mark.asyncio
async def test_webhook_ssrf_guard_allows_private_when_explicitly_enabled(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path, allow_private_webhooks=True))
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="https://pay.example") as client:
        res = await client.post(
            "/api/v1/checkouts",
            json={
                "chain": "base",
                "asset": "USDC",
                "amount_usd": "10.00",
                "webhook_url": "http://127.0.0.1:9001/webhooks/schreiner-pay",
            },
        )
        assert res.status_code == 201
    app.state.schreiner_pay.db.close()


@pytest.mark.asyncio
async def test_security_headers_and_sandbox_ui_anti_slop(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path, demo_mode=True))
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="https://pay.example") as client:
        root = await client.get("/")
        assert root.status_code == 200
        assert root.headers.get("x-content-type-options") == "nosniff"
        assert root.headers.get("x-frame-options") == "DENY"
        assert root.headers.get("referrer-policy") == "no-referrer"
        assert root.json()["sandbox"] == "/sandbox"
        assert root.json()["demo_mode"] is True

        sb = await client.get("/sandbox")
        assert sb.status_code == 200
        html = sb.text
        assert "Schreiner Payment System - Watch-Only Sandbox" in html
        assert "Demo simulator ON" in html
        assert not re.search(
            r"indigo|purple|violet|fuchsia|#6366f1|#8b5cf6|#a855f7|#4f46e5|#818cf8|\u2014|\u2013",
            html,
            re.IGNORECASE,
        )
    app.state.schreiner_pay.db.close()


@pytest.mark.asyncio
async def test_demo_simulator_disabled_in_prod_and_works_in_demo_mode(tmp_path: Path) -> None:
    # 1. Disabled by default (404)
    prod_app = create_app(_make_settings(tmp_path / "prod", demo_mode=False))
    prod_transport = httpx.ASGITransport(app=prod_app)
    async with httpx.AsyncClient(transport=prod_transport, base_url="https://pay.example") as client:
        c = (
            await client.post(
                "/api/v1/checkouts",
                json={"chain": "base", "asset": "USDC", "amount_usd": "15.00"},
            )
        ).json()
        pay_html = (await client.get(f"/pay/{c['id']}")).text
        assert "Simulate on-chain settlement" not in pay_html
        sim = await client.post(f"/api/v1/demo/checkouts/{c['id']}/simulate")
        assert sim.status_code == 404
    prod_app.state.schreiner_pay.db.close()

    # 2. Enabled in demo mode (progresses to confirmed + enqueues webhook)
    demo_app = create_app(_make_settings(tmp_path / "demo", demo_mode=True))
    demo_transport = httpx.ASGITransport(app=demo_app)
    async with httpx.AsyncClient(transport=demo_transport, base_url="https://pay.example") as client:
        c = (
            await client.post(
                "/api/v1/checkouts",
                json={
                    "chain": "base",
                    "asset": "USDC",
                    "amount_usd": "15.00",
                    "webhook_url": "https://merchant.example/webhooks/schreiner-pay",
                },
            )
        ).json()
        pay_html = (await client.get(f"/pay/{c['id']}")).text
        assert "Simulate on-chain settlement" in pay_html
        sim = await client.post(f"/api/v1/demo/checkouts/{c['id']}/simulate")
        assert sim.status_code == 200
        settled = sim.json()
        assert settled["status"] == "confirmed"
        assert settled["tx_hash"].startswith("0x")
        assert settled["confirmations"] == settled["required_confirmations"]
        deliveries = demo_app.state.schreiner_pay.db.list_webhook_deliveries()
        assert any(d["event_type"] == "checkout.confirmed" for d in deliveries)
    demo_app.state.schreiner_pay.db.close()


def test_cli_check_config_and_verify_webhook(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("SCHREINER_PAY_EVM_XPUB", EVM_XPUB)
    monkeypatch.setenv("SCHREINER_PAY_SOLANA_RECIPIENT", SOLANA_RECIPIENT)
    monkeypatch.delenv("SCHREINER_PAY_TRON_XPUB", raising=False)

    rc = cli_main(["check-config", "--json"])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is True
    assert "base" in report["enabled_chains"]
    assert "solana" in report["enabled_chains"]
    assert report["sample_addresses"]["evm"].endswith("0x9858EfFD232B4033E47d90003D41EC34EcaEda94")

    # Firewall rejects private key in check-config
    monkeypatch.setenv(
        "SCHREINER_PAY_EVM_XPUB",
        "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
    )
    rc_bad = cli_main(["check-config"])
    assert rc_bad == 2
    assert "CONFIG ERROR" in capsys.readouterr().err

    # CLI verify-webhook roundtrip
    raw_payload = '{"event":"checkout.confirmed","checkout_id":"chk_abc"}'
    ts, sig = sign_webhook_payload("cli-secret", raw_payload.encode("utf-8"), timestamp=1700000000)
    assert (
        cli_main(
            [
                "verify-webhook",
                "--secret",
                "cli-secret",
                "--timestamp",
                ts,
                "--signature",
                sig,
                "--body",
                raw_payload,
                "--tolerance",
                "0",
            ]
        )
        == 0
    )
    assert "VALID" in capsys.readouterr().out

    assert (
        cli_main(
            [
                "verify-webhook",
                "--secret",
                "wrong-secret",
                "--timestamp",
                ts,
                "--signature",
                sig,
                "--body",
                raw_payload,
                "--tolerance",
                "0",
            ]
        )
        == 1
    )


def test_node_webhook_example_cross_language_hmac_interop() -> None:
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("node binary not installed")

    example_path = (
        Path(__file__).resolve().parent.parent / "examples" / "node_webhook_receiver.mjs"
    )
    raw_payload = '{"event":"checkout.confirmed","checkout_id":"chk_crosslang"}'
    ts, sig = sign_webhook_payload("cross-lang-secret", raw_payload.encode("utf-8"))

    js_script = (
        f"import {{ verifySchreinerPayWebhook }} from {json.dumps(example_path.as_uri())};"
        f"const ok = verifySchreinerPayWebhook({{ secret: 'cross-lang-secret', timestamp: {json.dumps(ts)}, "
        f"signature: {json.dumps(sig)}, rawBody: {json.dumps(raw_payload)}, toleranceSeconds: 300 }});"
        f"const bad = verifySchreinerPayWebhook({{ secret: 'wrong', timestamp: {json.dumps(ts)}, "
        f"signature: {json.dumps(sig)}, rawBody: {json.dumps(raw_payload)}, toleranceSeconds: 300 }});"
        "if (!ok || bad) process.exit(1);"
        "console.log('NODE_HMAC_OK');"
    )
    proc = subprocess.run(
        [node_bin, "--input-type=module", "-e", js_script],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "NODE_HMAC_OK" in proc.stdout
