"""End-to-end tests for checkout creation, EVM eth_getLogs watcher, Solana SPL watcher,
Tron TRC-20 verification, counterfeit token rejection, and global tx_hash anti-replay 409."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest

from schreiner_pay.app import create_app
from schreiner_pay.chains import CHAINS, ERC20_TRANSFER_TOPIC
from schreiner_pay.config import Settings
from schreiner_pay.hd import b58check_decode

ETH_XPUB = (
    "xpub6DCoCpSuQZB2jawqnGMEPS63ePKWkwWPH4TU45Q7LPXWuNd8TMtVxRrgjtEshuqp"
    "K3mdhaWHPFsBngh5GFZaM6si3yZdUsT8ddYM3PwnATt"
)
TRON_XPUB = (
    "xpub6D1AabNHCupeiLM65ZR9UStMhJ1vCpyV4XbZdyhMZBiJXALQtmn9p42VTQckoHVn"
    "8WNqS7dqnJokZHAHcHGoaQgmv8D45oNUKx6DZMNZBCd"
)
SOLANA_RECIPIENT = "CBnQHUNVvgAj6eZGYPfnjQhhWZCifKD2W2vj9AscxbCX"
COUNTERFEIT_EVM_CONTRACT = "0x1111111111111111111111111111111111111111"
COUNTERFEIT_SOL_MINT = "FakeMint11111111111111111111111111111111111"
COUNTERFEIT_TRON_CONTRACT = "TLBaRhANQoJFTqre9Nf1mjuwNWjCJeYqUL"


def _pad32_addr(addr: str) -> str:
    return "0x" + addr.lower().removeprefix("0x").rjust(64, "0")


def _pad32_uint(amount: int) -> str:
    return "0x" + hex(amount)[2:].rjust(64, "0")


def _make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "merchant_name": "Acme Commerce",
        "db_path": str(tmp_path / "schreiner-pay.db"),
        "base_url": "https://pay.merchant.example",
        "evm_xpub": ETH_XPUB,
        "tron_xpub": TRON_XPUB,
        "solana_recipient": SOLANA_RECIPIENT,
        "enable_watcher": False,
        "enable_webhook_worker": False,
        "webhook_secret": "whsec_test_secret_12345",
        "webhook_max_attempts": 3,
        "webhook_backoff_base_seconds": 0.01,
    }
    defaults.update(overrides)
    return Settings(**defaults)


@pytest.mark.asyncio
async def test_checkout_creation_derives_hd_addresses_and_solana_reference(
    tmp_path: Path,
) -> None:
    settings = _make_settings(tmp_path, api_key="schreiner_pay_secret_key")
    app = create_app(settings)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        health = await client.get("/health")
        assert health.status_code == 200
        assert health.json()["journal_mode"] == "wal"
        assert health.json()["watch_only"] is True

        # Missing API key rejected
        unauth = await client.post(
            "/api/v1/checkouts",
            json={"chain": "base", "asset": "USDC", "amount_usd": "49.00"},
        )
        assert unauth.status_code == 401

        headers = {"Authorization": "Bearer schreiner_pay_secret_key"}
        r0 = await client.post(
            "/api/v1/checkouts",
            headers=headers,
            json={
                "chain": "base",
                "asset": "USDC",
                "amount_usd": "49.00",
                "merchant_order_id": "ORD-001",
            },
        )
        assert r0.status_code == 201
        c0 = r0.json()
        assert c0["deposit_address"] == "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
        assert c0["derivation_index"] == 0
        assert c0["derivation_path"] == "m/0/0"
        assert c0["amount_minor"] == 49_000_000
        assert c0["payment_uri"] == (
            "ethereum:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913@8453/transfer"
            "?address=0x9858EfFD232B4033E47d90003D41EC34EcaEda94&uint256=49000000"
        )

        # Second EVM checkout atomically increments HD cursor -> index 1
        r1 = await client.post(
            "/api/v1/checkouts",
            headers={"X-API-Key": "schreiner_pay_secret_key"},
            json={"chain": "arbitrum", "asset": "USDT", "amount_usd": "12.50"},
        )
        assert r1.status_code == 201
        c1 = r1.json()
        assert c1["deposit_address"] == "0x6Fac4D18c912343BF86fa7049364Dd4E424Ab9C0"
        assert c1["derivation_index"] == 1

        # Tron checkout derives official Tron BIP-44 vector
        rt = await client.post(
            "/api/v1/checkouts",
            headers=headers,
            json={"chain": "tron", "asset": "USDT", "amount_usd": "25"},
        )
        assert rt.status_code == 201
        ct = rt.json()
        assert ct["deposit_address"] == "TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH"
        assert ct["amount_usd"] == "25.00"

        # Solana checkout attaches unique 32-byte reference pubkey & Solana Pay URI
        rs = await client.post(
            "/api/v1/checkouts",
            headers=headers,
            json={"chain": "solana", "asset": "USDC", "amount_usd": "99.95"},
        )
        assert rs.status_code == 201
        cs = rs.json()
        assert cs["deposit_address"] == SOLANA_RECIPIENT
        assert cs["solana_reference"] is not None
        assert f"reference={cs['solana_reference']}" in cs["payment_uri"]
        assert "spl-token=EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v" in cs["payment_uri"]

    app.state.schreiner_pay.db.close()


@pytest.mark.asyncio
async def test_evm_eth_getlogs_watcher_auto_detects_and_confirms(tmp_path: Path) -> None:
    base_usdc = CHAINS["base"].tokens["USDC"].contract_address
    tx_hash = "0x" + "ab" * 32
    state = {"head_block": 1000, "tx_block": 1000}

    def rpc_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        method = body["method"]
        if method == "eth_blockNumber":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": hex(state["head_block"])})
        if method == "eth_getLogs":
            return httpx.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": [
                        {
                            "address": base_usdc,
                            "topics": [
                                ERC20_TRANSFER_TOPIC,
                                _pad32_addr("0x2222222222222222222222222222222222222222"),
                                _pad32_addr("0x9858EfFD232B4033E47d90003D41EC34EcaEda94"),
                            ],
                            "data": _pad32_uint(49_000_000),
                            "transactionHash": tx_hash,
                            "blockNumber": hex(state["tx_block"]),
                            "removed": False,
                        }
                    ],
                },
            )
        if method == "eth_getTransactionReceipt":
            return httpx.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": {
                        "status": "0x1",
                        "blockNumber": hex(state["tx_block"]),
                        "logs": [
                            {
                                "address": base_usdc,
                                "topics": [
                                    ERC20_TRANSFER_TOPIC,
                                    _pad32_addr("0x2222222222222222222222222222222222222222"),
                                    _pad32_addr("0x9858EfFD232B4033E47d90003D41EC34EcaEda94"),
                                ],
                                "data": _pad32_uint(49_000_000),
                                "removed": False,
                            }
                        ],
                    },
                },
            )
        raise AssertionError(f"Unexpected RPC method: {method}")

    rpc_client = httpx.AsyncClient(transport=httpx.MockTransport(rpc_handler))
    app = create_app(_make_settings(tmp_path), rpc_client=rpc_client)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        res = await client.post(
            "/api/v1/checkouts",
            json={
                "chain": "base",
                "asset": "USDC",
                "amount_usd": "49.00",
                "webhook_url": "https://merchant.example/hooks/schreiner-pay",
            },
        )
        cid = res.json()["id"]

        # Scan 1: block 1000 == tx_block -> 1/2 confirmations -> confirming
        await app.state.schreiner_pay.watcher.scan_once()
        chk1 = (await client.get(f"/api/v1/checkouts/{cid}")).json()
        assert chk1["status"] == "confirming"
        assert chk1["confirmations"] == 1
        assert chk1["tx_hash"] == tx_hash

        # Scan 2: head advances to 1001 -> 2/2 confirmations -> confirmed!
        state["head_block"] = 1001
        await app.state.schreiner_pay.watcher.scan_once()
        chk2 = (await client.get(f"/api/v1/checkouts/{cid}")).json()
        assert chk2["status"] == "confirmed"
        assert chk2["confirmations"] == 2
        assert chk2["confirmed_at"] is not None

        # Verify both confirming and confirmed webhooks were queued atomically in outbox
        deliveries = app.state.schreiner_pay.db.list_webhook_deliveries()
        event_types = {d["event_type"] for d in deliveries}
        assert {"checkout.confirming", "checkout.confirmed"}.issubset(event_types)

    await rpc_client.aclose()
    app.state.schreiner_pay.db.close()


@pytest.mark.asyncio
async def test_counterfeit_erc20_rejected_and_global_tx_replay_blocked_409(
    tmp_path: Path,
) -> None:
    base_usdc = CHAINS["base"].tokens["USDC"].contract_address
    fake_tx = "0x" + "11" * 32
    real_tx = "0x" + "22" * 32

    def rpc_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        method = body["method"]
        if method == "eth_blockNumber":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": hex(5005)})
        if method == "eth_getTransactionReceipt":
            txh = body["params"][0]
            if txh == fake_tx:
                return httpx.Response(
                    200,
                    json={
                        "jsonrpc": "2.0",
                        "id": body["id"],
                        "result": {
                            "status": "0x1",
                            "blockNumber": hex(5000),
                            "logs": [
                                {
                                    "address": COUNTERFEIT_EVM_CONTRACT,
                                    "topics": [
                                        ERC20_TRANSFER_TOPIC,
                                        _pad32_addr("0x3333333333333333333333333333333333333333"),
                                        _pad32_addr("0x9858EfFD232B4033E47d90003D41EC34EcaEda94"),
                                    ],
                                    "data": _pad32_uint(10_000_000),
                                }
                            ],
                        },
                    },
                )
            if txh == real_tx:
                return httpx.Response(
                    200,
                    json={
                        "jsonrpc": "2.0",
                        "id": body["id"],
                        "result": {
                            "status": "0x1",
                            "blockNumber": hex(5000),
                            "logs": [
                                {
                                    "address": base_usdc,
                                    "topics": [
                                        ERC20_TRANSFER_TOPIC,
                                        _pad32_addr("0x3333333333333333333333333333333333333333"),
                                        _pad32_addr("0x9858EfFD232B4033E47d90003D41EC34EcaEda94"),
                                    ],
                                    "data": _pad32_uint(10_000_000),
                                }
                            ],
                        },
                    },
                )
        raise AssertionError(f"Unexpected RPC call: {body}")

    rpc_client = httpx.AsyncClient(transport=httpx.MockTransport(rpc_handler))
    app = create_app(_make_settings(tmp_path), rpc_client=rpc_client)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        c1 = (
            await client.post(
                "/api/v1/checkouts",
                json={"chain": "base", "asset": "USDC", "amount_usd": "10.00"},
            )
        ).json()
        c2 = (
            await client.post(
                "/api/v1/checkouts",
                json={"chain": "base", "asset": "USDC", "amount_usd": "10.00"},
            )
        ).json()

        # 1. Counterfeit USDC transfer rejected with HTTP 422
        spoof_res = await client.post(
            f"/api/v1/checkouts/{c1['id']}/tx", json={"tx_hash": fake_tx}
        )
        assert spoof_res.status_code == 422
        assert "counterfeit" in spoof_res.json()["detail"].lower()

        # 2. Genuine Circle USDC transfer succeeds and confirms c1
        real_res = await client.post(
            f"/api/v1/checkouts/{c1['id']}/tx", json={"tx_hash": real_tx}
        )
        assert real_res.status_code == 200
        assert real_res.json()["status"] == "confirmed"

        # 3. Replaying real_tx against c2 is blocked globally with HTTP 409 Conflict!
        replay_res = await client.post(
            f"/api/v1/checkouts/{c2['id']}/tx", json={"tx_hash": real_tx}
        )
        assert replay_res.status_code == 409
        assert "already been claimed" in replay_res.json()["detail"].lower()

        # 4. Prometheus metrics reflect both security rejections
        metrics_txt = (await client.get("/metrics")).text
        assert 'schreiner_pay_counterfeit_token_rejected_total{chain="base"} 1' in metrics_txt
        assert "schreiner_pay_tx_replay_blocked_total 1" in metrics_txt

    await rpc_client.aclose()
    app.state.schreiner_pay.db.close()


@pytest.mark.asyncio
async def test_solana_pay_reference_watcher_and_counterfeit_spl_rejection(
    tmp_path: Path,
) -> None:
    official_sol_usdc = CHAINS["solana"].tokens["USDC"].contract_address
    valid_sig = "5" * 88
    spoof_sig = "4" * 88
    state: dict[str, Any] = {"reference": ""}

    def rpc_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        method = body["method"]
        if method == "getSignaturesForAddress":
            assert body["params"][0] == state["reference"]
            return httpx.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": [
                        {
                            "signature": valid_sig,
                            "err": None,
                            "confirmationStatus": "finalized",
                        }
                    ],
                },
            )
        if method == "getTransaction":
            sig = body["params"][0]
            if sig == valid_sig:
                return httpx.Response(
                    200,
                    json={
                        "jsonrpc": "2.0",
                        "id": body["id"],
                        "result": {
                            "slot": 300_000_001,
                            "transaction": {
                                "message": {
                                    "accountKeys": [
                                        {"pubkey": "BuyerWallet11111111111111111111111111111111"},
                                        {"pubkey": SOLANA_RECIPIENT},
                                        {"pubkey": state["reference"]},
                                    ]
                                }
                            },
                            "meta": {
                                "err": None,
                                # Newly created ATA: preTokenBalances omitted -> pre = 0
                                "preTokenBalances": [],
                                "postTokenBalances": [
                                    {
                                        "accountIndex": 1,
                                        "mint": official_sol_usdc,
                                        "owner": SOLANA_RECIPIENT,
                                        "uiTokenAmount": {"amount": "75000000"},
                                    }
                                ],
                            },
                        },
                    },
                )
            if sig == spoof_sig:
                return httpx.Response(
                    200,
                    json={
                        "jsonrpc": "2.0",
                        "id": body["id"],
                        "result": {
                            "slot": 300_000_002,
                            "transaction": {
                                "message": {"accountKeys": [{"pubkey": SOLANA_RECIPIENT}]}
                            },
                            "meta": {
                                "err": None,
                                "preTokenBalances": [],
                                "postTokenBalances": [
                                    {
                                        "accountIndex": 1,
                                        "mint": COUNTERFEIT_SOL_MINT,
                                        "owner": SOLANA_RECIPIENT,
                                        "uiTokenAmount": {"amount": "75000000"},
                                    }
                                ],
                            },
                        },
                    },
                )
        if method == "getSignatureStatuses":
            return httpx.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": {"value": [{"confirmationStatus": "finalized", "err": None}]},
                },
            )
        raise AssertionError(f"Unexpected Solana RPC call: {body}")

    rpc_client = httpx.AsyncClient(transport=httpx.MockTransport(rpc_handler))
    app = create_app(_make_settings(tmp_path), rpc_client=rpc_client)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        chk = (
            await client.post(
                "/api/v1/checkouts",
                json={"chain": "solana", "asset": "USDC", "amount_usd": "75.00"},
            )
        ).json()
        state["reference"] = chk["solana_reference"]

        # Counterfeit SPL mint rejected via accelerator
        spoof = await client.post(
            f"/api/v1/checkouts/{chk['id']}/tx", json={"tx_hash": spoof_sig}
        )
        assert spoof.status_code == 422
        assert "counterfeit" in spoof.json()["detail"].lower()

        # Autonomous Solana Pay reference watcher detects & finalizes checkout
        await app.state.schreiner_pay.watcher.scan_once()
        updated = (await client.get(f"/api/v1/checkouts/{chk['id']}")).json()
        assert updated["status"] == "confirmed"
        assert updated["tx_hash"] == valid_sig
        assert updated["received_minor"] == 75_000_000

    await rpc_client.aclose()
    app.state.schreiner_pay.db.close()


@pytest.mark.asyncio
async def test_tron_trc20_watcher_verification_and_expiration(tmp_path: Path) -> None:
    tron_usdt = CHAINS["tron"].tokens["USDT"].contract_address
    tron_usdt_hex = b58check_decode(tron_usdt).hex()
    recipient_hex20 = b58check_decode("TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH").hex()[2:]
    tron_tx = "cd" * 32

    def tron_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/transactions/trc20"):
            return httpx.Response(
                200,
                json={
                    "data": [
                        {
                            "transaction_id": tron_tx,
                            "to": "TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH",
                            "value": "30000000",
                            "token_info": {"address": tron_usdt},
                        }
                    ]
                },
            )
        if path.endswith("/wallet/gettransactioninfobyid"):
            return httpx.Response(
                200,
                json={
                    "id": tron_tx,
                    "blockNumber": 60_000_000,
                    "receipt": {"result": "SUCCESS"},
                    "log": [
                        {
                            "address": tron_usdt_hex[2:],
                            "topics": [
                                ERC20_TRANSFER_TOPIC.removeprefix("0x"),
                                "0" * 64,
                                recipient_hex20.rjust(64, "0"),
                            ],
                            "data": hex(30_000_000)[2:].rjust(64, "0"),
                        }
                    ],
                },
            )
        if path.endswith("/wallet/getnowblock"):
            return httpx.Response(
                200, json={"block_header": {"raw_data": {"number": 60_000_025}}}
            )
        raise AssertionError(f"Unexpected TronGrid call: {request.url}")

    rpc_client = httpx.AsyncClient(transport=httpx.MockTransport(tron_handler))
    app = create_app(_make_settings(tmp_path), rpc_client=rpc_client)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        chk = (
            await client.post(
                "/api/v1/checkouts",
                json={"chain": "tron", "asset": "USDT", "amount_usd": "30.00"},
            )
        ).json()
        await app.state.schreiner_pay.watcher.scan_once()
        done = (await client.get(f"/api/v1/checkouts/{chk['id']}")).json()
        assert done["status"] == "confirmed"
        assert done["confirmations"] == 26
        assert done["tx_hash"] == tron_tx

        # Create a second checkout and backdate its expires_at to verify expiration
        exp_chk = (
            await client.post(
                "/api/v1/checkouts",
                json={"chain": "base", "asset": "USDC", "amount_usd": "5.00"},
            )
        ).json()
        past_iso = (
            (datetime.now(timezone.utc) - timedelta(minutes=5))
            .isoformat()
            .replace("+00:00", "Z")
        )
        with app.state.schreiner_pay.db._lock:
            app.state.schreiner_pay.db._conn.execute(
                "UPDATE checkouts SET expires_at = ? WHERE id = ?",
                (past_iso, exp_chk["id"]),
            )
        await app.state.schreiner_pay.watcher.scan_once()
        after_exp = (await client.get(f"/api/v1/checkouts/{exp_chk['id']}")).json()
        assert after_exp["status"] == "expired"

    await rpc_client.aclose()
    app.state.schreiner_pay.db.close()


@pytest.mark.asyncio
async def test_tron_counterfeit_trc20_rejected_and_underpaid_marked(
    tmp_path: Path,
) -> None:
    tron_usdt = CHAINS["tron"].tokens["USDT"].contract_address
    tron_usdt_hex = b58check_decode(tron_usdt).hex()
    fake_tron_hex = b58check_decode(COUNTERFEIT_TRON_CONTRACT).hex()
    recipient_hex20 = b58check_decode("TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH").hex()[2:]
    fake_tx = "aa" * 32
    underpaid_tx = "bb" * 32

    def tron_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/wallet/gettransactioninfobyid"):
            tx_id = json.loads(request.content)["value"]
            if tx_id == fake_tx:
                return httpx.Response(
                    200,
                    json={
                        "id": fake_tx,
                        "blockNumber": 60_000_000,
                        "receipt": {"result": "SUCCESS"},
                        "log": [
                            {
                                "address": fake_tron_hex[2:],
                                "topics": [
                                    ERC20_TRANSFER_TOPIC.removeprefix("0x"),
                                    "0" * 64,
                                    recipient_hex20.rjust(64, "0"),
                                ],
                                "data": hex(50_000_000)[2:].rjust(64, "0"),
                            }
                        ],
                    },
                )
            return httpx.Response(
                200,
                json={
                    "id": underpaid_tx,
                    "blockNumber": 60_000_000,
                    "receipt": {"result": "SUCCESS"},
                    "log": [
                        {
                            "address": tron_usdt_hex[2:],
                            "topics": [
                                ERC20_TRANSFER_TOPIC.removeprefix("0x"),
                                "0" * 64,
                                recipient_hex20.rjust(64, "0"),
                            ],
                            "data": hex(10_000_000)[2:].rjust(64, "0"),
                        }
                    ],
                },
            )
        if path.endswith("/wallet/getnowblock"):
            return httpx.Response(
                200, json={"block_header": {"raw_data": {"number": 60_000_030}}}
            )
        raise AssertionError(f"Unexpected TronGrid call: {request.url}")

    rpc_client = httpx.AsyncClient(transport=httpx.MockTransport(tron_handler))
    app = create_app(_make_settings(tmp_path), rpc_client=rpc_client)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        chk = (
            await client.post(
                "/api/v1/checkouts",
                json={"chain": "tron", "asset": "USDT", "amount_usd": "50.00"},
            )
        ).json()

        # Counterfeit TRC-20 contract rejected with HTTP 422
        spoof = await client.post(
            f"/api/v1/checkouts/{chk['id']}/tx", json={"tx_hash": fake_tx}
        )
        assert spoof.status_code == 422
        assert "counterfeit" in spoof.json()["detail"].lower()

        # Underpaid official USDT transfer marks status = underpaid (never confirmed!)
        partial = await client.post(
            f"/api/v1/checkouts/{chk['id']}/tx", json={"tx_hash": underpaid_tx}
        )
        assert partial.status_code == 200
        assert partial.json()["status"] == "underpaid"
        assert partial.json()["received_minor"] == 10_000_000

    await rpc_client.aclose()
    app.state.schreiner_pay.db.close()

