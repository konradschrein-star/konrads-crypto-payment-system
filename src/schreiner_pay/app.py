"""FastAPI application factory, REST endpoints, SSE live stream, and Prometheus metrics."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import secrets
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, AsyncIterator
from urllib.parse import urlparse

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse
from pydantic import BaseModel, Field

from schreiner_pay import __version__
from schreiner_pay.chains import (
    CHAINS,
    build_payment_uri,
    get_chain,
    normalize_tx_hash,
    parse_usd_amount,
)
from schreiner_pay.checkout_ui import render_checkout_html
from schreiner_pay.config import Settings
from schreiner_pay.db import Database, TxAlreadyClaimedError
from schreiner_pay.events import CheckoutEventBus
from schreiner_pay.hd import (
    b58encode,
    derive_evm_address,
    derive_tron_address,
    generate_solana_reference,
)
from schreiner_pay.metrics import MetricsRegistry
from schreiner_pay.qr import render_qr_svg
from schreiner_pay.sandbox_ui import render_sandbox_html
from schreiner_pay.verifiers import (
    CounterfeitTokenError,
    EvmVerifier,
    RpcError,
    SolanaVerifier,
    TronVerifier,
    VerificationError,
    build_verifiers,
)
from schreiner_pay.watcher import ChainWatcher, serialize_sse_payload
from schreiner_pay.webhooks import WebhookWorker


@dataclass(slots=True)
class SchreinerPayRuntime:
    """Container attached to app.state.schreiner_pay holding all runtime services."""

    settings: Settings
    db: Database
    event_bus: CheckoutEventBus
    metrics: MetricsRegistry
    evm_verifier: EvmVerifier
    solana_verifier: SolanaVerifier
    tron_verifier: TronVerifier
    watcher: ChainWatcher
    webhook_worker: WebhookWorker


class CreateCheckoutRequest(BaseModel):
    chain: str = Field(..., description="Target network: base, arbitrum, ethereum, polygon, solana, tron")
    asset: str = Field(default="USDC", description="Official stablecoin symbol: USDC or USDT")
    amount_usd: str | float | int = Field(..., description="Exact USD stablecoin amount (up to 6 decimals)")
    merchant_order_id: str | None = Field(default=None, max_length=128)
    webhook_url: str | None = Field(default=None, max_length=1024)
    return_url: str | None = Field(default=None, max_length=1024)
    expires_in_seconds: int | None = Field(default=None, ge=60, le=86400)
    metadata: dict[str, Any] = Field(default_factory=dict)


class SubmitTxRequest(BaseModel):
    tx_hash: str = Field(..., min_length=16, max_length=128)


_HTTP_422 = getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422)


def _is_private_or_local_host(hostname: str) -> bool:
    host = hostname.strip().lower().rstrip(".")
    if not host:
        return True
    if host in ("localhost", "localhost.localdomain") or host.endswith(
        (".local", ".internal", ".localhost")
    ):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _validate_http_url(
    url: str | None,
    field_name: str,
    *,
    allow_private: bool = True,
) -> str | None:
    if url is None:
        return None
    cleaned = url.strip()
    if not cleaned:
        return None
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise HTTPException(
            status_code=_HTTP_422,
            detail=f"{field_name} must be a valid http:// or https:// URL",
        )
    if not allow_private and _is_private_or_local_host(parsed.hostname):
        raise HTTPException(
            status_code=_HTTP_422,
            detail=(
                f"{field_name} cannot target loopback, link-local, or private network hosts "
                "(set SCHREINER_PAY_ALLOW_PRIVATE_WEBHOOKS=true for local development)"
            ),
        )
    return cleaned


def _compute_idempotency_fingerprint(
    *,
    chain: str,
    asset: str,
    amount_minor: int,
    merchant_order_id: str | None,
    webhook_url: str | None,
    return_url: str | None,
    metadata: dict[str, Any],
) -> str:
    canonical = json.dumps(
        {
            "chain": chain,
            "asset": asset,
            "amount_minor": amount_minor,
            "merchant_order_id": merchant_order_id,
            "webhook_url": webhook_url,
            "return_url": return_url,
            "metadata": metadata,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _synthetic_demo_tx_hash(chain_family: str) -> str:
    if chain_family == "solana":
        return b58encode(secrets.token_bytes(64))
    if chain_family == "tron":
        return secrets.token_hex(32)
    return "0x" + secrets.token_hex(32)


def _format_checkout_response(checkout: dict[str, Any], settings: Settings) -> dict[str, Any]:
    spec = get_chain(checkout["chain"])
    token = spec.get_token(checkout["asset"])
    tx_hash = checkout.get("tx_hash")
    cid = checkout["id"]
    return {
        "id": cid,
        "merchant_order_id": checkout["merchant_order_id"],
        "chain": checkout["chain"],
        "chain_name": spec.name,
        "asset": checkout["asset"],
        "token_contract": token.contract_address,
        "amount_usd": checkout["amount_usd"],
        "amount_minor": int(checkout["amount_minor"]),
        "received_minor": int(checkout["received_minor"]),
        "deposit_address": checkout["deposit_address"],
        "derivation_index": checkout["derivation_index"],
        "derivation_path": checkout["derivation_path"],
        "solana_reference": checkout["solana_reference"],
        "payment_uri": checkout["payment_uri"],
        "status": checkout["status"],
        "confirmations": int(checkout["confirmations"]),
        "required_confirmations": int(checkout["required_confirmations"]),
        "tx_hash": tx_hash,
        "explorer_url": spec.tx_explorer_link(tx_hash) if tx_hash else None,
        "checkout_url": f"{settings.base_url}/pay/{cid}",
        "stream_url": f"{settings.base_url}/api/v1/checkouts/{cid}/stream",
        "qr_url": f"{settings.base_url}/api/v1/checkouts/{cid}/qr.svg",
        "webhook_url": checkout["webhook_url"],
        "return_url": checkout["return_url"],
        "metadata": checkout["metadata"],
        "created_at": checkout["created_at"],
        "expires_at": checkout["expires_at"],
        "confirmed_at": checkout["confirmed_at"],
        "updated_at": checkout["updated_at"],
    }


def create_app(
    settings: Settings | None = None,
    *,
    rpc_client: httpx.AsyncClient | None = None,
    webhook_client: httpx.AsyncClient | None = None,
) -> FastAPI:
    """Create and wire a watch-only Schreiner Payment System FastAPI application instance."""
    cfg = settings if settings is not None else Settings.from_env()
    cfg.validate_watch_only()

    db = Database(cfg.db_path)
    event_bus = CheckoutEventBus()
    metrics = MetricsRegistry()
    evm_v, sol_v, tron_v = build_verifiers(cfg, http_client=rpc_client)
    watcher = ChainWatcher(
        db=db,
        settings=cfg,
        event_bus=event_bus,
        metrics=metrics,
        evm_verifier=evm_v,
        solana_verifier=sol_v,
        tron_verifier=tron_v,
    )
    webhook_worker = WebhookWorker(
        db=db,
        settings=cfg,
        metrics=metrics,
        http_client=webhook_client,
    )
    runtime = SchreinerPayRuntime(
        settings=cfg,
        db=db,
        event_bus=event_bus,
        metrics=metrics,
        evm_verifier=evm_v,
        solana_verifier=sol_v,
        tron_verifier=tron_v,
        watcher=watcher,
        webhook_worker=webhook_worker,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        tasks: list[asyncio.Task[None]] = []
        if cfg.enable_watcher:
            tasks.append(asyncio.create_task(watcher.run_forever(), name="schreiner-pay-watcher"))
        if cfg.enable_webhook_worker:
            tasks.append(
                asyncio.create_task(webhook_worker.run_forever(), name="schreiner-pay-webhooks")
            )
        metrics.set_gauge("schreiner_pay_active_checkouts", float(db.count_active_checkouts()))
        try:
            yield
        finally:
            for task in tasks:
                task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            db.close()

    app = FastAPI(
        title="Schreiner Payment System",
        version=__version__,
        description=(
            "Watch-only, zero-private-key multi-chain USDC/USDT checkout engine with "
            "SQLite WAL, async on-chain watchers, real-time SSE, and signed webhooks."
        ),
        lifespan=lifespan,
    )
    app.state.schreiner_pay = runtime

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next: Any) -> Response:
        response: Response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        return response

    def require_api_key(
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> None:
        if not cfg.api_key:
            return
        candidate = ""
        if authorization and authorization.lower().startswith("bearer "):
            candidate = authorization[7:].strip()
        elif x_api_key:
            candidate = x_api_key.strip()
        if not candidate or not hmac.compare_digest(candidate, cfg.api_key):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing merchant API key",
            )

    # ------------------------------------------------------------------
    # Service Root, Health & Observability
    # ------------------------------------------------------------------

    @app.get("/", tags=["system"])
    async def index() -> dict[str, Any]:
        return {
            "service": "schreiner-payment-system",
            "version": __version__,
            "watch_only": True,
            "demo_mode": cfg.demo_mode,
            "sandbox": "/sandbox",
            "docs": "/docs",
            "health": "/health",
            "metrics": "/metrics",
            "chains": "/api/v1/chains",
        }

    @app.get("/favicon.ico", include_in_schema=False)
    async def favicon() -> Response:
        svg = (
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
            '<rect width="32" height="32" rx="6" fill="#08090A"/>'
            '<path d="M16 6l8 3.5V16c0 5.1-3.4 8.6-8 10-4.6-1.4-8-4.9-8-10V9.5L16 6z" '
            'fill="none" stroke="#7A94B0" stroke-width="2"/>'
            '<path d="M12.5 16l2.5 2.5 4.5-5" fill="none" stroke="#93C2A6" '
            'stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>'
            "</svg>"
        )
        return Response(
            content=svg,
            media_type="image/svg+xml",
            headers={"Cache-Control": "public, max-age=86400"},
        )

    @app.get("/health", tags=["system"])
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "watch_only": True,
            "journal_mode": db.get_journal_mode(),
            "enabled_chains": [cid for cid in CHAINS if cfg.is_chain_enabled(cid)],
            "active_checkouts": db.count_active_checkouts(),
        }

    @app.get("/metrics", response_class=PlainTextResponse, tags=["observability"])
    async def prometheus_metrics() -> Response:
        metrics.set_gauge("schreiner_pay_active_checkouts", float(db.count_active_checkouts()))
        metrics.set_gauge("schreiner_pay_sse_connections", float(event_bus.active_subscriber_count()))
        return PlainTextResponse(
            content=metrics.render_prometheus(),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    @app.get("/api/v1/chains", tags=["chains"])
    async def list_chains() -> dict[str, Any]:
        items: list[dict[str, Any]] = []
        for cid, spec in CHAINS.items():
            items.append(
                {
                    "id": cid,
                    "name": spec.name,
                    "family": spec.family,
                    "chain_id": spec.chain_id,
                    "enabled": cfg.is_chain_enabled(cid),
                    "required_confirmations": spec.required_confirmations,
                    "tokens": {
                        sym: {
                            "symbol": tok.symbol,
                            "issuer": tok.issuer,
                            "contract_address": tok.contract_address,
                            "decimals": tok.decimals,
                        }
                        for sym, tok in spec.tokens.items()
                    },
                }
            )
        return {"chains": items}

    # ------------------------------------------------------------------
    # Checkouts API
    # ------------------------------------------------------------------

    @app.post(
        "/api/v1/checkouts",
        status_code=status.HTTP_201_CREATED,
        tags=["checkouts"],
        dependencies=[Depends(require_api_key)],
    )
    async def create_checkout(
        body: CreateCheckoutRequest,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> Any:
        try:
            spec = get_chain(body.chain)
            token = spec.get_token(body.asset)
            amount_usd, amount_minor = parse_usd_amount(body.amount_usd, token.decimals)
        except ValueError as exc:
            raise HTTPException(
                status_code=_HTTP_422, detail=str(exc)
            ) from exc

        if not cfg.is_chain_enabled(spec.id):
            hint = (
                "SCHREINER_PAY_EVM_XPUB"
                if spec.family == "evm"
                else "SCHREINER_PAY_TRON_XPUB"
                if spec.family == "tron"
                else "SCHREINER_PAY_SOLANA_RECIPIENT"
            )
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Chain {spec.id!r} is not configured on this server. Set {hint}.",
            )

        webhook_url = _validate_http_url(
            body.webhook_url or cfg.default_webhook_url,
            "webhook_url",
            allow_private=cfg.allow_private_webhooks,
        )
        return_url = _validate_http_url(body.return_url, "return_url", allow_private=True)
        expires_in = body.expires_in_seconds or cfg.default_expiry_seconds

        cleaned_idem_key: str | None = None
        idem_fingerprint: str | None = None
        if idempotency_key is not None and idempotency_key.strip():
            cleaned_idem_key = idempotency_key.strip()
            if len(cleaned_idem_key) > 128:
                raise HTTPException(
                    status_code=_HTTP_422,
                    detail="Idempotency-Key must be at most 128 characters",
                )
            idem_fingerprint = _compute_idempotency_fingerprint(
                chain=spec.id,
                asset=token.symbol,
                amount_minor=amount_minor,
                merchant_order_id=body.merchant_order_id,
                webhook_url=webhook_url,
                return_url=return_url,
                metadata=body.metadata,
            )
            existing = db.get_checkout_by_idempotency_key(cleaned_idem_key)
            if existing is not None:
                if existing.get("idempotency_fingerprint") != idem_fingerprint:
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail="Idempotency-Key was already used with different checkout parameters",
                    )
                return JSONResponse(
                    status_code=status.HTTP_200_OK,
                    content=_format_checkout_response(existing, cfg),
                    headers={"X-Idempotency-Replayed": "true"},
                )

        checkout_id = f"chk_{secrets.token_hex(8)}"
        derivation_index: int | None = None
        derivation_path: str | None = None
        solana_reference: str | None = None

        if spec.family == "evm":
            assert cfg.evm_xpub is not None
            derivation_index = db.allocate_hd_index("evm")
            deposit_address, derivation_path = derive_evm_address(
                cfg.evm_xpub, derivation_index, change=cfg.hd_change_index
            )
        elif spec.family == "tron":
            assert cfg.tron_xpub is not None
            derivation_index = db.allocate_hd_index("tron")
            deposit_address, derivation_path = derive_tron_address(
                cfg.tron_xpub, derivation_index, change=cfg.hd_change_index
            )
        else:
            assert cfg.solana_recipient is not None
            deposit_address = cfg.solana_recipient
            solana_reference = generate_solana_reference()
            derivation_path = "solana-pay-reference"

        payment_uri = build_payment_uri(
            chain=spec,
            token=token,
            deposit_address=deposit_address,
            amount_usd=amount_usd,
            amount_minor=amount_minor,
            checkout_id=checkout_id,
            merchant_name=cfg.merchant_name,
            solana_reference=solana_reference,
        )

        checkout = db.create_checkout(
            checkout_id=checkout_id,
            merchant_order_id=body.merchant_order_id,
            chain=spec.id,
            asset=token.symbol,
            amount_usd=amount_usd,
            amount_minor=amount_minor,
            deposit_address=deposit_address,
            derivation_index=derivation_index,
            derivation_path=derivation_path,
            solana_reference=solana_reference,
            payment_uri=payment_uri,
            required_confirmations=spec.required_confirmations,
            webhook_url=webhook_url,
            return_url=return_url,
            metadata=body.metadata,
            expires_in_seconds=expires_in,
            idempotency_key=cleaned_idem_key,
            idempotency_fingerprint=idem_fingerprint,
        )

        metrics.inc("schreiner_pay_checkouts_created_total", chain=spec.id, asset=token.symbol)
        metrics.set_gauge("schreiner_pay_active_checkouts", float(db.count_active_checkouts()))
        return _format_checkout_response(checkout, cfg)

    @app.get(
        "/api/v1/checkouts",
        tags=["checkouts"],
        dependencies=[Depends(require_api_key)],
    )
    async def list_checkouts(
        status_filter: str | None = Query(default=None, alias="status"),
        chain: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
    ) -> dict[str, Any]:
        rows = db.list_checkouts(status=status_filter, chain=chain, limit=limit)
        return {"checkouts": [_format_checkout_response(r, cfg) for r in rows]}

    @app.get("/api/v1/checkouts/{checkout_id}", tags=["checkouts"])
    async def get_checkout(checkout_id: str) -> dict[str, Any]:
        checkout = db.get_checkout(checkout_id)
        if checkout is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Checkout not found"
            )
        return _format_checkout_response(checkout, cfg)

    @app.get("/api/v1/checkouts/{checkout_id}/qr.svg", tags=["checkouts"])
    async def get_checkout_qr(checkout_id: str) -> Response:
        checkout = db.get_checkout(checkout_id)
        if checkout is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Checkout not found"
            )
        svg = render_qr_svg(
            checkout["payment_uri"],
            aria_label=f"QR code for checkout {checkout_id}",
        )
        return Response(
            content=svg,
            media_type="image/svg+xml",
            headers={"Cache-Control": "public, max-age=300"},
        )

    @app.get("/api/v1/checkouts/{checkout_id}/stream", tags=["checkouts"])
    async def stream_checkout(
        checkout_id: str,
        request: Request,
        once: bool = Query(default=False, description="Emit initial state snapshot and close"),
    ) -> StreamingResponse:
        checkout = db.get_checkout(checkout_id)
        if checkout is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Checkout not found"
            )

        async def event_generator() -> AsyncIterator[str]:
            initial = serialize_sse_payload(checkout)
            yield f"event: checkout.state\ndata: {json.dumps(initial, separators=(',', ':'))}\n\n"
            if once or initial["status"] in ("confirmed", "expired"):
                return

            async with event_bus.subscribe(checkout_id) as queue:
                metrics.set_gauge(
                    "schreiner_pay_sse_connections", float(event_bus.active_subscriber_count())
                )
                try:
                    while True:
                        if await request.is_disconnected():
                            break
                        try:
                            payload = await asyncio.wait_for(queue.get(), timeout=15.0)
                        except asyncio.TimeoutError:
                            yield ": keepalive\n\n"
                            continue
                        yield (
                            f"event: checkout.update\n"
                            f"data: {json.dumps(payload, separators=(',', ':'))}\n\n"
                        )
                        if payload.get("status") in ("confirmed", "expired"):
                            break
                finally:
                    pass
            metrics.set_gauge(
                "schreiner_pay_sse_connections", float(event_bus.active_subscriber_count())
            )

        return StreamingResponse(
            event_generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @app.post("/api/v1/checkouts/{checkout_id}/tx", tags=["checkouts"])
    async def submit_checkout_tx(
        checkout_id: str, body: SubmitTxRequest
    ) -> dict[str, Any]:
        """Optional accelerator endpoint to verify a broadcast transaction immediately."""
        checkout = db.get_checkout(checkout_id)
        if checkout is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Checkout not found"
            )
        if checkout["status"] == "expired":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Checkout has expired and can no longer accept transfers",
            )

        spec = get_chain(checkout["chain"])
        token = spec.get_token(checkout["asset"])
        try:
            normalized_tx = normalize_tx_hash(spec.id, body.tx_hash)
        except ValueError as exc:
            raise HTTPException(
                status_code=_HTTP_422, detail=str(exc)
            ) from exc

        # Fast-path global anti-replay check before hitting RPC
        existing_claim = db.get_claimed_tx(normalized_tx)
        if existing_claim is not None and existing_claim["checkout_id"] != checkout_id:
            metrics.inc("schreiner_pay_tx_replay_blocked_total")
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Transaction hash has already been claimed by another checkout",
            )

        try:
            if spec.family == "evm":
                verified = await evm_v.verify_tx(
                    chain_id=spec.id,
                    tx_hash=normalized_tx,
                    expected_contract=token.contract_address,
                    expected_recipient=checkout["deposit_address"],
                )
            elif spec.family == "solana":
                verified = await sol_v.verify_tx(
                    signature=normalized_tx,
                    expected_mint=token.contract_address,
                    expected_owner=checkout["deposit_address"],
                    expected_reference=checkout.get("solana_reference"),
                    require_reference=False,
                )
            else:
                verified = await tron_v.verify_tx(
                    tx_hash=normalized_tx,
                    expected_contract=token.contract_address,
                    expected_recipient=checkout["deposit_address"],
                )
        except CounterfeitTokenError as exc:
            metrics.inc("schreiner_pay_counterfeit_token_rejected_total", chain=spec.id)
            raise HTTPException(
                status_code=_HTTP_422, detail=str(exc)
            ) from exc
        except RpcError as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)
            ) from exc
        except VerificationError as exc:
            raise HTTPException(
                status_code=_HTTP_422, detail=str(exc)
            ) from exc

        prev_status = checkout["status"]
        try:
            updated, changed, _ = db.record_payment_progress(
                checkout_id=checkout_id,
                tx_hash=verified.tx_hash,
                received_minor=verified.received_minor,
                confirmations=verified.confirmations,
                max_webhook_attempts=cfg.webhook_max_attempts,
            )
        except TxAlreadyClaimedError as exc:
            metrics.inc("schreiner_pay_tx_replay_blocked_total")
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Transaction hash has already been claimed by another checkout",
            ) from exc

        if updated["status"] == "confirmed" and prev_status != "confirmed":
            metrics.inc(
                "schreiner_pay_checkouts_confirmed_total",
                chain=updated["chain"],
                asset=updated["asset"],
            )
        metrics.set_gauge("schreiner_pay_active_checkouts", float(db.count_active_checkouts()))
        if changed:
            event_bus.publish(checkout_id, serialize_sse_payload(updated))

        return _format_checkout_response(updated, cfg)

    # ------------------------------------------------------------------
    # Durable Webhook Outbox & Dead-Letter Replay
    # ------------------------------------------------------------------

    @app.get(
        "/api/v1/webhooks/deliveries",
        tags=["webhooks"],
        dependencies=[Depends(require_api_key)],
    )
    async def list_webhook_deliveries(
        status_filter: str | None = Query(default=None, alias="status"),
        limit: int = Query(default=50, ge=1, le=200),
    ) -> dict[str, Any]:
        return {
            "deliveries": db.list_webhook_deliveries(status=status_filter, limit=limit)
        }

    @app.post(
        "/api/v1/webhooks/deliveries/{delivery_id}/replay",
        tags=["webhooks"],
        dependencies=[Depends(require_api_key)],
    )
    async def replay_webhook_delivery(delivery_id: str) -> dict[str, Any]:
        result = await webhook_worker.replay_delivery(delivery_id)
        if result is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Webhook delivery not found",
            )
        return {"delivery": result}

    # ------------------------------------------------------------------
    # Self-Hosted Checkout Page & Interactive Sandbox
    # ------------------------------------------------------------------

    @app.get("/sandbox", response_class=HTMLResponse, tags=["checkout-ui"])
    async def sandbox_page() -> HTMLResponse:
        recent = db.list_checkouts(limit=12)
        return HTMLResponse(content=render_sandbox_html(cfg, recent))

    @app.post("/api/v1/demo/checkouts/{checkout_id}/simulate", tags=["demo"])
    async def simulate_demo_payment(checkout_id: str) -> dict[str, Any]:
        """Step a checkout through confirming -> confirmed when SCHREINER_PAY_DEMO_MODE=true."""
        if not cfg.demo_mode:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Demo simulation is disabled on this server",
            )
        checkout = db.get_checkout(checkout_id)
        if checkout is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Checkout not found"
            )
        if checkout["status"] in ("confirmed", "expired"):
            return _format_checkout_response(checkout, cfg)

        spec = get_chain(checkout["chain"])
        tx_hash = checkout.get("tx_hash") or _synthetic_demo_tx_hash(spec.family)
        req_confs = int(checkout["required_confirmations"])

        # Step 1: intermediate confirming update (when required_confirmations > 1)
        if req_confs > 1 and checkout["status"] == "pending":
            mid_confs = max(1, req_confs // 2)
            mid_chk, mid_changed, _ = db.record_payment_progress(
                checkout_id=checkout_id,
                tx_hash=tx_hash,
                received_minor=int(checkout["amount_minor"]),
                confirmations=mid_confs,
                max_webhook_attempts=cfg.webhook_max_attempts,
            )
            if mid_changed:
                event_bus.publish(checkout_id, serialize_sse_payload(mid_chk))
            await asyncio.sleep(0.35)

        # Step 2: final confirmed settlement
        prev_status = checkout["status"]
        updated, changed, _ = db.record_payment_progress(
            checkout_id=checkout_id,
            tx_hash=tx_hash,
            received_minor=int(checkout["amount_minor"]),
            confirmations=req_confs,
            max_webhook_attempts=cfg.webhook_max_attempts,
        )
        if updated["status"] == "confirmed" and prev_status != "confirmed":
            metrics.inc(
                "schreiner_pay_checkouts_confirmed_total",
                chain=updated["chain"],
                asset=updated["asset"],
            )
        metrics.set_gauge("schreiner_pay_active_checkouts", float(db.count_active_checkouts()))
        if changed:
            event_bus.publish(checkout_id, serialize_sse_payload(updated))
        return _format_checkout_response(updated, cfg)

    @app.get("/pay/{checkout_id}", response_class=HTMLResponse, tags=["checkout-ui"])
    async def hosted_checkout_page(checkout_id: str) -> HTMLResponse:
        checkout = db.get_checkout(checkout_id)
        if checkout is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Checkout not found"
            )
        html_doc = render_checkout_html(
            checkout, merchant_name=cfg.merchant_name, demo_mode=cfg.demo_mode
        )
        return HTMLResponse(content=html_doc)

    return app
