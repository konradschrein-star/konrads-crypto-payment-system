"""Configuration loader with startup Anti-Private-Key Firewall enforcement."""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from schreiner_pay.chains import CHAINS
from schreiner_pay.hd import (
    ExtendedPublicKey,
    assert_watch_only_material,
    validate_solana_address,
)


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return float(raw.strip())


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return int(raw.strip())


@dataclass(slots=True)
class Settings:
    """Runtime settings for a watch-only Schreiner Payment System server."""

    merchant_name: str = "Acme Commerce"
    db_path: str = "schreiner-pay.db"
    base_url: str = "http://localhost:8000"

    # Strictly watch-only merchant key material
    evm_xpub: str | None = None
    tron_xpub: str | None = None
    solana_recipient: str | None = None
    hd_change_index: int | None = 0

    # Security & webhooks
    api_key: str | None = None
    webhook_secret: str = "schreiner-pay-dev-webhook-secret-change-in-production"
    default_webhook_url: str | None = None
    webhook_timeout_seconds: float = 8.0
    webhook_max_attempts: int = 6
    webhook_backoff_base_seconds: float = 5.0
    allow_private_webhooks: bool = False
    demo_mode: bool = False

    # Background workers
    enable_watcher: bool = True
    enable_webhook_worker: bool = True
    poll_interval_seconds: float = 3.0
    webhook_poll_interval_seconds: float = 2.0
    evm_log_lookback_blocks: int = 120
    evm_max_block_chunk: int = 500
    rpc_timeout_seconds: float = 10.0
    trongrid_api_key: str | None = None
    default_expiry_seconds: int = 1800

    # Per-chain RPC URL overrides
    rpc_urls: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.validate_watch_only()

    def validate_watch_only(self) -> None:
        """Refuse to start if any configured wallet input contains private keys."""
        if self.evm_xpub:
            assert_watch_only_material(self.evm_xpub, field_name="SCHREINER_PAY_EVM_XPUB")
            ExtendedPublicKey.from_xpub(self.evm_xpub, field_name="SCHREINER_PAY_EVM_XPUB")

        if self.tron_xpub:
            assert_watch_only_material(self.tron_xpub, field_name="SCHREINER_PAY_TRON_XPUB")
            ExtendedPublicKey.from_xpub(self.tron_xpub, field_name="SCHREINER_PAY_TRON_XPUB")

        if self.solana_recipient:
            assert_watch_only_material(
                self.solana_recipient, field_name="SCHREINER_PAY_SOLANA_RECIPIENT"
            )
            validate_solana_address(self.solana_recipient)

    def rpc_url_for(self, chain_id: str) -> str:
        override = self.rpc_urls.get(chain_id.lower())
        if override:
            return override
        return CHAINS[chain_id.lower()].default_rpc_url

    def is_chain_enabled(self, chain_id: str) -> bool:
        spec = CHAINS[chain_id.lower()]
        if spec.family == "evm":
            return bool(self.evm_xpub)
        if spec.family == "tron":
            return bool(self.tron_xpub)
        if spec.family == "solana":
            return bool(self.solana_recipient)
        return False

    @classmethod
    def from_env(cls) -> Settings:
        rpc_urls: dict[str, str] = {}
        for chain_id in CHAINS:
            env_val = os.getenv(f"SCHREINER_PAY_RPC_{chain_id.upper()}")
            if env_val and env_val.strip():
                rpc_urls[chain_id] = env_val.strip()

        raw_change = os.getenv("SCHREINER_PAY_HD_CHANGE_INDEX", "0").strip().lower()
        hd_change: int | None = None if raw_change in ("none", "") else int(raw_change)

        return cls(
            merchant_name=os.getenv("SCHREINER_PAY_MERCHANT_NAME", "Acme Commerce").strip(),
            db_path=os.getenv("SCHREINER_PAY_DB_PATH", "schreiner-pay.db").strip(),
            base_url=os.getenv("SCHREINER_PAY_BASE_URL", "http://localhost:8000").rstrip("/"),
            evm_xpub=(os.getenv("SCHREINER_PAY_EVM_XPUB") or "").strip() or None,
            tron_xpub=(os.getenv("SCHREINER_PAY_TRON_XPUB") or "").strip() or None,
            solana_recipient=(os.getenv("SCHREINER_PAY_SOLANA_RECIPIENT") or "").strip() or None,
            hd_change_index=hd_change,
            api_key=(os.getenv("SCHREINER_PAY_API_KEY") or "").strip() or None,
            webhook_secret=os.getenv(
                "SCHREINER_PAY_WEBHOOK_SECRET", "schreiner-pay-dev-webhook-secret-change-in-production"
            ),
            default_webhook_url=(os.getenv("SCHREINER_PAY_DEFAULT_WEBHOOK_URL") or "").strip()
            or None,
            webhook_timeout_seconds=_env_float("SCHREINER_PAY_WEBHOOK_TIMEOUT_SECONDS", 8.0),
            webhook_max_attempts=_env_int("SCHREINER_PAY_WEBHOOK_MAX_ATTEMPTS", 6),
            webhook_backoff_base_seconds=_env_float(
                "SCHREINER_PAY_WEBHOOK_BACKOFF_BASE_SECONDS", 5.0
            ),
            allow_private_webhooks=_env_bool("SCHREINER_PAY_ALLOW_PRIVATE_WEBHOOKS", False),
            demo_mode=_env_bool("SCHREINER_PAY_DEMO_MODE", False),
            enable_watcher=_env_bool("SCHREINER_PAY_ENABLE_WATCHER", True),
            enable_webhook_worker=_env_bool("SCHREINER_PAY_ENABLE_WEBHOOK_WORKER", True),
            poll_interval_seconds=_env_float("SCHREINER_PAY_POLL_INTERVAL_SECONDS", 3.0),
            webhook_poll_interval_seconds=_env_float(
                "SCHREINER_PAY_WEBHOOK_POLL_INTERVAL_SECONDS", 2.0
            ),
            evm_log_lookback_blocks=_env_int("SCHREINER_PAY_EVM_LOG_LOOKBACK_BLOCKS", 120),
            evm_max_block_chunk=_env_int("SCHREINER_PAY_EVM_MAX_BLOCK_CHUNK", 500),
            rpc_timeout_seconds=_env_float("SCHREINER_PAY_RPC_TIMEOUT_SECONDS", 10.0),
            trongrid_api_key=(os.getenv("SCHREINER_PAY_TRONGRID_API_KEY") or "").strip() or None,
            default_expiry_seconds=_env_int("SCHREINER_PAY_DEFAULT_EXPIRY_SECONDS", 1800),
            rpc_urls=rpc_urls,
        )
