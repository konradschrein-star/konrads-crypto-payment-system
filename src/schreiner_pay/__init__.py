"""Schreiner Payment System: self-custodial, watch-only multi-chain crypto checkout."""

__version__ = "1.0.0"

from schreiner_pay.hd import (
    ExtendedPublicKey,
    PrivateKeyForbiddenError,
    assert_watch_only_material,
    derive_evm_address,
    derive_tron_address,
    generate_solana_reference,
    keccak256,
    to_eip55_address,
)
from schreiner_pay.webhooks import sign_webhook_payload, verify_webhook_signature

__all__ = [
    "__version__",
    "ExtendedPublicKey",
    "PrivateKeyForbiddenError",
    "assert_watch_only_material",
    "derive_evm_address",
    "derive_tron_address",
    "generate_solana_reference",
    "keccak256",
    "to_eip55_address",
    "sign_webhook_payload",
    "verify_webhook_signature",
]
