"""Tests for pure-Python Keccak-256, BIP-44 EVM/Tron derivation, Solana refs, and Anti-Private-Key Firewall."""

from __future__ import annotations

import json

import pytest

from schreiner_pay.chains import CHAINS, ERC20_TRANSFER_TOPIC
from schreiner_pay.config import Settings
from schreiner_pay.hd import (
    ExtendedPublicKey,
    InvalidWatchOnlyKeyError,
    PrivateKeyForbiddenError,
    assert_watch_only_material,
    b58decode,
    b58encode,
    derive_evm_address,
    derive_tron_address,
    generate_solana_reference,
    is_valid_eip55_address,
    keccak256,
    validate_solana_address,
    validate_tron_address,
)

# Canonical BIP-44 account xpubs derived from the official public BIP-39 test vector
# ("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about")
OFFICIAL_ETH_ACCOUNT_XPUB = (
    "xpub6DCoCpSuQZB2jawqnGMEPS63ePKWkwWPH4TU45Q7LPXWuNd8TMtVxRrgjtEshuqp"
    "K3mdhaWHPFsBngh5GFZaM6si3yZdUsT8ddYM3PwnATt"
)
OFFICIAL_TRON_ACCOUNT_XPUB = (
    "xpub6D1AabNHCupeiLM65ZR9UStMhJ1vCpyV4XbZdyhMZBiJXALQtmn9p42VTQckoHVn"
    "8WNqS7dqnJokZHAHcHGoaQgmv8D45oNUKx6DZMNZBCd"
)
DEMO_SOLANA_RECIPIENT = "CBnQHUNVvgAj6eZGYPfnjQhhWZCifKD2W2vj9AscxbCX"


def test_keccak256_official_ethereum_vectors() -> None:
    assert (
        keccak256(b"").hex()
        == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    )
    assert (
        "0x" + keccak256(b"Transfer(address,address,uint256)").hex()
        == ERC20_TRANSFER_TOPIC
    )


def test_bip44_official_evm_derivation_vectors() -> None:
    addr0, path0 = derive_evm_address(OFFICIAL_ETH_ACCOUNT_XPUB, 0)
    addr1, path1 = derive_evm_address(OFFICIAL_ETH_ACCOUNT_XPUB, 1)

    assert path0 == "m/0/0"
    assert addr0 == "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
    assert is_valid_eip55_address(addr0)

    assert path1 == "m/0/1"
    assert addr1 == "0x6Fac4D18c912343BF86fa7049364Dd4E424Ab9C0"
    assert is_valid_eip55_address(addr1)


def test_bip44_official_tron_derivation_vector() -> None:
    addr0, path0 = derive_tron_address(OFFICIAL_TRON_ACCOUNT_XPUB, 0)
    assert path0 == "m/0/0"
    assert addr0 == "TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH"
    assert validate_tron_address(addr0) == addr0


def test_hardened_derivation_from_xpub_is_rejected() -> None:
    root = ExtendedPublicKey.from_xpub(OFFICIAL_ETH_ACCOUNT_XPUB)
    with pytest.raises(InvalidWatchOnlyKeyError):
        root.derive_path("0'/0")
    with pytest.raises(InvalidWatchOnlyKeyError):
        root.derive_child(1 << 31)


def test_xpub_roundtrip_serialization() -> None:
    root = ExtendedPublicKey.from_xpub(OFFICIAL_ETH_ACCOUNT_XPUB)
    assert root.to_xpub() == OFFICIAL_ETH_ACCOUNT_XPUB
    child = root.derive_child(0)
    reparsed = ExtendedPublicKey.from_xpub(child.to_xpub())
    assert reparsed.derive_child(0).evm_address() == "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"


def test_solana_reference_generation_produces_unique_32_byte_pubkeys() -> None:
    refs = [generate_solana_reference() for _ in range(16)]
    assert len(set(refs)) == 16
    for ref in refs:
        assert len(b58decode(ref)) == 32
        assert validate_solana_address(ref) == ref


def test_all_pinned_evm_contracts_have_valid_eip55_checksums() -> None:
    for chain_id, spec in CHAINS.items():
        if spec.family == "evm":
            for sym, token in spec.tokens.items():
                assert is_valid_eip55_address(token.contract_address), (
                    f"{chain_id} {sym} contract failed EIP-55 check"
                )
        elif spec.family == "tron":
            for token in spec.tokens.values():
                assert validate_tron_address(token.contract_address) == token.contract_address
        elif spec.family == "solana":
            for token in spec.tokens.values():
                assert validate_solana_address(token.contract_address) == token.contract_address


@pytest.mark.parametrize(
    "label,secret_material",
    [
        (
            "xprv",
            "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
        ),
        (
            "zprv",
            "zprvAWgYBBk7JR8Gjrh4UJQ2uJdG1r3WNRRfURiABBE3RvMXYSrRJL62XuezvGdPvG6GFBZduosCc1YP5wixPox7zhZLfiUm8aunE96BBa4Kei5",
        ),
        (
            "raw_64_hex_no_prefix",
            "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318",
        ),
        (
            "raw_64_hex_0x",
            "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318",
        ),
        (
            "json_solana_secret_array",
            json.dumps(list(range(64))),
        ),
        (
            "solana_64_byte_b58_keypair",
            b58encode(bytes(range(1, 65))),
        ),
        (
            "wif_private_key",
            "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ",
        ),
        (
            "bip39_12_word_mnemonic",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        ),
        (
            "pem_private_key",
            "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg\n-----END PRIVATE KEY-----",
        ),
    ],
)
def test_anti_private_key_firewall_blocks_all_secret_formats(
    label: str, secret_material: str
) -> None:
    with pytest.raises(PrivateKeyForbiddenError, match="Refused"):
        assert_watch_only_material(secret_material, field_name=label)


def test_settings_refuses_to_boot_with_private_key_inputs() -> None:
    with pytest.raises(PrivateKeyForbiddenError):
        Settings(
            evm_xpub="xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
        )

    with pytest.raises(PrivateKeyForbiddenError):
        Settings(
            tron_xpub="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        )

    with pytest.raises(PrivateKeyForbiddenError):
        Settings(solana_recipient=json.dumps([7] * 64))

    # Valid watch-only configuration boots cleanly
    cfg = Settings(
        evm_xpub=OFFICIAL_ETH_ACCOUNT_XPUB,
        tron_xpub=OFFICIAL_TRON_ACCOUNT_XPUB,
        solana_recipient=DEMO_SOLANA_RECIPIENT,
    )
    assert cfg.is_chain_enabled("base")
    assert cfg.is_chain_enabled("tron")
    assert cfg.is_chain_enabled("solana")


def test_cli_derive_preview_outputs_expected_vectors(
    capsys: pytest.CaptureFixture[str],
) -> None:
    from schreiner_pay.cli import main

    exit_code = main(
        ["derive-preview", "--family", "evm", "--count", "2", "--xpub", OFFICIAL_ETH_ACCOUNT_XPUB]
    )
    assert exit_code == 0
    out = capsys.readouterr().out
    assert "0x9858EfFD232B4033E47d90003D41EC34EcaEda94" in out
    assert "0x6Fac4D18c912343BF86fa7049364Dd4E424Ab9C0" in out


def test_pure_python_ripemd160_fallback_matches_official_vectors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import hashlib
    from schreiner_pay import hd

    real_new = hashlib.new

    def no_ripemd(name: str, *args: object, **kwargs: object) -> object:
        if name == "ripemd160":
            raise ValueError("unsupported hash type ripemd160")
        return real_new(name, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(hashlib, "new", no_ripemd)
    assert hd._ripemd160(b"").hex() == "9c1185a5c5e9fc54612808977ee8f548b2258d31"
    assert hd._ripemd160(b"abc").hex() == "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
    assert (
        hd._ripemd160(b"message digest").hex()
        == "5d0689ef49d2fae572b881b123a85ffa21595f36"
    )


