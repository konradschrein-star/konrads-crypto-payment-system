"""Hardcoded official stablecoin contracts, chain metadata, and payment URI builders.

Anti-spoof security model:
Only the official Circle USDC and Tether USDT contracts/mints listed in CHAINS
are accepted during on-chain verification. Any counterfeit ERC-20, SPL, or TRC-20
token with a matching symbol or transfer amount is rejected.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Final, Literal
from urllib.parse import quote

ChainFamily = Literal["evm", "solana", "tron"]

# keccak256("Transfer(address,address,uint256)")
ERC20_TRANSFER_TOPIC: Final[str] = (
    "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
)


@dataclass(frozen=True, slots=True)
class TokenSpec:
    """Official pinned stablecoin token contract or SPL mint."""

    symbol: str
    issuer: str
    contract_address: str
    decimals: int = 6


@dataclass(frozen=True, slots=True)
class ChainSpec:
    """Supported settlement network specification."""

    id: str
    name: str
    family: ChainFamily
    chain_id: int | None
    required_confirmations: int
    default_rpc_url: str
    explorer_tx_url: str
    explorer_token_url: str
    tokens: dict[str, TokenSpec]

    def get_token(self, asset: str) -> TokenSpec:
        symbol = asset.strip().upper()
        token = self.tokens.get(symbol)
        if token is None:
            supported = ", ".join(sorted(self.tokens.keys()))
            raise ValueError(
                f"Asset {asset!r} is not supported on {self.id}. Supported: {supported}"
            )
        return token

    def tx_explorer_link(self, tx_hash: str) -> str:
        return self.explorer_tx_url.format(tx_hash=tx_hash)

    def token_explorer_link(self, asset: str) -> str:
        token = self.get_token(asset)
        return self.explorer_token_url.format(contract=token.contract_address)


CHAINS: Final[dict[str, ChainSpec]] = {
    "base": ChainSpec(
        id="base",
        name="Base",
        family="evm",
        chain_id=8453,
        required_confirmations=2,
        default_rpc_url="https://mainnet.base.org",
        explorer_tx_url="https://basescan.org/tx/{tx_hash}",
        explorer_token_url="https://basescan.org/token/{contract}",
        tokens={
            "USDC": TokenSpec(
                symbol="USDC",
                issuer="Circle",
                contract_address="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                decimals=6,
            ),
            "USDT": TokenSpec(
                symbol="USDT",
                issuer="Tether",
                contract_address="0xfde4C96c8593536E31F229EA8f37b2ADa2699bb2",
                decimals=6,
            ),
        },
    ),
    "arbitrum": ChainSpec(
        id="arbitrum",
        name="Arbitrum One",
        family="evm",
        chain_id=42161,
        required_confirmations=2,
        default_rpc_url="https://arb1.arbitrum.io/rpc",
        explorer_tx_url="https://arbiscan.io/tx/{tx_hash}",
        explorer_token_url="https://arbiscan.io/token/{contract}",
        tokens={
            "USDC": TokenSpec(
                symbol="USDC",
                issuer="Circle",
                contract_address="0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
                decimals=6,
            ),
            "USDT": TokenSpec(
                symbol="USDT",
                issuer="Tether",
                contract_address="0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
                decimals=6,
            ),
        },
    ),
    "ethereum": ChainSpec(
        id="ethereum",
        name="Ethereum",
        family="evm",
        chain_id=1,
        required_confirmations=3,
        default_rpc_url="https://ethereum-rpc.publicnode.com",
        explorer_tx_url="https://etherscan.io/tx/{tx_hash}",
        explorer_token_url="https://etherscan.io/token/{contract}",
        tokens={
            "USDC": TokenSpec(
                symbol="USDC",
                issuer="Circle",
                contract_address="0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                decimals=6,
            ),
            "USDT": TokenSpec(
                symbol="USDT",
                issuer="Tether",
                contract_address="0xdAC17F958D2ee523a2206206994597C13D831ec7",
                decimals=6,
            ),
        },
    ),
    "polygon": ChainSpec(
        id="polygon",
        name="Polygon PoS",
        family="evm",
        chain_id=137,
        required_confirmations=15,
        default_rpc_url="https://polygon-bor-rpc.publicnode.com",
        explorer_tx_url="https://polygonscan.com/tx/{tx_hash}",
        explorer_token_url="https://polygonscan.com/token/{contract}",
        tokens={
            "USDC": TokenSpec(
                symbol="USDC",
                issuer="Circle",
                contract_address="0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
                decimals=6,
            ),
            "USDT": TokenSpec(
                symbol="USDT",
                issuer="Tether",
                contract_address="0xc2132D05D31c914a87C6611C10748AEb04B58e8F",
                decimals=6,
            ),
        },
    ),
    "solana": ChainSpec(
        id="solana",
        name="Solana",
        family="solana",
        chain_id=None,
        required_confirmations=1,
        default_rpc_url="https://api.mainnet-beta.solana.com",
        explorer_tx_url="https://solscan.io/tx/{tx_hash}",
        explorer_token_url="https://solscan.io/token/{contract}",
        tokens={
            "USDC": TokenSpec(
                symbol="USDC",
                issuer="Circle",
                contract_address="EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
                decimals=6,
            ),
            "USDT": TokenSpec(
                symbol="USDT",
                issuer="Tether",
                contract_address="Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB",
                decimals=6,
            ),
        },
    ),
    "tron": ChainSpec(
        id="tron",
        name="Tron",
        family="tron",
        chain_id=None,
        required_confirmations=19,
        default_rpc_url="https://api.trongrid.io",
        explorer_tx_url="https://tronscan.org/#/transaction/{tx_hash}",
        explorer_token_url="https://tronscan.org/#/token20/{contract}",
        tokens={
            "USDT": TokenSpec(
                symbol="USDT",
                issuer="Tether",
                contract_address="TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
                decimals=6,
            ),
            "USDC": TokenSpec(
                symbol="USDC",
                issuer="Circle",
                contract_address="TEkxiTehnzSmSe2XqrBj4w32RUN966rdz8",
                decimals=6,
            ),
        },
    ),
}


def get_chain(chain_id: str) -> ChainSpec:
    """Resolve a chain identifier to its immutable ChainSpec."""
    key = chain_id.strip().lower()
    spec = CHAINS.get(key)
    if spec is None:
        supported = ", ".join(sorted(CHAINS.keys()))
        raise ValueError(f"Unsupported chain {chain_id!r}. Supported: {supported}")
    return spec


def parse_usd_amount(
    amount: str | int | float | Decimal, decimals: int = 6
) -> tuple[str, int]:
    """Validate a USD stablecoin amount and convert cleanly to atomic minor units.

    Returns (formatted_display_amount, amount_minor_int).
    """
    try:
        dec = Decimal(str(amount).strip())
    except (InvalidOperation, ValueError) as exc:
        raise ValueError(f"Invalid numeric amount: {amount!r}") from exc

    if not dec.is_finite():
        raise ValueError("Amount must be a finite decimal number")
    if dec <= Decimal("0"):
        raise ValueError("Amount must be strictly greater than zero")
    if dec > Decimal("1000000000"):
        raise ValueError("Amount exceeds maximum single-checkout limit")

    scale = Decimal(10) ** decimals
    minor_dec = dec * scale
    if minor_dec != minor_dec.to_integral_value():
        raise ValueError(f"Amount supports at most {decimals} decimal places")

    minor_int = int(minor_dec)
    normalized = dec.normalize()
    text = format(normalized, "f")
    if "." not in text:
        display = f"{text}.00"
    else:
        whole, frac = text.split(".", 1)
        if len(frac) < 2:
            frac = frac.ljust(2, "0")
        display = f"{whole}.{frac}"
    return display, minor_int


def format_minor_amount(minor: int, decimals: int = 6) -> str:
    """Format an integer atomic unit amount back to human-readable USD decimal."""
    dec = Decimal(minor) / (Decimal(10) ** decimals)
    text = format(dec.normalize(), "f")
    if "." not in text:
        return f"{text}.00"
    whole, frac = text.split(".", 1)
    if len(frac) < 2:
        frac = frac.ljust(2, "0")
    return f"{whole}.{frac}"


def normalize_tx_hash(chain_id: str, tx_hash: str) -> str:
    """Normalize transaction hashes consistently per chain family."""
    cleaned = tx_hash.strip()
    if not cleaned:
        raise ValueError("Transaction hash must not be empty")
    spec = get_chain(chain_id)
    if spec.family == "evm":
        body = cleaned[2:] if cleaned.startswith(("0x", "0X")) else cleaned
        if len(body) != 64 or not all(c in "0123456789abcdefABCDEF" for c in body):
            raise ValueError(f"Invalid EVM transaction hash: {tx_hash!r}")
        return "0x" + body.lower()
    if spec.family == "tron":
        body = cleaned[2:] if cleaned.startswith(("0x", "0X")) else cleaned
        if len(body) != 64 or not all(c in "0123456789abcdefABCDEF" for c in body):
            raise ValueError(f"Invalid Tron transaction hash: {tx_hash!r}")
        return body.lower()
    # Solana transaction signature is Base58 (~86-88 chars, 64 bytes decoded)
    if not (64 <= len(cleaned) <= 100):
        raise ValueError(f"Invalid Solana transaction signature: {tx_hash!r}")
    return cleaned


def build_payment_uri(
    *,
    chain: ChainSpec,
    token: TokenSpec,
    deposit_address: str,
    amount_usd: str,
    amount_minor: int,
    checkout_id: str,
    merchant_name: str,
    solana_reference: str | None = None,
) -> str:
    """Build standard wallet-scannable EIP-681, Solana Pay, or Tron payment URI."""
    if chain.family == "evm":
        assert chain.chain_id is not None
        return (
            f"ethereum:{token.contract_address}@{chain.chain_id}"
            f"/transfer?address={deposit_address}&uint256={amount_minor}"
        )
    if chain.family == "solana":
        params = [
            f"amount={amount_usd}",
            f"spl-token={token.contract_address}",
        ]
        if solana_reference:
            params.append(f"reference={solana_reference}")
        params.append(f"label={quote(merchant_name, safe='')}")
        params.append(f"message={quote(f'Checkout {checkout_id}', safe='')}")
        return f"solana:{deposit_address}?" + "&".join(params)
    # Tron TRC-20 payment URI
    return f"tron:{deposit_address}?token={token.contract_address}&amount={amount_usd}"
