"""On-chain stablecoin verifiers for EVM (eth_getLogs + receipts), Solana SPL, and Tron TRC-20.

Every verifier strictly pins official Circle USDC and Tether USDT contracts/mints
and raises CounterfeitTokenError when a spoofed contract transfers to a checkout address.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx

from schreiner_pay.chains import CHAINS, ERC20_TRANSFER_TOPIC, get_chain, normalize_tx_hash
from schreiner_pay.config import Settings
from schreiner_pay.hd import b58check_decode, b58check_encode, to_eip55_address


class VerificationError(Exception):
    """Base error raised when an on-chain transaction cannot satisfy a checkout."""


class CounterfeitTokenError(VerificationError):
    """Raised when a transfer targets the deposit address using an unofficial token contract."""


class RpcError(VerificationError):
    """Raised when an upstream blockchain RPC node returns an error or times out."""


@dataclass(frozen=True, slots=True)
class VerifiedTransfer:
    """Validated on-chain transfer satisfying official contract and recipient checks."""

    tx_hash: str
    received_minor: int
    confirmations: int
    block_number: int | None = None


@dataclass(frozen=True, slots=True)
class DetectedEvmLog:
    """Single official ERC-20 Transfer log discovered via eth_getLogs."""

    tx_hash: str
    contract_address: str
    to_address: str
    amount_minor: int
    block_number: int


def _pad_evm_topic_address(address: str) -> str:
    clean = address.lower().removeprefix("0x")
    return "0x" + clean.rjust(64, "0")


def _decode_evm_topic_address(topic: str) -> str:
    clean = topic.lower().removeprefix("0x")
    if len(clean) < 40:
        raise VerificationError(f"Malformed EVM topic address: {topic!r}")
    return to_eip55_address("0x" + clean[-40:])


def _parse_hex_int(value: str | int | None) -> int:
    if value is None:
        return 0
    if isinstance(value, int):
        return value
    cleaned = value.strip()
    if cleaned in ("", "0x", "0X"):
        return 0
    return int(cleaned, 16)


def _normalize_tron_address_b58(raw: str) -> str:
    """Normalize Tron addresses from either Base58 ('T...') or 41-prefixed hex to Base58."""
    cleaned = raw.strip()
    if cleaned.startswith("T"):
        return cleaned
    hex_body = cleaned.removeprefix("0x").removeprefix("0X")
    if len(hex_body) == 40:
        hex_body = "41" + hex_body
    if len(hex_body) == 42 and hex_body.lower().startswith("41"):
        return b58check_encode(bytes.fromhex(hex_body))
    raise VerificationError(f"Unsupported Tron address format: {raw!r}")


def _tron_address_to_hex41(address: str) -> str:
    if address.startswith("T"):
        return b58check_decode(address).hex()
    cleaned = address.lower().removeprefix("0x")
    if len(cleaned) == 40:
        return "41" + cleaned
    return cleaned


class EvmVerifier:
    """Async JSON-RPC client for EVM chains (Base, Arbitrum, Ethereum, Polygon)."""

    def __init__(
        self,
        settings: Settings,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.settings = settings
        self._external_client = http_client
        self._rpc_id = 0

    async def _rpc(self, chain_id: str, method: str, params: list[Any]) -> Any:
        url = self.settings.rpc_url_for(chain_id)
        self._rpc_id += 1
        payload = {
            "jsonrpc": "2.0",
            "id": self._rpc_id,
            "method": method,
            "params": params,
        }
        try:
            if self._external_client is not None:
                resp = await self._external_client.post(
                    url, json=payload, timeout=self.settings.rpc_timeout_seconds
                )
            else:
                async with httpx.AsyncClient(
                    timeout=self.settings.rpc_timeout_seconds
                ) as client:
                    resp = await client.post(url, json=payload)
            resp.raise_for_status()
            data = resp.json()
        except httpx.HTTPError as exc:
            raise RpcError(f"EVM RPC transport error on {chain_id} ({method}): {exc}") from exc
        except ValueError as exc:
            raise RpcError(f"Invalid JSON from EVM RPC on {chain_id} ({method})") from exc

        if isinstance(data, dict) and data.get("error"):
            err = data["error"]
            raise RpcError(f"EVM RPC error on {chain_id} ({method}): {err}")
        return data.get("result")

    async def get_block_number(self, chain_id: str) -> int:
        raw = await self._rpc(chain_id, "eth_blockNumber", [])
        return _parse_hex_int(raw)

    async def scan_transfer_logs(
        self,
        *,
        chain_id: str,
        from_block: int,
        to_block: int,
        contracts: list[str],
        recipients: list[str],
    ) -> list[DetectedEvmLog]:
        """Scan rolling block range for official ERC-20 Transfer logs to active checkouts."""
        if not contracts or not recipients or to_block < from_block:
            return []

        spec = get_chain(chain_id)
        allowed_contracts = {t.contract_address.lower() for t in spec.tokens.values()}
        pinned_contracts = [c for c in contracts if c.lower() in allowed_contracts]
        if not pinned_contracts:
            return []

        padded_recipients = [_pad_evm_topic_address(addr) for addr in recipients]
        filter_obj = {
            "fromBlock": hex(from_block),
            "toBlock": hex(to_block),
            "address": pinned_contracts if len(pinned_contracts) > 1 else pinned_contracts[0],
            "topics": [
                ERC20_TRANSFER_TOPIC,
                None,
                padded_recipients if len(padded_recipients) > 1 else padded_recipients[0],
            ],
        }
        raw_logs = await self._rpc(chain_id, "eth_getLogs", [filter_obj])
        if not isinstance(raw_logs, list):
            return []

        detected: list[DetectedEvmLog] = []
        for entry in raw_logs:
            if not isinstance(entry, dict) or entry.get("removed") is True:
                continue
            log_contract = str(entry.get("address", "")).lower()
            if log_contract not in allowed_contracts:
                continue
            topics = entry.get("topics") or []
            if len(topics) < 3:
                continue
            if str(topics[0]).lower() != ERC20_TRANSFER_TOPIC:
                continue
            try:
                to_addr = _decode_evm_topic_address(str(topics[2]))
                amount_minor = _parse_hex_int(entry.get("data"))
                tx_hash = normalize_tx_hash(chain_id, str(entry.get("transactionHash", "")))
                block_num = _parse_hex_int(entry.get("blockNumber"))
            except (ValueError, VerificationError):
                continue
            if amount_minor <= 0:
                continue
            detected.append(
                DetectedEvmLog(
                    tx_hash=tx_hash,
                    contract_address=to_eip55_address(log_contract),
                    to_address=to_addr,
                    amount_minor=amount_minor,
                    block_number=block_num,
                )
            )
        return detected

    async def verify_tx(
        self,
        *,
        chain_id: str,
        tx_hash: str,
        expected_contract: str,
        expected_recipient: str,
    ) -> VerifiedTransfer:
        """Verify an EVM transaction receipt strictly against the official ERC-20 contract."""
        normalized_tx = normalize_tx_hash(chain_id, tx_hash)
        receipt = await self._rpc(chain_id, "eth_getTransactionReceipt", [normalized_tx])
        if not isinstance(receipt, dict):
            raise VerificationError(
                f"Transaction {normalized_tx} not found or still pending on {chain_id}"
            )

        status_hex = str(receipt.get("status", "0x0")).lower()
        if status_hex != "0x1":
            raise VerificationError(
                f"Transaction {normalized_tx} reverted on-chain (status={status_hex})"
            )

        expected_contract_lc = expected_contract.lower()
        expected_recipient_lc = expected_recipient.lower()
        official_minor = 0
        spoofed_contracts: list[str] = []

        for log in receipt.get("logs") or []:
            if not isinstance(log, dict) or log.get("removed") is True:
                continue
            topics = log.get("topics") or []
            if len(topics) < 3:
                continue
            if str(topics[0]).lower() != ERC20_TRANSFER_TOPIC:
                continue
            try:
                to_addr = _decode_evm_topic_address(str(topics[2])).lower()
            except VerificationError:
                continue
            if to_addr != expected_recipient_lc:
                continue

            amount = _parse_hex_int(log.get("data"))
            if amount <= 0:
                continue

            log_contract_lc = str(log.get("address", "")).lower()
            if log_contract_lc == expected_contract_lc:
                official_minor += amount
            else:
                spoofed_contracts.append(log_contract_lc)

        if official_minor <= 0:
            if spoofed_contracts:
                raise CounterfeitTokenError(
                    f"Rejected unofficial/counterfeit ERC-20 contract(s) "
                    f"{', '.join(sorted(set(spoofed_contracts)))}; "
                    f"expected official contract {expected_contract}"
                )
            raise VerificationError(
                f"No matching ERC-20 Transfer to {expected_recipient} found in {normalized_tx}"
            )

        tx_block = _parse_hex_int(receipt.get("blockNumber"))
        head_block = await self.get_block_number(chain_id)
        confirmations = max(1, head_block - tx_block + 1) if head_block >= tx_block else 0
        return VerifiedTransfer(
            tx_hash=normalized_tx,
            received_minor=official_minor,
            confirmations=confirmations,
            block_number=tx_block,
        )


class SolanaVerifier:
    """Async JSON-RPC client for Solana Pay reference discovery and SPL verification."""

    def __init__(
        self,
        settings: Settings,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.settings = settings
        self._external_client = http_client
        self._rpc_id = 0

    async def _rpc(self, method: str, params: list[Any]) -> Any:
        url = self.settings.rpc_url_for("solana")
        self._rpc_id += 1
        payload = {
            "jsonrpc": "2.0",
            "id": self._rpc_id,
            "method": method,
            "params": params,
        }
        try:
            if self._external_client is not None:
                resp = await self._external_client.post(
                    url, json=payload, timeout=self.settings.rpc_timeout_seconds
                )
            else:
                async with httpx.AsyncClient(
                    timeout=self.settings.rpc_timeout_seconds
                ) as client:
                    resp = await client.post(url, json=payload)
            resp.raise_for_status()
            data = resp.json()
        except httpx.HTTPError as exc:
            raise RpcError(f"Solana RPC transport error ({method}): {exc}") from exc
        except ValueError as exc:
            raise RpcError(f"Invalid JSON from Solana RPC ({method})") from exc

        if isinstance(data, dict) and data.get("error"):
            raise RpcError(f"Solana RPC error ({method}): {data['error']}")
        return data.get("result")

    async def find_reference_signatures(
        self, reference_pubkey: str, limit: int = 10
    ) -> list[dict[str, Any]]:
        """Query signatures referencing a checkout's unique Solana Pay reference pubkey."""
        result = await self._rpc(
            "getSignaturesForAddress",
            [reference_pubkey, {"commitment": "confirmed", "limit": limit}],
        )
        if not isinstance(result, list):
            return []
        return [item for item in result if isinstance(item, dict) and item.get("err") is None]

    async def get_confirmation_status(self, signature: str) -> str:
        """Query commitment status ('processed', 'confirmed', or 'finalized')."""
        result = await self._rpc(
            "getSignatureStatuses", [[signature], {"searchTransactionHistory": True}]
        )
        if not isinstance(result, dict):
            return "confirmed"
        values = result.get("value") or []
        if not values or not isinstance(values[0], dict):
            return "confirmed"
        entry = values[0]
        if entry.get("err") is not None:
            raise VerificationError(f"Solana transaction {signature} failed on-chain")
        return str(entry.get("confirmationStatus") or "confirmed")

    async def verify_tx(
        self,
        *,
        signature: str,
        expected_mint: str,
        expected_owner: str,
        expected_reference: str | None = None,
        require_reference: bool = False,
        confirmation_status: str | None = None,
    ) -> VerifiedTransfer:
        """Verify an SPL stablecoin transfer via preTokenBalances/postTokenBalances delta."""
        normalized_sig = normalize_tx_hash("solana", signature)
        tx = await self._rpc(
            "getTransaction",
            [
                normalized_sig,
                {
                    "encoding": "jsonParsed",
                    "maxSupportedTransactionVersion": 0,
                    "commitment": "confirmed",
                },
            ],
        )
        if not isinstance(tx, dict):
            raise VerificationError(f"Solana transaction {normalized_sig} not found")

        meta = tx.get("meta")
        if not isinstance(meta, dict) or meta.get("err") is not None:
            raise VerificationError(
                f"Solana transaction {normalized_sig} failed execution: {meta.get('err') if isinstance(meta, dict) else 'missing meta'}"
            )

        if require_reference and expected_reference:
            message = (tx.get("transaction") or {}).get("message") or {}
            raw_keys = message.get("accountKeys") or []
            account_keys = {
                k["pubkey"] if isinstance(k, dict) else str(k) for k in raw_keys
            }
            if expected_reference not in account_keys:
                raise VerificationError(
                    f"Solana transaction {normalized_sig} does not contain checkout reference {expected_reference}"
                )

        pre_map: dict[tuple[int, str, str], int] = {}
        for item in meta.get("preTokenBalances") or []:
            if not isinstance(item, dict):
                continue
            idx = int(item.get("accountIndex", -1))
            mint = str(item.get("mint", ""))
            owner = str(item.get("owner", ""))
            amt = int((item.get("uiTokenAmount") or {}).get("amount", "0"))
            pre_map[(idx, mint, owner)] = amt

        official_delta = 0
        spoofed_mints: list[str] = []

        for item in meta.get("postTokenBalances") or []:
            if not isinstance(item, dict):
                continue
            owner = str(item.get("owner", ""))
            if owner != expected_owner:
                continue
            idx = int(item.get("accountIndex", -1))
            mint = str(item.get("mint", ""))
            post_amt = int((item.get("uiTokenAmount") or {}).get("amount", "0"))
            pre_amt = pre_map.get((idx, mint, owner), 0)
            delta = post_amt - pre_amt
            if delta <= 0:
                continue
            if mint == expected_mint:
                official_delta += delta
            else:
                spoofed_mints.append(mint)

        if official_delta <= 0:
            if spoofed_mints:
                raise CounterfeitTokenError(
                    f"Rejected unofficial/counterfeit SPL mint(s) "
                    f"{', '.join(sorted(set(spoofed_mints)))}; "
                    f"expected official mint {expected_mint}"
                )
            raise VerificationError(
                f"No positive SPL balance delta for owner {expected_owner} on mint {expected_mint}"
            )

        status = confirmation_status
        if status is None:
            tx_status = tx.get("confirmationStatus")
            if isinstance(tx_status, str):
                status = tx_status
            else:
                try:
                    status = await self.get_confirmation_status(normalized_sig)
                except RpcError:
                    status = "confirmed"

        confirmations = 1 if status == "finalized" else 0
        slot = tx.get("slot")
        return VerifiedTransfer(
            tx_hash=normalized_sig,
            received_minor=official_delta,
            confirmations=confirmations,
            block_number=int(slot) if slot is not None else None,
        )


class TronVerifier:
    """Async TronGrid REST client for TRC-20 watcher discovery and receipt verification."""

    def __init__(
        self,
        settings: Settings,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.settings = settings
        self._external_client = http_client

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.settings.trongrid_api_key:
            headers["TRON-PRO-API-KEY"] = self.settings.trongrid_api_key
        return headers

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        base = self.settings.rpc_url_for("tron").rstrip("/")
        url = f"{base}{path}"
        try:
            if self._external_client is not None:
                resp = await self._external_client.request(
                    method,
                    url,
                    params=params,
                    json=json_body,
                    headers=self._headers(),
                    timeout=self.settings.rpc_timeout_seconds,
                )
            else:
                async with httpx.AsyncClient(
                    timeout=self.settings.rpc_timeout_seconds
                ) as client:
                    resp = await client.request(
                        method,
                        url,
                        params=params,
                        json=json_body,
                        headers=self._headers(),
                    )
            resp.raise_for_status()
            data = resp.json()
        except httpx.HTTPError as exc:
            raise RpcError(f"TronGrid transport error ({path}): {exc}") from exc
        except ValueError as exc:
            raise RpcError(f"Invalid JSON from TronGrid ({path})") from exc
        if not isinstance(data, dict):
            raise RpcError(f"Unexpected TronGrid response shape for {path}")
        return data

    async def get_now_block_number(self) -> int:
        data = await self._request("POST", "/wallet/getnowblock", json_body={})
        raw_header = (data.get("block_header") or {}).get("raw_data") or {}
        return int(raw_header.get("number", 0))

    async def list_incoming_trc20(
        self, *, deposit_address: str, contract_address: str, limit: int = 20
    ) -> list[dict[str, Any]]:
        """Query TronGrid for incoming TRC-20 transfers pinned to an official contract."""
        data = await self._request(
            "GET",
            f"/v1/accounts/{deposit_address}/transactions/trc20",
            params={
                "only_to": "true",
                "only_confirmed": "false",
                "contract_address": contract_address,
                "limit": limit,
            },
        )
        items = data.get("data")
        return [item for item in items if isinstance(item, dict)] if isinstance(items, list) else []

    async def verify_tx(
        self,
        *,
        tx_hash: str,
        expected_contract: str,
        expected_recipient: str,
    ) -> VerifiedTransfer:
        """Verify a Tron TRC-20 transaction receipt and Transfer event logs."""
        normalized_tx = normalize_tx_hash("tron", tx_hash)
        info = await self._request(
            "POST", "/wallet/gettransactioninfobyid", json_body={"value": normalized_tx}
        )
        if not info or "id" not in info:
            raise VerificationError(f"Tron transaction {normalized_tx} not found")

        receipt = info.get("receipt") or {}
        result_status = str(receipt.get("result", "")).upper()
        if result_status and result_status != "SUCCESS":
            raise VerificationError(
                f"Tron transaction {normalized_tx} failed (result={result_status})"
            )

        expected_contract_hex = _tron_address_to_hex41(expected_contract).lower()
        expected_recipient_20 = _tron_address_to_hex41(expected_recipient).lower()[-40:]
        transfer_topic_bare = ERC20_TRANSFER_TOPIC.removeprefix("0x")

        official_minor = 0
        spoofed_contracts: list[str] = []

        for log in info.get("log") or []:
            if not isinstance(log, dict):
                continue
            topics = log.get("topics") or []
            if len(topics) < 3:
                continue
            t0 = str(topics[0]).lower().removeprefix("0x")
            if t0 != transfer_topic_bare:
                continue
            t2 = str(topics[2]).lower().removeprefix("0x")
            if t2[-40:] != expected_recipient_20:
                continue
            amount = int(str(log.get("data", "0") or "0"), 16)
            if amount <= 0:
                continue
            log_addr_raw = str(log.get("address", "")).lower().removeprefix("0x")
            log_addr_hex = log_addr_raw if log_addr_raw.startswith("41") else f"41{log_addr_raw}"
            if log_addr_hex == expected_contract_hex:
                official_minor += amount
            else:
                spoofed_contracts.append(_normalize_tron_address_b58(log_addr_hex))

        if official_minor <= 0:
            if spoofed_contracts:
                raise CounterfeitTokenError(
                    f"Rejected unofficial/counterfeit TRC-20 contract(s) "
                    f"{', '.join(sorted(set(spoofed_contracts)))}; "
                    f"expected official contract {expected_contract}"
                )
            raise VerificationError(
                f"No matching TRC-20 Transfer to {expected_recipient} found in {normalized_tx}"
            )

        tx_block = int(info.get("blockNumber", 0))
        head_block = await self.get_now_block_number()
        confirmations = max(1, head_block - tx_block + 1) if head_block >= tx_block and tx_block > 0 else 0
        return VerifiedTransfer(
            tx_hash=normalized_tx,
            received_minor=official_minor,
            confirmations=confirmations,
            block_number=tx_block if tx_block > 0 else None,
        )


def build_verifiers(
    settings: Settings,
    http_client: httpx.AsyncClient | None = None,
) -> tuple[EvmVerifier, SolanaVerifier, TronVerifier]:
    """Instantiate the three chain verifiers sharing an optional AsyncClient."""
    return (
        EvmVerifier(settings, http_client=http_client),
        SolanaVerifier(settings, http_client=http_client),
        TronVerifier(settings, http_client=http_client),
    )


__all__ = [
    "CHAINS",
    "CounterfeitTokenError",
    "DetectedEvmLog",
    "EvmVerifier",
    "RpcError",
    "SolanaVerifier",
    "TronVerifier",
    "VerificationError",
    "VerifiedTransfer",
    "build_verifiers",
]
