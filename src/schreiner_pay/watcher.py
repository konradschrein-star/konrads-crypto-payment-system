"""Background async multi-chain payment watcher.

Replaces manual-only checkout polling with autonomous on-chain detection:
- EVM chains: rolling eth_getLogs block scanner pinned to official USDC/USDT contracts
- Solana: Solana Pay unique reference pubkey watcher via getSignaturesForAddress + SPL delta
- Tron: TronGrid TRC-20 incoming transfer watcher + confirmation tracker
"""

from __future__ import annotations

import asyncio
import logging
from collections import defaultdict
from typing import Any

from schreiner_pay.chains import get_chain
from schreiner_pay.config import Settings
from schreiner_pay.db import Database, TxAlreadyClaimedError
from schreiner_pay.events import CheckoutEventBus
from schreiner_pay.metrics import MetricsRegistry
from schreiner_pay.verifiers import (
    CounterfeitTokenError,
    EvmVerifier,
    RpcError,
    SolanaVerifier,
    TronVerifier,
    VerificationError,
    VerifiedTransfer,
)

logger = logging.getLogger("schreiner_pay.watcher")


def serialize_sse_payload(checkout: dict[str, Any]) -> dict[str, Any]:
    """Build the JSON payload pushed over Server-Sent Events for a checkout."""
    spec = get_chain(checkout["chain"])
    tx_hash = checkout.get("tx_hash")
    return {
        "checkout_id": checkout["id"],
        "chain": checkout["chain"],
        "asset": checkout["asset"],
        "status": checkout["status"],
        "confirmations": int(checkout["confirmations"]),
        "required_confirmations": int(checkout["required_confirmations"]),
        "amount_usd": checkout["amount_usd"],
        "amount_minor": int(checkout["amount_minor"]),
        "received_minor": int(checkout["received_minor"]),
        "tx_hash": tx_hash,
        "explorer_url": spec.tx_explorer_link(tx_hash) if tx_hash else None,
        "expires_at": checkout["expires_at"],
        "confirmed_at": checkout["confirmed_at"],
        "updated_at": checkout["updated_at"],
    }


class ChainWatcher:
    """Async background scanner for EVM, Solana, and Tron checkouts."""

    def __init__(
        self,
        *,
        db: Database,
        settings: Settings,
        event_bus: CheckoutEventBus,
        metrics: MetricsRegistry,
        evm_verifier: EvmVerifier,
        solana_verifier: SolanaVerifier,
        tron_verifier: TronVerifier,
    ) -> None:
        self.db = db
        self.settings = settings
        self.event_bus = event_bus
        self.metrics = metrics
        self.evm_verifier = evm_verifier
        self.solana_verifier = solana_verifier
        self.tron_verifier = tron_verifier

    def _apply_verified_transfer(
        self, checkout: dict[str, Any], transfer: VerifiedTransfer
    ) -> dict[str, Any] | None:
        prev_status = checkout["status"]
        try:
            updated, changed, _ = self.db.record_payment_progress(
                checkout_id=checkout["id"],
                tx_hash=transfer.tx_hash,
                received_minor=transfer.received_minor,
                confirmations=transfer.confirmations,
                max_webhook_attempts=self.settings.webhook_max_attempts,
            )
        except TxAlreadyClaimedError:
            self.metrics.inc("schreiner_pay_tx_replay_blocked_total")
            logger.warning(
                "Skipped already-claimed tx %s while scanning checkout %s",
                transfer.tx_hash,
                checkout["id"],
            )
            return None

        if updated["status"] == "confirmed" and prev_status != "confirmed":
            self.metrics.inc(
                "schreiner_pay_checkouts_confirmed_total",
                chain=updated["chain"],
                asset=updated["asset"],
            )
        if changed:
            self.event_bus.publish(updated["id"], serialize_sse_payload(updated))
        return updated

    async def _scan_evm_chain(
        self, chain_id: str, checkouts: list[dict[str, Any]]
    ) -> int:
        spec = get_chain(chain_id)
        updated_count = 0

        # 1. Advance confirmations on already-detected checkouts
        pending: list[dict[str, Any]] = []
        for chk in checkouts:
            if chk["status"] == "confirming" and chk.get("tx_hash"):
                token = spec.get_token(chk["asset"])
                try:
                    verified = await self.evm_verifier.verify_tx(
                        chain_id=chain_id,
                        tx_hash=str(chk["tx_hash"]),
                        expected_contract=token.contract_address,
                        expected_recipient=chk["deposit_address"],
                    )
                    res = self._apply_verified_transfer(chk, verified)
                    if res is not None:
                        updated_count += 1
                except CounterfeitTokenError:
                    self.metrics.inc("schreiner_pay_counterfeit_token_rejected_total", chain=chain_id)
                except (RpcError, VerificationError) as exc:
                    logger.debug("EVM confirmation refresh skipped for %s: %s", chk["id"], exc)
            elif chk["status"] == "pending":
                pending.append(chk)

        if not pending:
            return updated_count

        # 2. Rolling eth_getLogs scan for pending checkouts
        head_block = await self.evm_verifier.get_block_number(chain_id)
        last_scanned = self.db.get_scan_cursor(chain_id)
        if last_scanned is None:
            from_block = max(0, head_block - self.settings.evm_log_lookback_blocks)
        else:
            # Re-scan 2 overlap blocks to survive shallow reorgs safely
            from_block = max(0, last_scanned - 2)

        to_block = min(head_block, from_block + self.settings.evm_max_block_chunk)

        contracts = sorted(
            {spec.get_token(chk["asset"]).contract_address for chk in pending}
        )
        recipients = sorted({chk["deposit_address"] for chk in pending})
        by_recipient_and_contract: dict[tuple[str, str], dict[str, Any]] = {
            (
                chk["deposit_address"].lower(),
                spec.get_token(chk["asset"]).contract_address.lower(),
            ): chk
            for chk in pending
        }

        logs = await self.evm_verifier.scan_transfer_logs(
            chain_id=chain_id,
            from_block=from_block,
            to_block=to_block,
            contracts=contracts,
            recipients=recipients,
        )

        # Group multiple logs in the same tx targeting the same checkout
        tx_totals: dict[tuple[str, str], tuple[int, int]] = {}
        for log in logs:
            chk = by_recipient_and_contract.get(
                (log.to_address.lower(), log.contract_address.lower())
            )
            if chk is None:
                continue
            key = (chk["id"], log.tx_hash)
            prev_amt, prev_blk = tx_totals.get(key, (0, log.block_number))
            tx_totals[key] = (prev_amt + log.amount_minor, min(prev_blk, log.block_number))

        chk_by_id = {c["id"]: c for c in pending}
        for (chk_id, tx_hash), (total_minor, tx_block) in tx_totals.items():
            chk = chk_by_id[chk_id]
            confs = max(1, head_block - tx_block + 1) if head_block >= tx_block else 0
            transfer = VerifiedTransfer(
                tx_hash=tx_hash,
                received_minor=total_minor,
                confirmations=confs,
                block_number=tx_block,
            )
            res = self._apply_verified_transfer(chk, transfer)
            if res is not None:
                updated_count += 1

        self.db.set_scan_cursor(chain_id, to_block)
        self.metrics.inc("schreiner_pay_watcher_scans_total", chain=chain_id)
        return updated_count

    async def _scan_solana(self, checkouts: list[dict[str, Any]]) -> int:
        spec = get_chain("solana")
        updated_count = 0

        for chk in checkouts:
            token = spec.get_token(chk["asset"])
            if chk["status"] == "confirming" and chk.get("tx_hash"):
                try:
                    verified = await self.solana_verifier.verify_tx(
                        signature=str(chk["tx_hash"]),
                        expected_mint=token.contract_address,
                        expected_owner=chk["deposit_address"],
                        expected_reference=chk.get("solana_reference"),
                        require_reference=False,
                    )
                    res = self._apply_verified_transfer(chk, verified)
                    if res is not None:
                        updated_count += 1
                except CounterfeitTokenError:
                    self.metrics.inc("schreiner_pay_counterfeit_token_rejected_total", chain="solana")
                except (RpcError, VerificationError) as exc:
                    logger.debug("Solana confirmation refresh skipped for %s: %s", chk["id"], exc)
                continue

            ref = chk.get("solana_reference")
            if not ref:
                continue
            try:
                sigs = await self.solana_verifier.find_reference_signatures(ref)
            except RpcError as exc:
                logger.debug("Solana reference scan failed for %s: %s", chk["id"], exc)
                continue

            for entry in sigs:
                sig = str(entry.get("signature", ""))
                if not sig:
                    continue
                conf_status = entry.get("confirmationStatus")
                try:
                    verified = await self.solana_verifier.verify_tx(
                        signature=sig,
                        expected_mint=token.contract_address,
                        expected_owner=chk["deposit_address"],
                        expected_reference=ref,
                        require_reference=True,
                        confirmation_status=str(conf_status) if conf_status else None,
                    )
                    res = self._apply_verified_transfer(chk, verified)
                    if res is not None:
                        updated_count += 1
                        break
                except CounterfeitTokenError:
                    self.metrics.inc("schreiner_pay_counterfeit_token_rejected_total", chain="solana")
                except (RpcError, VerificationError):
                    continue

        self.metrics.inc("schreiner_pay_watcher_scans_total", chain="solana")
        return updated_count

    async def _scan_tron(self, checkouts: list[dict[str, Any]]) -> int:
        spec = get_chain("tron")
        updated_count = 0

        for chk in checkouts:
            token = spec.get_token(chk["asset"])
            if chk["status"] == "confirming" and chk.get("tx_hash"):
                try:
                    verified = await self.tron_verifier.verify_tx(
                        tx_hash=str(chk["tx_hash"]),
                        expected_contract=token.contract_address,
                        expected_recipient=chk["deposit_address"],
                    )
                    res = self._apply_verified_transfer(chk, verified)
                    if res is not None:
                        updated_count += 1
                except CounterfeitTokenError:
                    self.metrics.inc("schreiner_pay_counterfeit_token_rejected_total", chain="tron")
                except (RpcError, VerificationError) as exc:
                    logger.debug("Tron confirmation refresh skipped for %s: %s", chk["id"], exc)
                continue

            try:
                transfers = await self.tron_verifier.list_incoming_trc20(
                    deposit_address=chk["deposit_address"],
                    contract_address=token.contract_address,
                )
            except RpcError as exc:
                logger.debug("TronGrid scan failed for %s: %s", chk["id"], exc)
                continue

            for item in transfers:
                tx_id = str(item.get("transaction_id", ""))
                token_info = item.get("token_info") or {}
                if token_info.get("address") != token.contract_address:
                    self.metrics.inc("schreiner_pay_counterfeit_token_rejected_total", chain="tron")
                    continue
                if item.get("to") != chk["deposit_address"] or not tx_id:
                    continue
                try:
                    verified = await self.tron_verifier.verify_tx(
                        tx_hash=tx_id,
                        expected_contract=token.contract_address,
                        expected_recipient=chk["deposit_address"],
                    )
                    res = self._apply_verified_transfer(chk, verified)
                    if res is not None:
                        updated_count += 1
                        break
                except CounterfeitTokenError:
                    self.metrics.inc("schreiner_pay_counterfeit_token_rejected_total", chain="tron")
                except (RpcError, VerificationError):
                    continue

        self.metrics.inc("schreiner_pay_watcher_scans_total", chain="tron")
        return updated_count

    async def scan_once(self) -> dict[str, int]:
        """Run one full expiration + multi-chain watcher cycle."""
        expired = self.db.expire_stale_checkouts(
            max_webhook_attempts=self.settings.webhook_max_attempts
        )
        for chk in expired:
            self.metrics.inc("schreiner_pay_checkouts_expired_total", chain=chk["chain"])
            self.event_bus.publish(chk["id"], serialize_sse_payload(chk))

        active = self.db.list_active_checkouts()
        by_chain: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for chk in active:
            by_chain[chk["chain"]].append(chk)

        summary: dict[str, int] = {"expired": len(expired), "updated": 0}
        for chain_id, items in by_chain.items():
            spec = get_chain(chain_id)
            try:
                if spec.family == "evm":
                    summary["updated"] += await self._scan_evm_chain(chain_id, items)
                elif spec.family == "solana":
                    summary["updated"] += await self._scan_solana(items)
                elif spec.family == "tron":
                    summary["updated"] += await self._scan_tron(items)
            except RpcError as exc:
                logger.warning("Watcher RPC error on %s: %s", chain_id, exc)
            except Exception as exc:
                logger.exception("Unexpected watcher error on %s: %s", chain_id, exc)

        self.metrics.set_gauge("schreiner_pay_active_checkouts", float(self.db.count_active_checkouts()))
        return summary

    async def run_forever(self) -> None:
        """Continuously scan active checkouts until cancelled."""
        while True:
            try:
                await self.scan_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Watcher loop error: %s", exc)
            await asyncio.sleep(self.settings.poll_interval_seconds)
