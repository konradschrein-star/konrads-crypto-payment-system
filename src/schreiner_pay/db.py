"""Single-file SQLite WAL persistence layer for Schreiner Payment System.

Tables:
- checkouts: checkout lifecycle, HD address / Solana Pay reference, confirmation state
- claimed_txs: globally unique tx_hash anti-replay lock (tx_hash TEXT PRIMARY KEY)
- webhook_deliveries: durable transactional outbox with exponential backoff & dead-letter
- hd_cursors: atomic derivation index counters and rolling block scan cursors
"""

from __future__ import annotations

import json
import secrets
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


class TxAlreadyClaimedError(Exception):
    """Raised when a tx_hash has already been claimed by a different checkout."""

    def __init__(self, tx_hash: str, owner_checkout_id: str) -> None:
        super().__init__(
            f"Transaction {tx_hash} has already been claimed by checkout {owner_checkout_id}"
        )
        self.tx_hash = tx_hash
        self.owner_checkout_id = owner_checkout_id


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_iso(dt: datetime | None = None) -> str:
    value = dt or utc_now()
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_utc(text: str) -> datetime:
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    return datetime.fromisoformat(text).astimezone(timezone.utc)


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS checkouts (
    id TEXT PRIMARY KEY,
    merchant_order_id TEXT,
    chain TEXT NOT NULL,
    asset TEXT NOT NULL,
    amount_usd TEXT NOT NULL,
    amount_minor TEXT NOT NULL,
    deposit_address TEXT NOT NULL,
    derivation_index INTEGER,
    derivation_path TEXT,
    solana_reference TEXT,
    payment_uri TEXT NOT NULL,
    status TEXT NOT NULL,
    confirmations INTEGER NOT NULL DEFAULT 0,
    required_confirmations INTEGER NOT NULL,
    tx_hash TEXT,
    received_minor TEXT NOT NULL DEFAULT '0',
    webhook_url TEXT,
    return_url TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    idempotency_key TEXT,
    idempotency_fingerprint TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    confirmed_at TEXT,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_checkouts_status_chain
    ON checkouts(status, chain);
CREATE INDEX IF NOT EXISTS idx_checkouts_deposit_address
    ON checkouts(deposit_address);
CREATE INDEX IF NOT EXISTS idx_checkouts_solana_reference
    ON checkouts(solana_reference);
CREATE UNIQUE INDEX IF NOT EXISTS idx_checkouts_idempotency_key
    ON checkouts(idempotency_key) WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS claimed_txs (
    tx_hash TEXT PRIMARY KEY,
    chain TEXT NOT NULL,
    checkout_id TEXT NOT NULL REFERENCES checkouts(id),
    amount_minor TEXT NOT NULL,
    claimed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id TEXT PRIMARY KEY,
    checkout_id TEXT NOT NULL REFERENCES checkouts(id),
    event_type TEXT NOT NULL,
    target_url TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 6,
    next_attempt_at TEXT NOT NULL,
    last_status_code INTEGER,
    last_error TEXT,
    created_at TEXT NOT NULL,
    delivered_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_webhooks_status_next
    ON webhook_deliveries(status, next_attempt_at);

CREATE TABLE IF NOT EXISTS hd_cursors (
    scope TEXT PRIMARY KEY,
    next_index INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);
"""


def _row_to_checkout(row: sqlite3.Row) -> dict[str, Any]:
    data = dict(row)
    raw_meta = data.pop("metadata_json", "{}")
    try:
        data["metadata"] = json.loads(raw_meta) if raw_meta else {}
    except json.JSONDecodeError:
        data["metadata"] = {}
    data["amount_minor"] = int(data["amount_minor"])
    data["received_minor"] = int(data["received_minor"])
    return data


def _row_to_webhook(row: sqlite3.Row) -> dict[str, Any]:
    data = dict(row)
    raw_payload = data.get("payload_json", "{}")
    try:
        data["payload"] = json.loads(raw_payload)
    except json.JSONDecodeError:
        data["payload"] = {}
    return data


class Database:
    """Thread-safe SQLite WAL repository."""

    def __init__(self, db_path: str = "schreiner-pay.db") -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        if db_path != ":memory:":
            parent = Path(db_path).parent
            if str(parent) and str(parent) != ".":
                parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(
            db_path,
            check_same_thread=False,
            isolation_level=None,  # Explicit transaction control
        )
        self._conn.row_factory = sqlite3.Row
        self._configure()
        self._init_schema()

    def _configure(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.execute("PRAGMA busy_timeout=5000;")

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(_SCHEMA_SQL)
            cols = {
                str(r["name"])
                for r in self._conn.execute("PRAGMA table_info(checkouts)").fetchall()
            }
            if "idempotency_key" not in cols:
                self._conn.execute("ALTER TABLE checkouts ADD COLUMN idempotency_key TEXT")
            if "idempotency_fingerprint" not in cols:
                self._conn.execute("ALTER TABLE checkouts ADD COLUMN idempotency_fingerprint TEXT")
            self._conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_checkouts_idempotency_key "
                "ON checkouts(idempotency_key) WHERE idempotency_key IS NOT NULL"
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def get_journal_mode(self) -> str:
        with self._lock:
            row = self._conn.execute("PRAGMA journal_mode;").fetchone()
            return str(row[0]).lower() if row else ""

    # ------------------------------------------------------------------
    # HD & Scan Cursors
    # ------------------------------------------------------------------

    def allocate_hd_index(self, scope: str) -> int:
        """Atomically reserve and increment the next HD derivation index for scope."""
        now = utc_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT next_index FROM hd_cursors WHERE scope = ?",
                    (scope,),
                ).fetchone()
                if row is None:
                    allocated = 0
                    self._conn.execute(
                        "INSERT INTO hd_cursors (scope, next_index, updated_at) VALUES (?, ?, ?)",
                        (scope, 1, now),
                    )
                else:
                    allocated = int(row["next_index"])
                    self._conn.execute(
                        "UPDATE hd_cursors SET next_index = ?, updated_at = ? WHERE scope = ?",
                        (allocated + 1, now, scope),
                    )
                self._conn.execute("COMMIT")
                return allocated
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def get_scan_cursor(self, chain: str) -> int | None:
        scope = f"scan_block:{chain.lower()}"
        with self._lock:
            row = self._conn.execute(
                "SELECT next_index FROM hd_cursors WHERE scope = ?",
                (scope,),
            ).fetchone()
            return int(row["next_index"]) if row is not None else None

    def set_scan_cursor(self, chain: str, block_number: int) -> None:
        scope = f"scan_block:{chain.lower()}"
        now = utc_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """
                    INSERT INTO hd_cursors (scope, next_index, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(scope) DO UPDATE SET
                        next_index = excluded.next_index,
                        updated_at = excluded.updated_at
                    """,
                    (scope, block_number, now),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    # ------------------------------------------------------------------
    # Checkouts
    # ------------------------------------------------------------------

    def create_checkout(
        self,
        *,
        checkout_id: str,
        merchant_order_id: str | None,
        chain: str,
        asset: str,
        amount_usd: str,
        amount_minor: int,
        deposit_address: str,
        derivation_index: int | None,
        derivation_path: str | None,
        solana_reference: str | None,
        payment_uri: str,
        required_confirmations: int,
        webhook_url: str | None,
        return_url: str | None,
        metadata: dict[str, Any],
        expires_in_seconds: int,
        idempotency_key: str | None = None,
        idempotency_fingerprint: str | None = None,
    ) -> dict[str, Any]:
        now_dt = utc_now()
        now = utc_iso(now_dt)
        expires_at = utc_iso(now_dt + timedelta(seconds=expires_in_seconds))
        metadata_json = json.dumps(metadata, separators=(",", ":"), sort_keys=True)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """
                    INSERT INTO checkouts (
                        id, merchant_order_id, chain, asset, amount_usd, amount_minor,
                        deposit_address, derivation_index, derivation_path, solana_reference,
                        payment_uri, status, confirmations, required_confirmations,
                        tx_hash, received_minor, webhook_url, return_url, metadata_json,
                        idempotency_key, idempotency_fingerprint,
                        created_at, expires_at, confirmed_at, updated_at
                    ) VALUES (
                        ?, ?, ?, ?, ?, ?,
                        ?, ?, ?, ?,
                        ?, 'pending', 0, ?,
                        NULL, '0', ?, ?, ?,
                        ?, ?,
                        ?, ?, NULL, ?
                    )
                    """,
                    (
                        checkout_id,
                        merchant_order_id,
                        chain,
                        asset,
                        amount_usd,
                        str(amount_minor),
                        deposit_address,
                        derivation_index,
                        derivation_path,
                        solana_reference,
                        payment_uri,
                        required_confirmations,
                        webhook_url,
                        return_url,
                        metadata_json,
                        idempotency_key,
                        idempotency_fingerprint,
                        now,
                        expires_at,
                        now,
                    ),
                )
                row = self._conn.execute(
                    "SELECT * FROM checkouts WHERE id = ?", (checkout_id,)
                ).fetchone()
                self._conn.execute("COMMIT")
                assert row is not None
                return _row_to_checkout(row)
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def get_checkout(self, checkout_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM checkouts WHERE id = ?", (checkout_id,)
            ).fetchone()
            return _row_to_checkout(row) if row is not None else None

    def get_checkout_by_idempotency_key(self, idempotency_key: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM checkouts WHERE idempotency_key = ?", (idempotency_key,)
            ).fetchone()
            return _row_to_checkout(row) if row is not None else None

    def list_checkouts(
        self,
        *,
        status: str | None = None,
        chain: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status)
        if chain:
            clauses.append("chain = ?")
            params.append(chain.lower())
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(max(1, min(limit, 200)))
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM checkouts{where} ORDER BY created_at DESC LIMIT ?",
                params,
            ).fetchall()
            return [_row_to_checkout(r) for r in rows]

    def list_active_checkouts(self, chain: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if chain:
                rows = self._conn.execute(
                    """
                    SELECT * FROM checkouts
                    WHERE status IN ('pending', 'confirming') AND chain = ?
                    ORDER BY created_at ASC
                    """,
                    (chain.lower(),),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT * FROM checkouts
                    WHERE status IN ('pending', 'confirming')
                    ORDER BY created_at ASC
                    """
                ).fetchall()
            return [_row_to_checkout(r) for r in rows]

    def count_active_checkouts(self) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM checkouts WHERE status IN ('pending', 'confirming')"
            ).fetchone()
            return int(row["cnt"]) if row else 0

    def get_claimed_tx(self, tx_hash: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM claimed_txs WHERE tx_hash = ?", (tx_hash,)
            ).fetchone()
            return dict(row) if row is not None else None

    def record_payment_progress(
        self,
        *,
        checkout_id: str,
        tx_hash: str,
        received_minor: int,
        confirmations: int,
        max_webhook_attempts: int = 6,
    ) -> tuple[dict[str, Any], bool, str | None]:
        """Atomically claim tx_hash, update checkout state, and enqueue outbox webhook.

        Returns (updated_checkout, state_changed, enqueued_event_type).
        Raises TxAlreadyClaimedError if tx_hash is already claimed by another checkout.
        """
        now = utc_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                chk_row = self._conn.execute(
                    "SELECT * FROM checkouts WHERE id = ?", (checkout_id,)
                ).fetchone()
                if chk_row is None:
                    raise KeyError(f"Checkout not found: {checkout_id}")
                checkout = _row_to_checkout(chk_row)

                claimed = self._conn.execute(
                    "SELECT checkout_id FROM claimed_txs WHERE tx_hash = ?",
                    (tx_hash,),
                ).fetchone()
                if claimed is not None and claimed["checkout_id"] != checkout_id:
                    self._conn.execute("ROLLBACK")
                    raise TxAlreadyClaimedError(tx_hash, str(claimed["checkout_id"]))

                if claimed is None:
                    self._conn.execute(
                        """
                        INSERT INTO claimed_txs (tx_hash, chain, checkout_id, amount_minor, claimed_at)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (tx_hash, checkout["chain"], checkout_id, str(received_minor), now),
                    )

                prev_status = checkout["status"]
                prev_confs = int(checkout["confirmations"])
                required = int(checkout["required_confirmations"])
                target_minor = int(checkout["amount_minor"])

                if received_minor < target_minor:
                    new_status = "underpaid"
                    confirmed_at = None
                elif confirmations >= required:
                    new_status = "confirmed"
                    confirmed_at = checkout["confirmed_at"] or now
                else:
                    new_status = "confirming"
                    confirmed_at = None

                # Do not downgrade a confirmed checkout
                if prev_status == "confirmed":
                    new_status = "confirmed"
                    confirmed_at = checkout["confirmed_at"] or now

                best_confs = max(prev_confs, confirmations)
                best_received = max(int(checkout["received_minor"]), received_minor)

                changed = (
                    new_status != prev_status
                    or best_confs != prev_confs
                    or checkout["tx_hash"] != tx_hash
                    or best_received != int(checkout["received_minor"])
                )

                self._conn.execute(
                    """
                    UPDATE checkouts
                    SET status = ?,
                        confirmations = ?,
                        tx_hash = ?,
                        received_minor = ?,
                        confirmed_at = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        new_status,
                        best_confs,
                        tx_hash,
                        str(best_received),
                        confirmed_at,
                        now,
                        checkout_id,
                    ),
                )

                updated_row = self._conn.execute(
                    "SELECT * FROM checkouts WHERE id = ?", (checkout_id,)
                ).fetchone()
                assert updated_row is not None
                updated = _row_to_checkout(updated_row)

                enqueued_event: str | None = None
                if (
                    new_status != prev_status
                    and new_status in ("confirming", "confirmed", "underpaid")
                    and updated.get("webhook_url")
                ):
                    enqueued_event = f"checkout.{new_status}"
                    self._insert_webhook_outbox_locked(
                        checkout=updated,
                        event_type=enqueued_event,
                        max_attempts=max_webhook_attempts,
                        now_iso=now,
                    )

                self._conn.execute("COMMIT")
                return updated, changed, enqueued_event
            except TxAlreadyClaimedError:
                raise
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def expire_stale_checkouts(
        self, max_webhook_attempts: int = 6
    ) -> list[dict[str, Any]]:
        """Expire all pending checkouts past expires_at and queue checkout.expired webhooks."""
        now_dt = utc_now()
        now = utc_iso(now_dt)
        expired_items: list[dict[str, Any]] = []
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                rows = self._conn.execute(
                    """
                    SELECT * FROM checkouts
                    WHERE status = 'pending' AND tx_hash IS NULL AND expires_at <= ?
                    """,
                    (now,),
                ).fetchall()
                for row in rows:
                    chk = _row_to_checkout(row)
                    self._conn.execute(
                        "UPDATE checkouts SET status = 'expired', updated_at = ? WHERE id = ?",
                        (now, chk["id"]),
                    )
                    chk["status"] = "expired"
                    chk["updated_at"] = now
                    if chk.get("webhook_url"):
                        self._insert_webhook_outbox_locked(
                            checkout=chk,
                            event_type="checkout.expired",
                            max_attempts=max_webhook_attempts,
                            now_iso=now,
                        )
                    expired_items.append(chk)
                self._conn.execute("COMMIT")
                return expired_items
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    # ------------------------------------------------------------------
    # Transactional Webhook Outbox
    # ------------------------------------------------------------------

    def _insert_webhook_outbox_locked(
        self,
        *,
        checkout: dict[str, Any],
        event_type: str,
        max_attempts: int,
        now_iso: str,
    ) -> str:
        delivery_id = f"whd_{secrets.token_hex(12)}"
        payload = {
            "id": delivery_id,
            "event": event_type,
            "created_at": now_iso,
            "data": {
                "checkout_id": checkout["id"],
                "merchant_order_id": checkout["merchant_order_id"],
                "chain": checkout["chain"],
                "asset": checkout["asset"],
                "amount_usd": checkout["amount_usd"],
                "amount_minor": checkout["amount_minor"],
                "received_minor": checkout["received_minor"],
                "deposit_address": checkout["deposit_address"],
                "solana_reference": checkout["solana_reference"],
                "status": checkout["status"],
                "confirmations": checkout["confirmations"],
                "required_confirmations": checkout["required_confirmations"],
                "tx_hash": checkout["tx_hash"],
                "confirmed_at": checkout["confirmed_at"],
                "metadata": checkout["metadata"],
            },
        }
        payload_json = json.dumps(payload, separators=(",", ":"), sort_keys=True)
        self._conn.execute(
            """
            INSERT INTO webhook_deliveries (
                id, checkout_id, event_type, target_url, payload_json,
                status, attempts, max_attempts, next_attempt_at,
                last_status_code, last_error, created_at, delivered_at
            ) VALUES (?, ?, ?, ?, ?, 'pending', 0, ?, ?, NULL, NULL, ?, NULL)
            """,
            (
                delivery_id,
                checkout["id"],
                event_type,
                checkout["webhook_url"],
                payload_json,
                max_attempts,
                now_iso,
                now_iso,
            ),
        )
        return delivery_id

    def list_due_webhooks(self, limit: int = 20) -> list[dict[str, Any]]:
        now = utc_iso()
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM webhook_deliveries
                WHERE status = 'pending' AND next_attempt_at <= ?
                ORDER BY next_attempt_at ASC
                LIMIT ?
                """,
                (now, limit),
            ).fetchall()
            return [_row_to_webhook(r) for r in rows]

    def get_webhook_delivery(self, delivery_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM webhook_deliveries WHERE id = ?", (delivery_id,)
            ).fetchone()
            return _row_to_webhook(row) if row is not None else None

    def list_webhook_deliveries(
        self, *, status: str | None = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        with self._lock:
            if status:
                rows = self._conn.execute(
                    """
                    SELECT * FROM webhook_deliveries
                    WHERE status = ?
                    ORDER BY created_at DESC
                    LIMIT ?
                    """,
                    (status, max(1, min(limit, 200))),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT * FROM webhook_deliveries
                    ORDER BY created_at DESC
                    LIMIT ?
                    """,
                    (max(1, min(limit, 200)),),
                ).fetchall()
            return [_row_to_webhook(r) for r in rows]

    def mark_webhook_delivered(
        self, delivery_id: str, status_code: int
    ) -> dict[str, Any]:
        now = utc_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """
                    UPDATE webhook_deliveries
                    SET status = 'delivered',
                        attempts = attempts + 1,
                        last_status_code = ?,
                        last_error = NULL,
                        delivered_at = ?
                    WHERE id = ?
                    """,
                    (status_code, now, delivery_id),
                )
                row = self._conn.execute(
                    "SELECT * FROM webhook_deliveries WHERE id = ?", (delivery_id,)
                ).fetchone()
                self._conn.execute("COMMIT")
                assert row is not None
                return _row_to_webhook(row)
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def mark_webhook_failed(
        self,
        delivery_id: str,
        *,
        status_code: int | None,
        error: str,
        backoff_base_seconds: float,
    ) -> dict[str, Any]:
        now_dt = utc_now()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT attempts, max_attempts FROM webhook_deliveries WHERE id = ?",
                    (delivery_id,),
                ).fetchone()
                if row is None:
                    raise KeyError(f"Webhook delivery not found: {delivery_id}")
                new_attempts = int(row["attempts"]) + 1
                max_attempts = int(row["max_attempts"])
                if new_attempts >= max_attempts:
                    new_status = "dead_letter"
                    next_at = utc_iso(now_dt)
                else:
                    new_status = "pending"
                    delay = backoff_base_seconds * (2 ** (new_attempts - 1))
                    next_at = utc_iso(now_dt + timedelta(seconds=delay))
                self._conn.execute(
                    """
                    UPDATE webhook_deliveries
                    SET status = ?,
                        attempts = ?,
                        next_attempt_at = ?,
                        last_status_code = ?,
                        last_error = ?
                    WHERE id = ?
                    """,
                    (new_status, new_attempts, next_at, status_code, error[:500], delivery_id),
                )
                updated = self._conn.execute(
                    "SELECT * FROM webhook_deliveries WHERE id = ?", (delivery_id,)
                ).fetchone()
                self._conn.execute("COMMIT")
                assert updated is not None
                return _row_to_webhook(updated)
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def reset_webhook_for_replay(self, delivery_id: str) -> dict[str, Any] | None:
        """Reset a dead-letter or failed delivery back to pending for immediate replay."""
        now = utc_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT id FROM webhook_deliveries WHERE id = ?", (delivery_id,)
                ).fetchone()
                if row is None:
                    self._conn.execute("ROLLBACK")
                    return None
                self._conn.execute(
                    """
                    UPDATE webhook_deliveries
                    SET status = 'pending',
                        attempts = 0,
                        next_attempt_at = ?,
                        last_error = NULL
                    WHERE id = ?
                    """,
                    (now, delivery_id),
                )
                updated = self._conn.execute(
                    "SELECT * FROM webhook_deliveries WHERE id = ?", (delivery_id,)
                ).fetchone()
                self._conn.execute("COMMIT")
                return _row_to_webhook(updated) if updated is not None else None
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
