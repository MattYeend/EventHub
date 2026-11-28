"""Append-only, hash-chained audit trail (ISO 27001 A.8.15).

Each row stores the SHA-256 of the previous row's hash plus its own fields, so changing,
removing or inserting a row breaks every hash after it. The head of the chain lives in
audit_chain and is locked while a row is written, so concurrent writers cannot fork it.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime

from .db import Connection, dict_cursor
from .sanitise import clip
from .security import utcnow

ACTION_MAX = 64
TARGET_MAX = 128
DETAIL_MAX = 500
IP_MAX = 45

GENESIS = bytes(32)
_SEPARATOR = "\x1f"  # a control character, which clip() removes from every field


def _millis(value: datetime) -> datetime:
    """Truncate to the millisecond precision of the TIMESTAMP(3) column."""
    return value.replace(microsecond=value.microsecond // 1000 * 1000)


def compute_hash(
    prev: bytes,
    occurred_at: datetime,
    actor_id: int | None,
    action: str,
    target: str | None,
    detail: str | None,
    client_ip: str | None,
) -> bytes:
    parts = [
        prev.hex(),
        _millis(occurred_at).isoformat(timespec="milliseconds"),
        "" if actor_id is None else str(int(actor_id)),
        action,
        target or "",
        detail or "",
        client_ip or "",
    ]
    return hashlib.sha256(_SEPARATOR.join(parts).encode("utf-8")).digest()


def record(
    conn: Connection,
    action: str,
    *,
    actor_id: int | None = None,
    target: str | None = None,
    detail: str | None = None,
    client_ip: str | None = None,
) -> None:
    """Write one chained audit row inside the caller's transaction. Free text is sanitised."""
    occurred_at = _millis(utcnow())
    action_text = clip(action, ACTION_MAX) or ""
    target_text = clip(target, TARGET_MAX)
    detail_text = clip(detail, DETAIL_MAX)
    ip_text = clip(client_ip, IP_MAX)
    with dict_cursor(conn) as cur:
        cur.execute("SELECT head FROM audit_chain WHERE id = 1 FOR UPDATE")
        row = cur.fetchone()
        if row is None:
            raise RuntimeError("The audit chain is not initialised. Run 'eventhub migrate'")
        prev = bytes(row["head"])
        digest = compute_hash(
            prev, occurred_at, actor_id, action_text, target_text, detail_text, ip_text
        )
        cur.execute(
            "INSERT INTO audit_log (occurred_at, actor_user_id, action, target, detail, "
            "client_ip, prev_hash, row_hash) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
            (
                occurred_at,
                actor_id,
                action_text,
                target_text,
                detail_text,
                ip_text,
                prev,
                digest,
            ),
        )
        cur.execute("UPDATE audit_chain SET head = %s WHERE id = 1", (digest,))


@dataclass(frozen=True, slots=True)
class ChainReport:
    checked: int
    first_bad_id: int | None
    reason: str | None

    @property
    def ok(self) -> bool:
        return self.reason is None


def verify_chain(conn: Connection, batch: int = 1000) -> ChainReport:
    """Recompute every hash from the start. Rows from before hashing began are skipped."""
    prev = GENESIS
    checked = 0
    started = False
    last_id = 0
    with dict_cursor(conn) as cur:
        while True:
            cur.execute(
                "SELECT id, occurred_at, actor_user_id, action, target, detail, client_ip, "
                "prev_hash, row_hash FROM audit_log WHERE id > %s ORDER BY id LIMIT %s",
                (last_id, batch),
            )
            rows = cur.fetchall()
            if not rows:
                break
            for r in rows:
                last_id = int(r["id"])
                if r["row_hash"] is None:
                    if started:
                        return ChainReport(checked, last_id, "unhashed row after the chain began")
                    continue
                started = True
                if bytes(r["prev_hash"]) != prev:
                    return ChainReport(checked, last_id, "the link to the previous row is broken")
                digest = compute_hash(
                    prev,
                    r["occurred_at"],
                    r["actor_user_id"],
                    str(r["action"]),
                    r["target"],
                    r["detail"],
                    r["client_ip"],
                )
                if bytes(r["row_hash"]) != digest:
                    return ChainReport(checked, last_id, "the row has been altered")
                prev = digest
                checked += 1
        cur.execute("SELECT head FROM audit_chain WHERE id = 1")
        head = cur.fetchone()
    if head is None or bytes(head["head"]) != prev:
        return ChainReport(checked, None, "the chain head does not match the last row")
    return ChainReport(checked, None, None)
