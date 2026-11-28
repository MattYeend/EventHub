"""Read-side queries for stored events, using keyset pagination."""

from __future__ import annotations

import base64
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from .db import Connection, dict_cursor

MAX_LIST_LIMIT = 200
MAX_WINDOW = timedelta(days=31)

# Four fixed strings, no concatenation. Keyset paging avoids the cost and the drift of OFFSET:
# each page starts strictly after the last row of the previous one.
_SQL_ALL = (
    "SELECT id, occurred_at, source, event_id, severity, message FROM events "
    "WHERE occurred_at >= %s AND occurred_at < %s "
    "ORDER BY occurred_at DESC, id DESC LIMIT %s"
)
_SQL_BY_SOURCE = (
    "SELECT id, occurred_at, source, event_id, severity, message FROM events "
    "WHERE occurred_at >= %s AND occurred_at < %s AND source = %s "
    "ORDER BY occurred_at DESC, id DESC LIMIT %s"
)
_SQL_ALL_AFTER = (
    "SELECT id, occurred_at, source, event_id, severity, message FROM events "
    "WHERE occurred_at >= %s AND occurred_at < %s "
    "AND (occurred_at < %s OR (occurred_at = %s AND id < %s)) "
    "ORDER BY occurred_at DESC, id DESC LIMIT %s"
)
_SQL_BY_SOURCE_AFTER = (
    "SELECT id, occurred_at, source, event_id, severity, message FROM events "
    "WHERE occurred_at >= %s AND occurred_at < %s AND source = %s "
    "AND (occurred_at < %s OR (occurred_at = %s AND id < %s)) "
    "ORDER BY occurred_at DESC, id DESC LIMIT %s"
)


@dataclass(frozen=True, slots=True)
class StoredEvent:
    id: int
    occurred_at: datetime  # timezone-aware, UTC
    source: str
    event_id: uuid.UUID
    severity: int
    message: str


@dataclass(frozen=True, slots=True)
class Cursor:
    occurred_at: datetime  # naive UTC, millisecond precision
    id: int


def encode_cursor(event: StoredEvent) -> str:
    naive = event.occurred_at.astimezone(UTC).replace(tzinfo=None)
    raw = json.dumps(
        {"t": naive.isoformat(timespec="milliseconds"), "i": event.id}, separators=(",", ":")
    )
    return base64.urlsafe_b64encode(raw.encode("utf-8")).decode("ascii").rstrip("=")


def decode_cursor(text: str) -> Cursor:
    try:
        padded = text + "=" * (-len(text) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
        when = datetime.fromisoformat(data["t"])
        row_id = data["i"]
    except (ValueError, KeyError, TypeError):
        raise ValueError("Invalid cursor") from None
    if (
        when.tzinfo is not None
        or not isinstance(row_id, int)
        or isinstance(row_id, bool)
        or row_id < 1
    ):
        raise ValueError("Invalid cursor")
    return Cursor(when, row_id)


def list_events(
    conn: Connection,
    *,
    since: datetime,
    until: datetime,
    source: str | None = None,
    limit: int = 50,
    after: Cursor | None = None,
) -> list[StoredEvent]:
    """List events in a bounded UTC window (naive datetimes), newest first.

    A mandatory, bounded time window lets MySQL prune partitions, which is what keeps
    reads fast as the table grows. Pass the cursor of the last row to get the next page.
    """
    if since >= until:
        raise ValueError("since must be earlier than until")
    if until - since > MAX_WINDOW:
        raise ValueError(f"The time window must not exceed {MAX_WINDOW.days} days")
    limit = max(1, min(int(limit), MAX_LIST_LIMIT))

    with dict_cursor(conn) as cur:
        if after is None and source is None:
            cur.execute(_SQL_ALL, (since, until, limit))
        elif after is None:
            cur.execute(_SQL_BY_SOURCE, (since, until, source, limit))
        elif source is None:
            cur.execute(
                _SQL_ALL_AFTER,
                (since, until, after.occurred_at, after.occurred_at, after.id, limit),
            )
        else:
            cur.execute(
                _SQL_BY_SOURCE_AFTER,
                (since, until, source, after.occurred_at, after.occurred_at, after.id, limit),
            )
        rows = cur.fetchall()
    return [
        StoredEvent(
            id=int(r["id"]),
            occurred_at=r["occurred_at"].replace(tzinfo=UTC),
            source=str(r["source"]),
            event_id=uuid.UUID(bytes=bytes(r["event_id"])),
            severity=int(r["severity"]),
            message=str(r["message"]),
        )
        for r in rows
    ]
