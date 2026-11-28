import base64
import uuid
from datetime import UTC, datetime, timedelta

import pytest

from eventhub import reporting
from eventhub.reporting import Cursor, StoredEvent, decode_cursor, encode_cursor, list_events

T0 = datetime(2026, 11, 28, 0, 0, 0)
T1 = T0 + timedelta(hours=1)


def b64(text):
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


def an_event(row_id=42):
    return StoredEvent(
        row_id, datetime(2026, 11, 28, 12, 0, 0, 123000, tzinfo=UTC), "web-01", uuid.uuid4(), 4, "x"
    )


def test_cursor_round_trips():
    cursor = decode_cursor(encode_cursor(an_event()))
    assert cursor == Cursor(datetime(2026, 11, 28, 12, 0, 0, 123000), 42)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "!!!",
        "not-a-cursor",
        b64("[]"),
        b64("42"),
        b64('{"t":"x","i":1}'),
        b64('{"t":"2026-11-28T12:00:00.000+00:00","i":1}'),
        b64('{"t":"2026-11-28T12:00:00.000","i":0}'),
        b64('{"t":"2026-11-28T12:00:00.000","i":true}'),
        b64('{"t":"2026-11-28T12:00:00.000","i":"1"}'),
        "\u00e9\u00e9",
    ],
)
def test_malformed_cursors_are_rejected(text):
    with pytest.raises(ValueError):
        decode_cursor(text)


class ReportCursor:
    def __init__(self):
        self.sql = None
        self.params = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=None):
        self.sql, self.params = sql, params

    def fetchall(self):
        return []


class ReportConn:
    def __init__(self):
        self.cur = ReportCursor()

    def cursor(self, **kwargs):
        return self.cur


def test_no_query_uses_offset():
    for sql in (
        reporting._SQL_ALL,
        reporting._SQL_BY_SOURCE,
        reporting._SQL_ALL_AFTER,
        reporting._SQL_BY_SOURCE_AFTER,
    ):
        assert "OFFSET" not in sql


def test_first_page_without_source():
    conn = ReportConn()
    list_events(conn, since=T0, until=T1, limit=10)
    assert conn.cur.sql == reporting._SQL_ALL
    assert conn.cur.params == (T0, T1, 10)


def test_first_page_with_source():
    conn = ReportConn()
    list_events(conn, since=T0, until=T1, source="web-01", limit=10)
    assert conn.cur.sql == reporting._SQL_BY_SOURCE
    assert conn.cur.params == (T0, T1, "web-01", 10)


def test_next_page_continues_strictly_after_the_cursor():
    conn = ReportConn()
    after = Cursor(T0 + timedelta(minutes=30), 7)
    list_events(conn, since=T0, until=T1, limit=10, after=after)
    assert conn.cur.sql == reporting._SQL_ALL_AFTER
    assert conn.cur.params == (T0, T1, after.occurred_at, after.occurred_at, 7, 10)


def test_next_page_with_source():
    conn = ReportConn()
    after = Cursor(T0 + timedelta(minutes=30), 7)
    list_events(conn, since=T0, until=T1, source="web-01", limit=10, after=after)
    assert conn.cur.sql == reporting._SQL_BY_SOURCE_AFTER
    assert conn.cur.params[2] == "web-01"
    assert conn.cur.params[-2:] == (7, 10)


def test_page_size_is_clamped():
    conn = ReportConn()
    list_events(conn, since=T0, until=T1, limit=100000)
    assert conn.cur.params[-1] == reporting.MAX_LIST_LIMIT
    list_events(conn, since=T0, until=T1, limit=0)
    assert conn.cur.params[-1] == 1


def test_window_must_be_ordered_and_bounded():
    with pytest.raises(ValueError):
        list_events(ReportConn(), since=T1, until=T0)
    with pytest.raises(ValueError):
        list_events(ReportConn(), since=T0, until=T0 + timedelta(days=32))
