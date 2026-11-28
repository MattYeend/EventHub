from datetime import datetime, timedelta

from eventhub import accounts

NOW = datetime(2026, 11, 28, 12, 0, 0)


def session_row(**overrides):
    row = {
        "session_id": 9,
        "last_seen_at": NOW - timedelta(seconds=10),
        "id": 7,
        "username": "alice",
        "role": "reporter",
        "is_active": 1,
        "must_change_password": 0,
        "mfa_enabled": 0,
    }
    row.update(overrides)
    return row


class SessionCursor:
    def __init__(self, row, rowcounts=()):
        self.row = row
        self.rowcounts = list(rowcounts)
        self.executed = []
        self.rowcount = 0
        self._row = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=None):
        self.executed.append((sql, params))
        self._row = None
        if "FROM audit_chain" in sql:
            self._row = {"head": bytes(32)}
        elif sql.startswith("SELECT s.id"):
            self._row = self.row
        elif sql.startswith("DELETE FROM sessions"):
            self.rowcount = self.rowcounts.pop(0)

    def fetchone(self):
        return self._row


class SessionConn:
    def __init__(self, row=None, rowcounts=()):
        self.cur = SessionCursor(row, rowcounts)
        self.commits = 0

    def cursor(self, **kwargs):
        return self.cur

    def commit(self):
        self.commits += 1


def updates(conn):
    return [p for sql, p in conn.cur.executed if sql.startswith("UPDATE sessions")]


def test_unknown_session_resolves_to_none():
    assert accounts.resolve_session(SessionConn(None), "tok", NOW) is None


def test_recently_used_session_is_not_rewritten():
    conn = SessionConn(session_row())
    user = accounts.resolve_session(conn, "tok", NOW, timedelta(minutes=30))
    assert user is not None and user.username == "alice"
    assert updates(conn) == []


def test_stale_session_has_its_last_seen_time_refreshed():
    conn = SessionConn(session_row(last_seen_at=NOW - timedelta(minutes=5)))
    assert accounts.resolve_session(conn, "tok", NOW, timedelta(minutes=30)) is not None
    assert updates(conn) == [(NOW, 9)]


def test_idle_cutoff_is_passed_to_the_query():
    conn = SessionConn(None)
    accounts.resolve_session(conn, "tok", NOW, timedelta(minutes=30))
    assert conn.cur.executed[0][1][2] == NOW - timedelta(minutes=30)


def test_without_an_idle_limit_the_cutoff_is_the_epoch():
    conn = SessionConn(None)
    accounts.resolve_session(conn, "tok", NOW)
    assert conn.cur.executed[0][1][2] == datetime(1970, 1, 1)


def test_mfa_flag_is_read_from_the_session_row():
    conn = SessionConn(session_row(mfa_enabled=0, role="admin"))
    user = accounts.resolve_session(conn, "tok", NOW)
    assert user is not None and user.mfa_enabled is False


def test_purge_deletes_in_batches_and_audits_the_total():
    conn = SessionConn(rowcounts=[accounts.PURGE_BATCH, 12])
    assert accounts.purge_sessions(conn, NOW) == accounts.PURGE_BATCH + 12
    assert conn.commits == 2
    inserts = [p for sql, p in conn.cur.executed if sql.startswith("INSERT INTO audit_log")]
    assert "removed=1012" in inserts[0]


def test_purge_keeps_recent_sessions():
    conn = SessionConn(rowcounts=[0])
    accounts.purge_sessions(conn, NOW, timedelta(days=7))
    assert conn.cur.executed[0][1][0] == NOW - timedelta(days=7)
