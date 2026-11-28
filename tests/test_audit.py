from eventhub import audit


class ChainCursor:
    def __init__(self, db):
        self.db = db
        self._rows = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=None):
        if sql.startswith("SELECT head"):
            self._rows = [{"head": self.db.head}]
        elif sql.startswith("INSERT INTO audit_log"):
            keys = (
                "occurred_at",
                "actor_user_id",
                "action",
                "target",
                "detail",
                "client_ip",
                "prev_hash",
                "row_hash",
            )
            row = dict(zip(keys, params, strict=True))
            row["id"] = len(self.db.rows) + 1
            self.db.rows.append(row)
        elif sql.startswith("UPDATE audit_chain"):
            self.db.head = params[0]
        elif sql.startswith("SELECT id, occurred_at"):
            last_id, limit = params
            self._rows = [r for r in self.db.rows if r["id"] > last_id][:limit]
        else:
            raise AssertionError(f"Unexpected SQL: {sql}")

    def fetchone(self):
        return self._rows[0] if self._rows else None

    def fetchall(self):
        return self._rows


class ChainConn:
    def __init__(self):
        self.rows = []
        self.head = audit.GENESIS

    def cursor(self, **kwargs):
        return ChainCursor(self)


def filled(count=3):
    conn = ChainConn()
    for number in range(count):
        audit.record(conn, "user.update", actor_id=1, target=f"user:{number}", detail="ok")
    return conn


def test_untouched_chain_verifies():
    report = audit.verify_chain(filled())
    assert report.ok and report.checked == 3


def test_empty_chain_verifies():
    assert audit.verify_chain(ChainConn()).ok


def test_rows_link_to_each_other():
    conn = filled(2)
    assert conn.rows[0]["prev_hash"] == audit.GENESIS
    assert conn.rows[1]["prev_hash"] == conn.rows[0]["row_hash"]
    assert conn.head == conn.rows[1]["row_hash"]


def test_altered_row_is_detected():
    conn = filled()
    conn.rows[1]["detail"] = "changed"
    report = audit.verify_chain(conn)
    assert not report.ok and report.first_bad_id == 2


def test_deleted_middle_row_is_detected():
    conn = filled()
    del conn.rows[1]
    assert not audit.verify_chain(conn).ok


def test_deleted_last_row_is_detected_through_the_head():
    conn = filled()
    conn.rows.pop()
    report = audit.verify_chain(conn)
    assert not report.ok and report.first_bad_id is None


def test_unhashed_row_after_the_chain_began_is_detected():
    conn = filled(2)
    conn.rows.append({**conn.rows[0], "id": 3, "prev_hash": None, "row_hash": None})
    assert not audit.verify_chain(conn).ok


def test_legacy_rows_before_the_chain_are_skipped():
    conn = ChainConn()
    conn.rows.append(
        {
            "id": 1,
            "occurred_at": None,
            "actor_user_id": None,
            "action": "legacy",
            "target": None,
            "detail": None,
            "client_ip": None,
            "prev_hash": None,
            "row_hash": None,
        }
    )
    audit.record(conn, "user.create", actor_id=1)
    report = audit.verify_chain(conn)
    assert report.ok and report.checked == 1


def test_control_characters_are_stripped_before_hashing():
    conn = ChainConn()
    audit.record(conn, "x", detail="line one\nFAKE line two")
    assert "\n" not in conn.rows[0]["detail"]
    assert audit.verify_chain(conn).ok


def test_missing_chain_head_is_an_error():
    class Empty(ChainConn):
        def cursor(self, **kwargs):
            cursor = ChainCursor(self)
            cursor.fetchone = lambda: None
            return cursor

    try:
        audit.record(Empty(), "x")
    except RuntimeError as exc:
        assert "migrate" in str(exc)
    else:
        raise AssertionError("record() should fail without a chain head")
