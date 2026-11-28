import re

import pytest
from mysql.connector import errors

from eventhub import grants
from eventhub.migrate import load_migrations


class GrantCursor:
    def __init__(self, error=None):
        self.error = error
        self.executed = []
        self._row = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=None):
        self.executed.append((sql, params))
        if self.error is not None and sql.startswith("GRANT"):
            raise self.error
        self._row = {"head": bytes(32)} if "FROM audit_chain" in sql else None

    def fetchone(self):
        return self._row


class GrantConn:
    def __init__(self, error=None):
        self.cur = GrantCursor(error)

    def cursor(self, **kwargs):
        return self.cur


def test_runtime_account_never_gets_delete_drop_alter_or_all():
    for privileges, _ in grants.RUNTIME_PRIVILEGES:
        for forbidden in ("DELETE", "DROP", "ALTER", "ALL", "CREATE", "GRANT"):
            assert forbidden not in privileges


def test_audit_log_is_append_only_for_the_runtime_account():
    assert dict((t, p) for p, t in grants.RUNTIME_PRIVILEGES)["audit_log"] == "SELECT, INSERT"


def test_every_migrated_table_has_an_explicit_decision():
    sql = " ".join(s for m in load_migrations() for s in m.statements)
    created = set(re.findall(r"CREATE TABLE (\w+)", sql))
    assert created == {table for _, table in grants.RUNTIME_PRIVILEGES}


def test_account_names_are_bound_as_parameters():
    conn = GrantConn()
    grants.provision_runtime(conn, "eventhub_app", "%")
    granted = [(s, p) for s, p in conn.cur.executed if s.startswith("GRANT")]
    assert len(granted) == len(grants.RUNTIME_PRIVILEGES)
    assert all(s.endswith("TO %s@%s") and p == ("eventhub_app", "%") for s, p in granted)


def test_provisioning_is_audited():
    conn = GrantConn()
    grants.provision_runtime(conn, "eventhub_app")
    assert any(s.startswith("INSERT INTO audit_log") for s, _ in conn.cur.executed)


@pytest.mark.parametrize("name", ["", "bad name", "x;DROP", "a" * 33, "o'brien"])
def test_unsafe_account_names_are_rejected(name):
    with pytest.raises(grants.GrantError):
        grants.provision_runtime(GrantConn(), name)


def test_unsafe_hosts_are_rejected():
    with pytest.raises(grants.GrantError):
        grants.provision_runtime(GrantConn(), "eventhub_app", "host'; --")


def test_missing_account_gives_a_clear_error():
    error = errors.DatabaseError(msg="no such account", errno=grants.NO_SUCH_ACCOUNT)
    with pytest.raises(grants.GrantError, match="does not exist"):
        grants.provision_runtime(GrantConn(error), "eventhub_app")
