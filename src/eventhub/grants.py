"""Least-privilege grants for the runtime database account (ISO 27001 A.8.2 and A.8.3).

The runtime account may read, insert and update, and nothing else. It has no DELETE anywhere,
and on audit_log it has SELECT and INSERT only, so the audit trail is append-only for the
application. DDL, deletion and purging use the migration account.
"""

from __future__ import annotations

import re

from mysql.connector import errors

from . import audit
from .db import Connection

NO_SUCH_ACCOUNT = 1410  # ER_CANT_CREATE_USER_WITH_GRANT: GRANT never creates accounts here

_USER = re.compile(r"[A-Za-z0-9_]{1,32}")
_HOST = re.compile(r"%|[A-Za-z0-9_.-]{1,60}")

RUNTIME_PRIVILEGES: tuple[tuple[str, str], ...] = (
    ("SELECT, INSERT, UPDATE", "users"),
    ("SELECT, INSERT, UPDATE", "sessions"),
    ("SELECT, INSERT, UPDATE", "events"),
    ("SELECT, INSERT, UPDATE", "user_mfa"),
    ("SELECT, INSERT", "audit_log"),
    ("SELECT, UPDATE", "audit_chain"),
)


class GrantError(RuntimeError):
    """Raised when the runtime account cannot be provisioned."""


def grant_statements() -> list[str]:
    """Built from the constants above only. Account names are bound as parameters."""
    return [f"GRANT {privileges} ON {table} TO %s@%s" for privileges, table in RUNTIME_PRIVILEGES]


def provision_runtime(conn: Connection, runtime_user: str, runtime_host: str = "%") -> list[str]:
    """Grant the runtime account its table rights. Safe to run repeatedly."""
    if not _USER.fullmatch(runtime_user):
        raise GrantError("The runtime account name may use letters, digits and underscores only")
    if not _HOST.fullmatch(runtime_host):
        raise GrantError("The runtime account host is not valid")
    try:
        with conn.cursor() as cur:
            for statement in grant_statements():
                cur.execute(statement, (runtime_user, runtime_host))
    except errors.Error as exc:
        if exc.errno == NO_SUCH_ACCOUNT:
            raise GrantError(
                "The runtime account does not exist. Recreate the database volume so the "
                "initialisation script creates it"
            ) from None
        raise
    audit.record(conn, "grants.provision", target=f"account:{runtime_user}")
    return [f"{privileges} on {table}" for privileges, table in RUNTIME_PRIVILEGES]
