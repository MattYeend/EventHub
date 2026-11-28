"""Command line entry point: migrations, maintenance and account administration."""

from __future__ import annotations

import argparse
import getpass
import sys
from collections.abc import Callable
from datetime import timedelta

from dotenv import load_dotenv
from mysql.connector import errorcode, errors

from . import audit, breach
from .accounts import (
    DuplicateUserError,
    InvalidUsernameError,
    Role,
    UserNotFoundError,
    create_user,
    find_user_id,
    purge_sessions,
    reset_mfa,
    set_password,
)
from .config import AppConfig, ConfigError, DbConfig
from .db import get_connection, init_pool
from .grants import GrantError, provision_runtime
from .migrate import MigrationError, apply_migrations
from .partitions import PartitionError, maintain
from .security import PasswordPolicyError, utcnow

# These need DDL, DELETE or privilege changes, so they run as the migration account.
ADMIN_COMMANDS = frozenset(
    {"migrate", "partitions", "provision-runtime", "purge-sessions", "reset-password", "reset-mfa"}
)

Handler = Callable[[argparse.Namespace, AppConfig], int]


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="eventhub")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("migrate", help="Apply pending database migrations")

    admin = sub.add_parser("create-admin", help="Create an administrator account")
    admin.add_argument("--username", required=True)

    parts = sub.add_parser(
        "partitions", help="Create upcoming event partitions and drop expired ones"
    )
    parts.add_argument("--create-ahead", type=int, default=3)
    parts.add_argument("--retain-months", type=int, default=None)
    parts.add_argument("--dry-run", action="store_true", help="Print statements, run nothing")

    runtime = sub.add_parser(
        "provision-runtime", help="Grant the runtime account its least-privilege table rights"
    )
    runtime.add_argument("--runtime-host", default="%")

    purge = sub.add_parser("purge-sessions", help="Delete expired, revoked and idle sessions")
    purge.add_argument("--keep-days", type=int, default=7)

    sub.add_parser("verify-audit", help="Verify the audit log hash chain")

    reset = sub.add_parser("reset-password", help="Set a temporary password for a user")
    reset.add_argument("--username", required=True)

    reset_second_factor = sub.add_parser("reset-mfa", help="Remove a user's MFA enrolment")
    reset_second_factor.add_argument("--username", required=True)
    return parser


def _database_for(command: str, config: AppConfig) -> DbConfig:
    if command not in ADMIN_COMMANDS:
        return config.db
    if config.admin_db is None:
        raise ConfigError("DB_ADMIN_USER and DB_ADMIN_PASSWORD are required for this command")
    return config.admin_db


def _prompt_password() -> str | None:
    """Read a password twice from the terminal only, never from arguments or the environment."""
    password = getpass.getpass("Password: ")
    if password != getpass.getpass("Confirm password: "):
        print("Passwords do not match", file=sys.stderr)
        return None
    return password


def _migrate(args: argparse.Namespace, config: AppConfig) -> int:
    try:
        with get_connection() as conn:
            applied = apply_migrations(conn)
    except MigrationError as exc:
        print(f"Migration failed: {exc}", file=sys.stderr)
        return 1
    print("Applied: " + ", ".join(applied) if applied else "Database is up to date")
    return 0


def _create_admin(args: argparse.Namespace, config: AppConfig) -> int:
    password = _prompt_password()
    if password is None:
        return 1
    try:
        breach.ensure_not_breached(password, enabled=config.breach_check)
        with get_connection() as conn:
            user = create_user(
                conn, args.username, password, Role.ADMIN, must_change_password=False
            )
    except (InvalidUsernameError, PasswordPolicyError, DuplicateUserError) as exc:
        print(f"Could not create administrator: {exc}", file=sys.stderr, flush=True)
        return 1
    except errors.ProgrammingError as exc:
        if exc.errno != errorcode.ER_NO_SUCH_TABLE:
            raise
        print("Database is not ready. Run 'eventhub migrate' first", file=sys.stderr)
        return 1
    print(f"Created administrator '{user.username}' (id {user.id})")
    print("Sign in, then enrol multi-factor authentication before using administrator features")
    return 0


def _partitions(args: argparse.Namespace, config: AppConfig) -> int:
    retain = config.retention_months if args.retain_months is None else args.retain_months
    try:
        with get_connection() as conn:
            statements = maintain(
                conn,
                today=utcnow().date(),
                create_ahead=args.create_ahead,
                retain_months=retain,
                dry_run=args.dry_run,
            )
    except PartitionError as exc:
        print(f"Partition maintenance failed: {exc}", file=sys.stderr)
        return 1
    prefix = "Would run" if args.dry_run else "Ran"
    for statement in statements:
        print(f"{prefix}: {statement}")
    if not statements:
        print("Partitions are up to date")
    return 0


def _provision_runtime(args: argparse.Namespace, config: AppConfig) -> int:
    try:
        with get_connection() as conn:
            applied = provision_runtime(conn, config.db.user, args.runtime_host)
    except GrantError as exc:
        print(f"Could not provision the runtime account: {exc}", file=sys.stderr)
        return 1
    print(f"Granted to '{config.db.user}':")
    for line in applied:
        print(f"  {line}")
    return 0


def _purge_sessions(args: argparse.Namespace, config: AppConfig) -> int:
    if not 1 <= args.keep_days <= 365:
        print("--keep-days must be between 1 and 365", file=sys.stderr)
        return 2
    with get_connection() as conn:
        removed = purge_sessions(conn, utcnow(), timedelta(days=args.keep_days))
    print(f"Removed {removed} sessions")
    return 0


def _verify_audit(args: argparse.Namespace, config: AppConfig) -> int:
    with get_connection() as conn:
        report = audit.verify_chain(conn)
    if report.ok:
        print(f"Audit chain verified: {report.checked} hashed rows")
        return 0
    where = "" if report.first_bad_id is None else f" at row {report.first_bad_id}"
    print(f"Audit chain FAILED{where}: {report.reason}", file=sys.stderr)
    return 1


def _reset_password(args: argparse.Namespace, config: AppConfig) -> int:
    password = _prompt_password()
    if password is None:
        return 1
    try:
        breach.ensure_not_breached(password, enabled=config.breach_check)
        with get_connection() as conn:
            user_id = find_user_id(conn, args.username)
            if user_id is None:
                print("No such user", file=sys.stderr)
                return 1
            set_password(
                conn,
                user_id,
                password,
                must_change=True,
                actor_id=None,
                action="user.password_reset_cli",
            )
    except (InvalidUsernameError, PasswordPolicyError, UserNotFoundError) as exc:
        print(f"Could not reset the password: {exc}", file=sys.stderr, flush=True)
        return 1
    print("Password reset. The user must change it at the next sign-in")
    return 0


def _reset_mfa(args: argparse.Namespace, config: AppConfig) -> int:
    try:
        with get_connection() as conn:
            user_id = find_user_id(conn, args.username)
            if user_id is None:
                print("No such user", file=sys.stderr)
                return 1
            removed = reset_mfa(conn, user_id)
    except InvalidUsernameError as exc:
        print(f"Could not reset MFA: {exc}", file=sys.stderr)
        return 1
    print("MFA enrolment removed" if removed else "The user had no MFA enrolment")
    print("All of the user's sessions were revoked")
    return 0


_HANDLERS: dict[str, Handler] = {
    "migrate": _migrate,
    "create-admin": _create_admin,
    "partitions": _partitions,
    "provision-runtime": _provision_runtime,
    "purge-sessions": _purge_sessions,
    "verify-audit": _verify_audit,
    "reset-password": _reset_password,
    "reset-mfa": _reset_mfa,
}


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    load_dotenv()  # does not override variables that are already set
    try:
        config = AppConfig.from_env()
        database = _database_for(args.command, config)
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2
    init_pool(database)
    return _HANDLERS[args.command](args, config)


if __name__ == "__main__":
    raise SystemExit(main())
