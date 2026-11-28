"""Time-based one-time passwords (RFC 6238) for administrators."""

from __future__ import annotations

import hmac
from datetime import UTC, datetime

import pyotp
from cryptography.fernet import Fernet, InvalidToken

from . import audit
from .db import Connection, dict_cursor

STEP_SECONDS = 30
WINDOW = 1  # accept one step either side, to tolerate small clock drift
ISSUER = "EventHub"


class MfaAlreadyEnabledError(Exception):
    """The user has already completed enrolment."""


def new_secret() -> str:
    return pyotp.random_base32()


def encrypt_secret(secret: str, key: str) -> bytes:
    return Fernet(key).encrypt(secret.encode("ascii"))


def decrypt_secret(token: bytes, key: str) -> str | None:
    try:
        return Fernet(key).decrypt(bytes(token)).decode("ascii")
    except (InvalidToken, ValueError):
        return None


def provisioning_uri(secret: str, username: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=ISSUER)


def verify_code(
    encrypted: bytes | None,
    code: str | None,
    last_step: int,
    key: str | None,
    now: datetime,
) -> int | None:
    """Return the matching time step, or None. Steps at or before last_step are replays."""
    if not encrypted or not code or not key:
        return None
    if not (code.isascii() and code.isdigit()):
        return None
    secret = decrypt_secret(encrypted, key)
    if secret is None:
        return None
    totp = pyotp.TOTP(secret, interval=STEP_SECONDS)
    current = int(now.replace(tzinfo=UTC).timestamp()) // STEP_SECONDS
    for step in range(current - WINDOW, current + WINDOW + 1):
        if step > last_step and hmac.compare_digest(totp.at(step * STEP_SECONDS), code):
            return step
    return None


def begin_enrolment(conn: Connection, user_id: int, username: str, key: str) -> tuple[str, str]:
    """Create (or replace an unconfirmed) secret. Returns the secret and an otpauth URI."""
    with dict_cursor(conn) as cur:
        cur.execute("SELECT enabled FROM user_mfa WHERE user_id = %s FOR UPDATE", (int(user_id),))
        row = cur.fetchone()
        if row is not None and row["enabled"]:
            raise MfaAlreadyEnabledError
        secret = new_secret()
        cur.execute(
            "INSERT INTO user_mfa (user_id, secret_encrypted, enabled) VALUES (%s, %s, 0) AS new "
            "ON DUPLICATE KEY UPDATE secret_encrypted = new.secret_encrypted, "
            "enabled = 0, last_used_step = 0",
            (int(user_id), encrypt_secret(secret, key)),
        )
    audit.record(conn, "mfa.enrol_started", actor_id=user_id, target=f"user:{int(user_id)}")
    return secret, provisioning_uri(secret, username)


def confirm_enrolment(conn: Connection, user_id: int, code: str, key: str, now: datetime) -> bool:
    """Enable MFA when the user proves they can generate a valid code."""
    with dict_cursor(conn) as cur:
        cur.execute(
            "SELECT secret_encrypted, enabled FROM user_mfa WHERE user_id = %s FOR UPDATE",
            (int(user_id),),
        )
        row = cur.fetchone()
        if row is None or row["enabled"]:
            return False
        step = verify_code(row["secret_encrypted"], code, 0, key, now)
        if step is None:
            return False
        cur.execute(
            "UPDATE user_mfa SET enabled = 1, last_used_step = %s WHERE user_id = %s",
            (step, int(user_id)),
        )
    audit.record(conn, "mfa.enabled", actor_id=user_id, target=f"user:{int(user_id)}")
    return True
