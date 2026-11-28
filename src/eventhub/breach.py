"""Breached-password check using the Have I Been Pwned range API (k-anonymity).

Only the first five characters of the password's SHA-1 hash are sent. The full hash and the
password never leave this machine. If the service cannot be reached the check is skipped with
a warning, so an outage cannot block every password change.
"""

from __future__ import annotations

import hashlib
import logging
import urllib.request
from collections.abc import Callable

from .security import MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH, PasswordPolicyError

LOGGER = logging.getLogger(__name__)
RANGE_URL = "https://api.pwnedpasswords.com/range/"
TIMEOUT_SECONDS = 3

Fetcher = Callable[[str], str]


def _fetch_range(prefix: str) -> str:
    request = urllib.request.Request(  # noqa: S310  (fixed https URL, prefix is 5 hex characters)
        RANGE_URL + prefix,
        headers={"User-Agent": "eventhub", "Add-Padding": "true"},
    )
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:  # noqa: S310  # nosec B310
        return str(response.read().decode("utf-8"))


def breach_count(password: str, fetch: Fetcher | None = None) -> int:
    """How many times the password appears in known breaches (0 if never)."""
    digest = hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    for line in (fetch or _fetch_range)(prefix).splitlines():
        candidate, _, count = line.partition(":")
        if candidate.strip() == suffix:
            return int(count.strip() or 0)  # padded entries carry a count of 0
    return 0


def ensure_not_breached(password: str, *, enabled: bool, fetch: Fetcher | None = None) -> None:
    """Raise PasswordPolicyError when the password is known to be breached."""
    if not enabled or not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH:
        return  # the length policy rejects these anyway, so do not make a request for them
    try:
        count = breach_count(password, fetch)
    except (OSError, ValueError):
        LOGGER.warning("Breached-password check unavailable; password accepted without it")
        return
    if count > 0:
        raise PasswordPolicyError(
            "This password has appeared in a known data breach. Choose a different one"
        )
