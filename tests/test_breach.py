import hashlib
import logging
import urllib.error
from dataclasses import replace

import pytest

from eventhub import accounts, breach
from eventhub.accounts import Role
from eventhub.security import PasswordPolicyError
from tests.conftest import make_user

PASSWORD = "a-very-long-passphrase"
AUTH = {"Authorization": "Bearer test-token-value"}
NEW_USER = {"username": "bob.smith", "password": PASSWORD, "role": "reporter"}


def digest_of(password):
    return hashlib.sha1(password.encode(), usedforsecurity=False).hexdigest().upper()


def fake_range(password, count, seen=None):
    digest = digest_of(password)

    def fetch(prefix):
        if seen is not None:
            seen.append(prefix)
        assert prefix == digest[:5]
        return f"{digest[5:]}:{count}\r\n0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n"

    return fetch


def test_breached_password_is_rejected():
    with pytest.raises(PasswordPolicyError):
        breach.ensure_not_breached(PASSWORD, enabled=True, fetch=fake_range(PASSWORD, 42))


def test_unseen_password_is_accepted():
    breach.ensure_not_breached(PASSWORD, enabled=True, fetch=lambda prefix: "ABCDEF:1\r\n")


def test_padding_entries_with_a_zero_count_are_ignored():
    breach.ensure_not_breached(PASSWORD, enabled=True, fetch=fake_range(PASSWORD, 0))


def test_only_a_five_character_prefix_is_sent():
    seen = []
    breach.ensure_not_breached(PASSWORD, enabled=True, fetch=fake_range(PASSWORD, 0, seen))
    assert seen == [digest_of(PASSWORD)[:5]]
    assert len(seen[0]) == 5


def test_disabled_check_makes_no_request():
    def explode(prefix):
        raise AssertionError("no request expected")

    breach.ensure_not_breached(PASSWORD, enabled=False, fetch=explode)


@pytest.mark.parametrize("password", ["short", "x" * 129])
def test_passwords_the_length_policy_rejects_are_not_sent(password):
    def explode(prefix):
        raise AssertionError("no request expected")

    breach.ensure_not_breached(password, enabled=True, fetch=explode)


def test_an_unreachable_service_fails_open_with_a_warning(caplog):
    def down(prefix):
        raise urllib.error.URLError("offline")

    with caplog.at_level(logging.WARNING):
        breach.ensure_not_breached(PASSWORD, enabled=True, fetch=down)
    assert "unavailable" in caplog.text
    assert PASSWORD not in caplog.text


def test_api_rejects_a_breached_password_without_echoing_it(client, app_config, monkeypatch):
    monkeypatch.setattr(accounts, "resolve_session", lambda *a, **k: make_user(Role.ADMIN))
    client.app.state.config = replace(app_config, breach_check=True)
    monkeypatch.setattr(breach, "_fetch_range", fake_range(PASSWORD, 9))
    response = client.post("/users", json=NEW_USER, headers=AUTH)
    assert response.status_code == 422
    assert PASSWORD not in response.text


@pytest.fixture
def breach_enabled(client, app_config, monkeypatch):
    monkeypatch.setattr(accounts, "resolve_session", lambda *a, **k: make_user(Role.ADMIN))
    monkeypatch.setattr(client.app.state, "config", replace(app_config, breach_check=True))
    monkeypatch.setattr(breach, "_fetch_range", fake_range(PASSWORD, 9))


def test_api_rejects_a_breached_password_on_admin_reset(client, breach_enabled):
    response = client.post("/users/2/reset-password", json={"new_password": PASSWORD}, headers=AUTH)
    assert response.status_code == 422
    assert PASSWORD not in response.text
