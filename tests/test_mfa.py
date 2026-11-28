from datetime import UTC, datetime

import pyotp
import pytest
from cryptography.fernet import Fernet

from eventhub import mfa

KEY = Fernet.generate_key().decode()
NOW = datetime(2026, 11, 28, 12, 0, 0)


def code_for(secret, offset=0):
    timestamp = int(NOW.replace(tzinfo=UTC).timestamp()) + offset * mfa.STEP_SECONDS
    return pyotp.TOTP(secret).at(timestamp)


def make_secret():
    secret = mfa.new_secret()
    return secret, mfa.encrypt_secret(secret, KEY)


def test_secret_round_trips_and_is_encrypted():
    secret, token = make_secret()
    assert secret.encode() not in token
    assert mfa.decrypt_secret(token, KEY) == secret


def test_wrong_key_cannot_decrypt():
    _, token = make_secret()
    assert mfa.decrypt_secret(token, Fernet.generate_key().decode()) is None


@pytest.mark.parametrize("offset", [-1, 0, 1])
def test_current_and_adjacent_codes_are_accepted(offset):
    secret, token = make_secret()
    assert mfa.verify_code(token, code_for(secret, offset), 0, KEY, NOW) is not None


@pytest.mark.parametrize("offset", [-3, 3])
def test_codes_outside_the_window_are_rejected(offset):
    secret, token = make_secret()
    assert mfa.verify_code(token, code_for(secret, offset), 0, KEY, NOW) is None


def test_a_used_code_cannot_be_replayed():
    secret, token = make_secret()
    code = code_for(secret)
    step = mfa.verify_code(token, code, 0, KEY, NOW)
    assert step is not None
    assert mfa.verify_code(token, code, step, KEY, NOW) is None


@pytest.mark.parametrize(
    "code", [None, "", "12345", "abcdef", "\u0661\u0662\u0663\u0664\u0665\u0666"]
)
def test_malformed_codes_fail_closed(code):
    _, token = make_secret()
    assert mfa.verify_code(token, code, 0, KEY, NOW) is None


def test_missing_secret_or_key_fails_closed():
    secret, token = make_secret()
    code = code_for(secret)
    assert mfa.verify_code(None, code, 0, KEY, NOW) is None
    assert mfa.verify_code(token, code, 0, None, NOW) is None


def test_provisioning_uri_names_the_issuer():
    uri = mfa.provisioning_uri(mfa.new_secret(), "alice")
    assert uri.startswith("otpauth://totp/")
    assert "issuer=EventHub" in uri


class MfaCursor:
    def __init__(self, mfa_row):
        self.mfa_row = mfa_row
        self.executed = []
        self._row = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=None):
        self.executed.append((sql, params))
        if "FROM audit_chain" in sql:
            self._row = {"head": bytes(32)}
        elif "FROM user_mfa" in sql:
            self._row = self.mfa_row
        else:
            self._row = None

    def fetchone(self):
        return self._row


class MfaConn:
    def __init__(self, mfa_row=None):
        self.cur = MfaCursor(mfa_row)

    def cursor(self, **kwargs):
        return self.cur


def statements(conn, prefix):
    return [p for sql, p in conn.cur.executed if sql.startswith(prefix)]


def test_begin_enrolment_stores_only_the_encrypted_secret():
    conn = MfaConn(None)
    secret, uri = mfa.begin_enrolment(conn, 5, "alice", KEY)
    stored = statements(conn, "INSERT INTO user_mfa")[0][1]
    assert secret.encode() not in stored
    assert mfa.decrypt_secret(stored, KEY) == secret
    assert uri.startswith("otpauth://totp/")


def test_enrolment_is_refused_when_already_enabled():
    with pytest.raises(mfa.MfaAlreadyEnabledError):
        mfa.begin_enrolment(MfaConn({"enabled": 1}), 5, "alice", KEY)


def test_confirm_enables_mfa_with_a_valid_code():
    secret, token = make_secret()
    conn = MfaConn({"secret_encrypted": token, "enabled": 0})
    assert mfa.confirm_enrolment(conn, 5, code_for(secret), KEY, NOW) is True
    assert statements(conn, "UPDATE user_mfa SET enabled = 1")


def test_confirm_rejects_a_wrong_code():
    _, token = make_secret()
    conn = MfaConn({"secret_encrypted": token, "enabled": 0})
    assert mfa.confirm_enrolment(conn, 5, "000000", KEY, NOW) is False
    assert not statements(conn, "UPDATE user_mfa")


def test_confirm_does_nothing_when_not_enrolling_or_already_enabled():
    secret, token = make_secret()
    assert mfa.confirm_enrolment(MfaConn(None), 5, code_for(secret), KEY, NOW) is False
    enabled = MfaConn({"secret_encrypted": token, "enabled": 1})
    assert mfa.confirm_enrolment(enabled, 5, code_for(secret), KEY, NOW) is False
