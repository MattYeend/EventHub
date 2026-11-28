from eventhub import accounts, mfa
from eventhub.accounts import Role, User

AUTH = {"Authorization": "Bearer test-token-value"}


def as_user(monkeypatch, user):
    monkeypatch.setattr(accounts, "resolve_session", lambda *a, **k: user)


def admin_without_mfa():
    return User(1, "alice", Role.ADMIN, True, False, mfa_enabled=False)


def test_admin_without_mfa_must_enrol_before_anything_else(client, monkeypatch):
    as_user(monkeypatch, admin_without_mfa())
    response = client.get("/users", headers=AUTH)
    assert response.status_code == 403
    assert response.json() == {"detail": "Multi-factor setup required"}
    assert client.get("/me", headers=AUTH).status_code == 200


def test_admin_with_mfa_is_not_blocked(client, monkeypatch):
    as_user(monkeypatch, User(1, "alice", Role.ADMIN, True, False, mfa_enabled=True))
    monkeypatch.setattr(accounts, "list_users", lambda *a, **k: [])
    assert client.get("/users", headers=AUTH).status_code == 200


def test_non_admins_are_not_forced_to_enrol(client, monkeypatch):
    as_user(monkeypatch, User(2, "bob", Role.REPORTER, True, False, mfa_enabled=False))
    response = client.get("/users", headers=AUTH)
    assert response.json() == {"detail": "Insufficient permissions"}


def test_enrol_returns_the_secret_and_uri(client, monkeypatch):
    as_user(monkeypatch, admin_without_mfa())
    monkeypatch.setattr(mfa, "begin_enrolment", lambda *a, **k: ("SECRET", "otpauth://totp/x"))
    response = client.post("/auth/mfa/enrol", headers=AUTH)
    assert response.status_code == 200
    assert response.json() == {"secret": "SECRET", "otpauth_uri": "otpauth://totp/x"}
    assert response.headers["Cache-Control"] == "no-store"


def test_enrol_twice_is_a_conflict(client, monkeypatch):
    as_user(monkeypatch, admin_without_mfa())

    def already(*args, **kwargs):
        raise mfa.MfaAlreadyEnabledError

    monkeypatch.setattr(mfa, "begin_enrolment", already)
    assert client.post("/auth/mfa/enrol", headers=AUTH).status_code == 409


def test_confirm_accepts_a_valid_code(client, monkeypatch):
    as_user(monkeypatch, admin_without_mfa())
    monkeypatch.setattr(mfa, "confirm_enrolment", lambda *a, **k: True)
    response = client.post("/auth/mfa/confirm", json={"code": "123456"}, headers=AUTH)
    assert response.status_code == 204


def test_confirm_rejects_a_bad_code(client, monkeypatch):
    as_user(monkeypatch, admin_without_mfa())
    monkeypatch.setattr(mfa, "confirm_enrolment", lambda *a, **k: False)
    response = client.post("/auth/mfa/confirm", json={"code": "123456"}, headers=AUTH)
    assert response.status_code == 400


def test_confirm_validates_the_code_format(client, monkeypatch):
    as_user(monkeypatch, admin_without_mfa())
    response = client.post("/auth/mfa/confirm", json={"code": "abc"}, headers=AUTH)
    assert response.status_code == 422


def test_login_accepts_an_optional_code_and_rejects_bad_formats(client, monkeypatch):
    def reject(*args, **kwargs):
        raise accounts.AuthenticationError

    monkeypatch.setattr(accounts, "authenticate", reject)
    body = {"username": "alice", "password": "x", "otp": "123456"}
    assert client.post("/auth/login", json=body).status_code == 401
    assert client.post("/auth/login", json={**body, "otp": "12ab"}).status_code == 422
