import pytest
from cryptography.fernet import Fernet

from eventhub.config import AppConfig, ConfigError

ALL_KEYS = (
    "APP_ENV",
    "ENABLE_DOCS",
    "SESSION_TTL_MINUTES",
    "SESSION_IDLE_MINUTES",
    "DB_HOST",
    "DB_PORT",
    "DB_USER",
    "DB_PASSWORD",
    "DB_ADMIN_USER",
    "DB_ADMIN_PASSWORD",
    "DB_NAME",
    "DB_POOL_SIZE",
    "DB_SSL_VERIFY",
    "DB_SSL_CA",
    "EVENT_RETENTION_MONTHS",
    "MFA_ENCRYPTION_KEY",
    "BREACH_CHECK",
)
BASE = {
    "DB_HOST": "db.example.internal",
    "DB_USER": "app",
    "DB_PASSWORD": "s3cret-value",
    "DB_NAME": "eventhub",
    "DB_SSL_CA": "/etc/ssl/ca.pem",
    "MFA_ENCRYPTION_KEY": Fernet.generate_key().decode(),
}


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for key in ALL_KEYS:
        monkeypatch.delenv(key, raising=False)


def set_env(monkeypatch, **extra):
    for key, value in {**BASE, **extra}.items():
        monkeypatch.setenv(key, value)


def test_defaults_to_production_with_tls(monkeypatch):
    set_env(monkeypatch)
    config = AppConfig.from_env()
    assert config.environment == "production"
    assert config.db.ssl_verify is True
    assert config.enable_docs is False


def test_tls_ca_required_when_tls_enabled(monkeypatch):
    set_env(monkeypatch)
    monkeypatch.delenv("DB_SSL_CA")
    with pytest.raises(ConfigError):
        AppConfig.from_env()


def test_certificate_verification_can_only_be_relaxed_in_development(monkeypatch):
    set_env(monkeypatch, DB_SSL_VERIFY="false")
    with pytest.raises(ConfigError):
        AppConfig.from_env()
    set_env(monkeypatch, DB_SSL_VERIFY="false", APP_ENV="development")
    monkeypatch.delenv("DB_SSL_CA")
    config = AppConfig.from_env()
    assert config.db.ssl_verify is False
    assert config.db.ssl_ca is None


def test_docs_can_only_be_enabled_in_development(monkeypatch):
    set_env(monkeypatch, ENABLE_DOCS="true")
    with pytest.raises(ConfigError):
        AppConfig.from_env()


def test_unknown_environment_is_rejected(monkeypatch):
    set_env(monkeypatch, APP_ENV="staging")
    with pytest.raises(ConfigError):
        AppConfig.from_env()


@pytest.mark.parametrize("value", ["0", "33", "abc"])
def test_pool_size_is_bounded(monkeypatch, value):
    set_env(monkeypatch, DB_POOL_SIZE=value)
    with pytest.raises(ConfigError):
        AppConfig.from_env()


def test_missing_variable_is_reported(monkeypatch):
    set_env(monkeypatch)
    monkeypatch.delenv("DB_PASSWORD")
    with pytest.raises(ConfigError, match="DB_PASSWORD"):
        AppConfig.from_env()


def test_password_not_in_repr(monkeypatch):
    set_env(monkeypatch)
    assert "s3cret-value" not in repr(AppConfig.from_env())


def test_retention_defaults_to_twelve_months(monkeypatch):
    set_env(monkeypatch)
    assert AppConfig.from_env().retention_months == 12


@pytest.mark.parametrize("value", ["0", "2", "121", "abc"])
def test_retention_has_a_safe_minimum(monkeypatch, value):
    set_env(monkeypatch, EVENT_RETENTION_MONTHS=value)
    with pytest.raises(ConfigError):
        AppConfig.from_env()


def test_admin_database_account_is_optional(monkeypatch):
    set_env(monkeypatch)
    assert AppConfig.from_env().admin_db is None


def test_admin_database_account_is_loaded_and_hidden_from_repr(monkeypatch):
    set_env(monkeypatch, DB_ADMIN_USER="migrator", DB_ADMIN_PASSWORD="adm1n-secret-value")
    config = AppConfig.from_env()
    assert config.admin_db is not None and config.admin_db.user == "migrator"
    assert "adm1n-secret-value" not in repr(config)


def test_admin_account_must_differ_from_runtime_account(monkeypatch):
    set_env(monkeypatch, DB_ADMIN_USER="app", DB_ADMIN_PASSWORD="another-secret-value")
    with pytest.raises(ConfigError, match="DB_ADMIN_USER"):
        AppConfig.from_env()


def test_admin_password_is_required_with_admin_user(monkeypatch):
    set_env(monkeypatch, DB_ADMIN_USER="migrator")
    with pytest.raises(ConfigError, match="DB_ADMIN_PASSWORD"):
        AppConfig.from_env()


def test_idle_timeout_cannot_exceed_session_lifetime(monkeypatch):
    set_env(monkeypatch, SESSION_TTL_MINUTES="30", SESSION_IDLE_MINUTES="45")
    with pytest.raises(ConfigError, match="SESSION_IDLE_MINUTES"):
        AppConfig.from_env()


@pytest.mark.parametrize("value", ["4", "481", "abc"])
def test_idle_timeout_is_bounded(monkeypatch, value):
    set_env(monkeypatch, SESSION_IDLE_MINUTES=value)
    with pytest.raises(ConfigError):
        AppConfig.from_env()


def test_mfa_key_is_required(monkeypatch):
    set_env(monkeypatch)
    monkeypatch.delenv("MFA_ENCRYPTION_KEY")
    with pytest.raises(ConfigError, match="MFA_ENCRYPTION_KEY"):
        AppConfig.from_env()


def test_mfa_key_must_be_valid_and_is_never_echoed(monkeypatch):
    set_env(monkeypatch, MFA_ENCRYPTION_KEY="not-a-real-key")
    with pytest.raises(ConfigError) as excinfo:
        AppConfig.from_env()
    assert "not-a-real-key" not in str(excinfo.value)


def test_mfa_key_not_in_repr(monkeypatch):
    set_env(monkeypatch)
    assert BASE["MFA_ENCRYPTION_KEY"] not in repr(AppConfig.from_env())


def test_breach_check_is_on_by_default(monkeypatch):
    set_env(monkeypatch)
    assert AppConfig.from_env().breach_check is True


def test_breach_check_can_only_be_disabled_in_development(monkeypatch):
    set_env(monkeypatch, BREACH_CHECK="false")
    with pytest.raises(ConfigError):
        AppConfig.from_env()
    set_env(monkeypatch, BREACH_CHECK="false", APP_ENV="development")
    assert AppConfig.from_env().breach_check is False
