"""Configuration loaded from environment variables only."""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from cryptography.fernet import Fernet

ENVIRONMENTS = frozenset({"development", "production"})
MIN_RETENTION_MONTHS = 3  # guards against an accidental typo wiping recent data
MAX_RETENTION_MONTHS = 120


class ConfigError(RuntimeError):
    """Raised when required configuration is missing or invalid."""


def _require(key: str) -> str:
    value = os.environ.get(key, "").strip()
    if not value:
        raise ConfigError(f"Missing required environment variable: {key}")
    return value


def _int(key: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.environ.get(key, "").strip() or str(default)
    try:
        value = int(raw)
    except ValueError:
        # "from None" drops the ValueError, whose text would echo the raw value
        raise ConfigError(f"{key} must be an integer") from None
    if not minimum <= value <= maximum:
        raise ConfigError(f"{key} must be between {minimum} and {maximum}")
    return value


def _flag(key: str) -> bool:
    return os.environ.get(key, "").strip().lower() in {"1", "true", "yes"}


def _fernet_key(key: str) -> str:
    value = _require(key)
    try:
        Fernet(value)
    except ValueError:
        raise ConfigError(f"{key} must be a valid Fernet key") from None
    return value


@dataclass(frozen=True, slots=True)
class DbConfig:
    host: str
    port: int
    user: str
    database: str
    ssl_ca: str | None
    ssl_verify: bool
    pool_size: int
    password: str = field(repr=False)  # never printed in repr, logs or tracebacks

    @classmethod
    def from_env(cls, environment: str, *, prefix: str = "DB") -> DbConfig:
        """Build a config from environment variables.

        The prefix selects the credential pair: "DB" reads DB_USER and DB_PASSWORD,
        "DB_ADMIN" reads DB_ADMIN_USER and DB_ADMIN_PASSWORD. Host, port, name,
        pool size and TLS settings are shared by both accounts.
        """
        # TLS is always used. Certificate verification may only be relaxed in development,
        # where the local database presents a self-signed certificate.
        ssl_verify = os.environ.get("DB_SSL_VERIFY", "true").strip().lower() not in {
            "0",
            "false",
            "no",
        }
        if not ssl_verify and environment != "development":
            raise ConfigError("DB_SSL_VERIFY=false is only permitted when APP_ENV=development")
        return cls(
            host=_require("DB_HOST"),
            port=_int("DB_PORT", 3306, 1, 65535),
            user=_require(f"{prefix}_USER"),
            password=_require(f"{prefix}_PASSWORD"),
            database=_require("DB_NAME"),
            ssl_ca=_require("DB_SSL_CA") if ssl_verify else None,
            ssl_verify=ssl_verify,
            pool_size=_int("DB_POOL_SIZE", 10, 1, 32),
        )


@dataclass(frozen=True, slots=True)
class AppConfig:
    environment: str
    session_ttl_minutes: int
    enable_docs: bool
    db: DbConfig
    retention_months: int = 12
    session_idle_minutes: int = 30
    breach_check: bool = True
    admin_db: DbConfig | None = None  # migration account, used by maintenance commands only
    mfa_encryption_key: str = field(default="", repr=False)

    @classmethod
    def from_env(cls) -> AppConfig:
        # Secure by default: anything unset is treated as production.
        environment = os.environ.get("APP_ENV", "production").strip().lower()
        if environment not in ENVIRONMENTS:
            raise ConfigError("APP_ENV must be 'development' or 'production'")
        enable_docs = _flag("ENABLE_DOCS")
        if enable_docs and environment != "development":
            raise ConfigError("ENABLE_DOCS is only permitted when APP_ENV=development")

        breach_check = os.environ.get("BREACH_CHECK", "true").strip().lower() not in {
            "0",
            "false",
            "no",
        }
        if not breach_check and environment != "development":
            raise ConfigError("BREACH_CHECK=false is only permitted when APP_ENV=development")

        ttl = _int("SESSION_TTL_MINUTES", 60, 5, 480)
        idle = _int("SESSION_IDLE_MINUTES", 30, 5, 480)
        if idle > ttl:
            raise ConfigError("SESSION_IDLE_MINUTES must not exceed SESSION_TTL_MINUTES")

        db = DbConfig.from_env(environment)
        admin_db = None
        if os.environ.get("DB_ADMIN_USER", "").strip():
            admin_db = DbConfig.from_env(environment, prefix="DB_ADMIN")
            if admin_db.user == db.user:
                raise ConfigError("DB_ADMIN_USER must differ from DB_USER")

        return cls(
            environment=environment,
            session_ttl_minutes=ttl,
            enable_docs=enable_docs,
            db=db,
            retention_months=_int(
                "EVENT_RETENTION_MONTHS", 12, MIN_RETENTION_MONTHS, MAX_RETENTION_MONTHS
            ),
            session_idle_minutes=idle,
            breach_check=breach_check,
            admin_db=admin_db,
            mfa_encryption_key=_fernet_key("MFA_ENCRYPTION_KEY"),
        )
