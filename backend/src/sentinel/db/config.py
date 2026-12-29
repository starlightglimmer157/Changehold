"""Database settings and per-identity credentials.

Each process loads only the credentials of the identity it runs as: the backend loads the runtime
role, ``alembic`` loads the migrator role and ``python -m sentinel.db.bootstrap`` loads the
bootstrap superuser (plus the passwords it sets). See docs/decisions/0001-persistence-layer.md.
"""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

# Fixed names, not configuration: migrations grant privileges to these roles by name.
SCHEMA = "sentinel"
APP_ROLE = "sentinel_app"
MIGRATOR_ROLE = "sentinel_migrator"

CONNECT_TIMEOUT_SECONDS = 5

SslMode = Literal["disable", "allow", "prefer", "require", "verify-ca", "verify-full"]


class DatabaseSettings(BaseSettings):
    """Where the Sentinel state database is. Read from ``SENTINEL_DB_*``."""

    # hide_input_in_errors keeps rejected values (which may be secrets) out of error messages.
    model_config = SettingsConfigDict(
        env_prefix="SENTINEL_DB_", frozen=True, hide_input_in_errors=True
    )

    host: str = Field(min_length=1)
    port: int = Field(default=5432, ge=1, le=65535)
    name: str = Field(min_length=1, max_length=63)
    sslmode: SslMode = "prefer"
    pool_max_size: int = Field(default=5, ge=1, le=50)


class Credentials(BaseModel):
    model_config = ConfigDict(frozen=True, hide_input_in_errors=True)

    user: str = Field(min_length=1, max_length=63)
    password: SecretStr = Field(min_length=1)


class _RolePassword(BaseSettings):
    model_config = SettingsConfigDict(frozen=True, hide_input_in_errors=True)

    # Sentinel creates these roles, so it can insist on strong passwords.
    password: SecretStr = Field(min_length=16)


class _AppPassword(_RolePassword):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_DB_APP_")


class _MigratorPassword(_RolePassword):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_DB_MIGRATOR_")


class _BootstrapCredentials(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SENTINEL_DB_BOOTSTRAP_", frozen=True, hide_input_in_errors=True
    )

    user: str = Field(min_length=1, max_length=63)
    password: SecretStr = Field(min_length=1)


def runtime_credentials() -> Credentials:
    return Credentials(user=APP_ROLE, password=_AppPassword().password)


def migrator_credentials() -> Credentials:
    return Credentials(user=MIGRATOR_ROLE, password=_MigratorPassword().password)


def bootstrap_credentials() -> Credentials:
    loaded = _BootstrapCredentials()
    if loaded.user in (APP_ROLE, MIGRATOR_ROLE):
        raise ValueError("The bootstrap user must not be one of the roles it provisions")
    return Credentials(user=loaded.user, password=loaded.password)


def connect_kwargs(
    settings: DatabaseSettings, credentials: Credentials, *, application_name: str
) -> dict[str, Any]:
    """Keyword arguments for ``psycopg.connect``.

    The result holds a plaintext password: never log it.
    """
    return {
        "host": settings.host,
        "port": settings.port,
        "dbname": settings.name,
        "user": credentials.user,
        "password": credentials.password.get_secret_value(),
        "sslmode": settings.sslmode,
        "connect_timeout": CONNECT_TIMEOUT_SECONDS,
        "application_name": application_name,
        "options": "-c TimeZone=UTC",
    }
