import secrets

import pytest
from pydantic import SecretStr, ValidationError

from sentinel.db.config import (
    APP_ROLE,
    MIGRATOR_ROLE,
    Credentials,
    DatabaseSettings,
    bootstrap_credentials,
    connect_kwargs,
    migrator_credentials,
    runtime_credentials,
)
from sentinel.db.database import Database


def _settings() -> DatabaseSettings:
    return DatabaseSettings(host="db.invalid", name="sentinel")


def test_host_and_name_are_required() -> None:
    with pytest.raises(ValidationError) as caught:
        DatabaseSettings()
    missing = {error["loc"][0] for error in caught.value.errors()}
    assert missing == {"host", "name"}


def test_settings_are_read_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTINEL_DB_HOST", "127.0.0.1")
    monkeypatch.setenv("SENTINEL_DB_PORT", "5433")
    monkeypatch.setenv("SENTINEL_DB_NAME", "sentinel")

    settings = DatabaseSettings()

    assert (settings.host, settings.port, settings.name) == ("127.0.0.1", 5433, "sentinel")
    assert settings.sslmode == "prefer"


@pytest.mark.parametrize(
    ("variable", "value"),
    [
        ("SENTINEL_DB_PORT", "0"),
        ("SENTINEL_DB_PORT", "70000"),
        ("SENTINEL_DB_SSLMODE", "off"),
        ("SENTINEL_DB_POOL_MAX_SIZE", "0"),
    ],
)
def test_invalid_settings_are_rejected(
    monkeypatch: pytest.MonkeyPatch, variable: str, value: str
) -> None:
    monkeypatch.setenv("SENTINEL_DB_HOST", "127.0.0.1")
    monkeypatch.setenv("SENTINEL_DB_NAME", "sentinel")
    monkeypatch.setenv(variable, value)

    with pytest.raises(ValidationError):
        DatabaseSettings()


def test_role_names_are_fixed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTINEL_DB_APP_PASSWORD", secrets.token_hex(16))
    monkeypatch.setenv("SENTINEL_DB_MIGRATOR_PASSWORD", secrets.token_hex(16))
    monkeypatch.setenv("SENTINEL_DB_APP_USER", "postgres")  # ignored: there is no such setting

    assert runtime_credentials().user == APP_ROLE
    assert migrator_credentials().user == MIGRATOR_ROLE


def test_short_role_password_is_rejected_without_echoing_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    weak = "short-secret-123"[:12]
    monkeypatch.setenv("SENTINEL_DB_APP_PASSWORD", weak)

    with pytest.raises(ValidationError) as caught:
        runtime_credentials()

    assert weak not in str(caught.value)
    assert weak not in repr(caught.value)


def test_missing_role_password_is_rejected() -> None:
    with pytest.raises(ValidationError):
        runtime_credentials()
    with pytest.raises(ValidationError):
        migrator_credentials()


def test_bootstrap_user_cannot_be_a_provisioned_role(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTINEL_DB_BOOTSTRAP_USER", APP_ROLE)
    monkeypatch.setenv("SENTINEL_DB_BOOTSTRAP_PASSWORD", secrets.token_hex(8))

    with pytest.raises(ValueError, match="must not be one of the roles"):
        bootstrap_credentials()


def test_password_is_hidden_from_repr() -> None:
    password = secrets.token_hex(16)
    credentials = Credentials(user=APP_ROLE, password=SecretStr(password))

    assert password not in repr(credentials)
    assert password not in str(credentials)


def test_connect_kwargs_use_utc_and_identify_the_process() -> None:
    password = secrets.token_hex(16)
    kwargs = connect_kwargs(
        _settings(),
        Credentials(user=APP_ROLE, password=SecretStr(password)),
        application_name="sentinel-gate",
    )

    assert kwargs["user"] == APP_ROLE
    assert kwargs["password"] == password
    assert kwargs["options"] == "-c TimeZone=UTC"
    assert kwargs["application_name"] == "sentinel-gate"


def test_creating_a_database_does_not_connect() -> None:
    # The host does not resolve, so any connection attempt here would fail.
    database = Database(
        _settings(), Credentials(user=APP_ROLE, password=SecretStr(secrets.token_hex(16)))
    )

    assert database.closed
