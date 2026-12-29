import pytest
from pydantic import ValidationError

from sentinel.config import Settings


def test_environment_defaults_to_production() -> None:
    assert Settings().environment == "production"


def test_environment_is_read_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTINEL_ENVIRONMENT", "development")

    assert Settings().environment == "development"


def test_unknown_environment_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTINEL_ENVIRONMENT", "staging")

    with pytest.raises(ValidationError):
        Settings()
