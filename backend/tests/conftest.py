import pytest


@pytest.fixture(autouse=True)
def _isolate_settings_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the developer's shell environment from changing test results."""
    monkeypatch.delenv("SENTINEL_ENVIRONMENT", raising=False)
