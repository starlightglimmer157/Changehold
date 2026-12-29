"""The HTTP authentication contract and the operator CLI."""

import secrets
from datetime import timedelta
from typing import Any
from uuid import UUID

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sentinel import cli
from sentinel.db.database import Database
from sentinel.identity import service
from sentinel.identity.authentication import TokenAuthenticator
from sentinel.identity.http import AuthenticatedAgentDep
from sentinel.identity.schemas import IssueToken, RegisterPrincipal
from sentinel.identity.tokens import generate_token, token_digest
from sentinel.main import create_app
from tests.integration.conftest import SAMPLE_POLICY, Server

pytestmark = pytest.mark.integration


def _probe_app(database: Database) -> FastAPI:
    """A throwaway app with one protected route, to exercise the dependency."""
    app = FastAPI()
    app.state.authenticator = TokenAuthenticator(database)

    @app.get("/whoami")
    def whoami(agent: AuthenticatedAgentDep) -> dict[str, str]:
        return {"principal_id": str(agent.principal_id), "token_id": str(agent.token_id)}

    return app


@pytest.fixture
def issued(database: Database) -> tuple[str, UUID, UUID]:
    principal = service.register_principal(
        database, RegisterPrincipal(name=f"agent-{secrets.token_hex(4)}")
    )
    result = service.issue_token(database, IssueToken(principal_id=principal.id))
    return result.token.get_secret_value(), result.token_id, principal.id


def test_bearer_dependency_accepts_a_valid_token(
    database: Database, issued: tuple[str, UUID, UUID]
) -> None:
    token, token_id, principal_id = issued
    client = TestClient(_probe_app(database))

    response = client.get("/whoami", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 200
    assert response.json() == {"principal_id": str(principal_id), "token_id": str(token_id)}
    assert token not in response.text
    assert token_digest(token).hex() not in response.text


@pytest.mark.parametrize(
    "header",
    [
        None,
        "",
        "Bearer",
        "Basic dXNlcjpwYXNz",
        "Bearer not-a-token",
        "Bearer " + generate_token(),
        "Token {token}",
        "Bearer {token}x",
    ],
)
def test_bearer_dependency_rejects_uniformly(
    database: Database, issued: tuple[str, UUID, UUID], header: str | None
) -> None:
    token = issued[0]
    headers = {} if header is None else {"Authorization": header.format(token=token)}

    response = TestClient(_probe_app(database)).get("/whoami", headers=headers)

    assert response.status_code == 401
    assert response.json() == {"detail": "Not authenticated"}
    assert response.headers["www-authenticate"] == "Bearer"


def test_revoked_token_is_rejected_over_http(
    database: Database, issued: tuple[str, UUID, UUID]
) -> None:
    token, token_id, _ = issued
    client = TestClient(_probe_app(database))
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/whoami", headers=headers).status_code == 200

    service.revoke_token(database, token_id)

    response = client.get("/whoami", headers=headers)
    assert response.status_code == 401
    assert response.json() == {"detail": "Not authenticated"}


def test_backend_exposes_no_identity_routes(
    monkeypatch: pytest.MonkeyPatch, server: Server, migrated_database: str
) -> None:
    for name, value in {
        "SENTINEL_DB_HOST": server.host,
        "SENTINEL_DB_PORT": str(server.port),
        "SENTINEL_DB_NAME": migrated_database,
        "SENTINEL_DB_SSLMODE": "disable",
        "SENTINEL_DB_APP_PASSWORD": server.app.password.get_secret_value(),
        "SENTINEL_ENVIRONMENT": "development",
        "SENTINEL_POLICY_FILE": str(SAMPLE_POLICY),
    }.items():
        monkeypatch.setenv(name, value)
    app = create_app()

    with TestClient(app) as client:
        paths = set(client.get("/openapi.json").json()["paths"])
        assert isinstance(app.state.authenticator, TokenAuthenticator)
        for path in ["/tokens", "/agents", "/admin/agents", "/principals"]:
            assert client.post(path, json={}).status_code in (404, 405)

    assert paths == {"/health"}


# --- CLI --------------------------------------------------------------------------------------


@pytest.fixture
def cli_env(monkeypatch: pytest.MonkeyPatch, server: Server, migrated_database: str) -> None:
    for name, value in {
        "SENTINEL_DB_HOST": server.host,
        "SENTINEL_DB_PORT": str(server.port),
        "SENTINEL_DB_NAME": migrated_database,
        "SENTINEL_DB_SSLMODE": "disable",
        "SENTINEL_DB_APP_PASSWORD": server.app.password.get_secret_value(),
    }.items():
        monkeypatch.setenv(name, value)


def test_cli_lifecycle(
    cli_env: None, capsys: pytest.CaptureFixture[str], database: Database, superuser: Any
) -> None:
    name = f"agent-{secrets.token_hex(4)}"

    assert cli.main(["register-principal", name]) == 0
    assert cli.main(["issue-token", name, "--lifetime-hours", "2"]) == 0
    out, err = capsys.readouterr()
    token = out.strip().splitlines()[-1]
    token_id = UUID(
        next(line.split()[-1] for line in out.splitlines() if line.startswith("token_id"))
    )

    assert "shown once" in err
    assert token not in err
    agent = TokenAuthenticator(database).authenticate(token)
    assert agent.token_id == token_id
    lifetime = superuser.execute(
        "SELECT expires_at - created_at FROM sentinel.agent_tokens WHERE id = %s", (token_id,)
    ).fetchone()
    assert lifetime == (timedelta(hours=2),)

    assert cli.main(["revoke-token", str(token_id)]) == 0
    assert cli.main(["revoke-token", str(token_id)]) == 0
    out, _ = capsys.readouterr()
    assert "revoked at" in out and "already revoked at" in out


def test_cli_reports_errors_without_secrets(
    cli_env: None, capsys: pytest.CaptureFixture[str]
) -> None:
    name = f"agent-{secrets.token_hex(4)}"
    assert cli.main(["register-principal", name]) == 0
    assert cli.main(["register-principal", name]) == 1
    assert cli.main(["issue-token", "no-such-agent"]) == 1
    assert cli.main(["issue-token", name, "--lifetime-hours", "500"]) == 1
    assert cli.main(["revoke-token", "00000000-0000-0000-0000-000000000000"]) == 1

    _, err = capsys.readouterr()
    assert "already exists" in err
    assert "No such principal" in err
    assert "No such token" in err


def test_cli_without_configuration_fails_cleanly(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["register-principal", "x"]) == 2
    assert "Invalid configuration" in capsys.readouterr().err


def test_cli_with_the_wrong_password_fails_without_echoing_it(
    monkeypatch: pytest.MonkeyPatch, cli_env: None, capsys: pytest.CaptureFixture[str]
) -> None:
    wrong = secrets.token_hex(16)
    monkeypatch.setenv("SENTINEL_DB_APP_PASSWORD", wrong)
    # Shorten the pool's startup wait for the test.
    original_open = Database.open
    monkeypatch.setattr(Database, "open", lambda self: original_open(self, timeout=1.0))

    assert cli.main(["register-principal", "x"]) == 1

    out, err = capsys.readouterr()
    assert "database unavailable (PoolTimeout)" in err
    assert wrong not in out + err
