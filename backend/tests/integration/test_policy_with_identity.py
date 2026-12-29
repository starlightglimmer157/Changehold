"""The policy engine fed by real B2 authentication, against real PostgreSQL."""

import secrets
from pathlib import Path
from typing import Any
from uuid import UUID

import psycopg
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sentinel import cli
from sentinel.db.database import Database
from sentinel.identity import service
from sentinel.identity.authentication import TokenAuthenticator
from sentinel.identity.http import AuthenticatedAgentDep
from sentinel.identity.schemas import IssueToken, RegisterPrincipal
from sentinel.main import create_app
from sentinel.policy.errors import PolicyError
from sentinel.policy.evaluator import evaluate
from sentinel.policy.loader import parse_policy
from sentinel.policy.models import Policy
from tests.integration.conftest import Server

pytestmark = pytest.mark.integration

Conn = psycopg.Connection[Any]


def _agent_with_token(database: Database, name: str) -> tuple[str, UUID]:
    principal = service.register_principal(database, RegisterPrincipal(name=name))
    issued = service.issue_token(database, IssueToken(principal_id=principal.id))
    return issued.token.get_secret_value(), principal.id


def _policy_for(name: str) -> Policy:
    return parse_policy(
        f"""\
version: 1
revision: integration
rules:
  - id: reads
    agents: [{name}]
    tools: [postgres.read_customer]
    decision: allow
  - id: writes
    agents: [{name}]
    tools: [postgres.update_customer]
    decision: approve
""".encode()
    )


def _row_counts(superuser: Conn) -> tuple[Any, ...]:
    row = superuser.execute(
        "SELECT (SELECT count(*) FROM sentinel.principals), (SELECT count(*) FROM"
        " sentinel.agent_tokens), (SELECT count(*) FROM sentinel.actions), (SELECT count(*)"
        " FROM sentinel.approvals), (SELECT count(*) FROM sentinel.audit_events)"
    ).fetchone()
    assert row is not None
    return tuple(row)


def test_decisions_follow_the_authenticated_principal(database: Database, superuser: Conn) -> None:
    allowed_name = f"agent-{secrets.token_hex(4)}"
    other_name = f"agent-{secrets.token_hex(4)}"
    allowed_token, allowed_id = _agent_with_token(database, allowed_name)
    other_token, _ = _agent_with_token(database, other_name)
    policy = _policy_for(allowed_name)
    authenticator = TokenAuthenticator(database)

    before = _row_counts(superuser)
    allowed = authenticator.authenticate(allowed_token)
    other = authenticator.authenticate(other_token)

    assert allowed.principal_id == allowed_id
    assert evaluate(policy, allowed, "postgres.read_customer").decision == "allow"
    assert evaluate(policy, allowed, "postgres.update_customer").decision == "approve"
    assert evaluate(policy, other, "postgres.read_customer").decision == "deny"
    # Authentication and evaluation together wrote nothing.
    assert _row_counts(superuser) == before


def test_claimed_identity_in_arguments_is_ignored(database: Database) -> None:
    """A route that trusted a request field could be tricked; this one cannot."""
    allowed_name = f"agent-{secrets.token_hex(4)}"
    _agent_with_token(database, allowed_name)
    attacker_token, _ = _agent_with_token(database, f"agent-{secrets.token_hex(4)}")
    policy = _policy_for(allowed_name)

    app = FastAPI()
    app.state.authenticator = TokenAuthenticator(database)

    @app.post("/probe")
    def probe(agent: AuthenticatedAgentDep, body: dict[str, Any]) -> dict[str, Any]:
        # The body may claim any identity; only the authenticated agent is evaluated.
        return evaluate(policy, agent, body["tool"]).model_dump()

    response = TestClient(app).post(
        "/probe",
        headers={"Authorization": f"Bearer {attacker_token}"},
        json={
            "tool": "postgres.read_customer",
            "principal_name": allowed_name,
            "agent": allowed_name,
        },
    )

    assert response.status_code == 200
    assert response.json()["decision"] == "deny"
    assert response.json()["reason"] == "no_matching_rule"


def _app_env(monkeypatch: pytest.MonkeyPatch, server: Server, database_name: str) -> None:
    for name, value in {
        "SENTINEL_DB_HOST": server.host,
        "SENTINEL_DB_PORT": str(server.port),
        "SENTINEL_DB_NAME": database_name,
        "SENTINEL_DB_SSLMODE": "disable",
        "SENTINEL_DB_APP_PASSWORD": server.app.password.get_secret_value(),
    }.items():
        monkeypatch.setenv(name, value)


def test_backend_loads_the_policy_at_startup(
    monkeypatch: pytest.MonkeyPatch, server: Server, migrated_database: str, tmp_path: Path
) -> None:
    path = tmp_path / "policy.yaml"
    path.write_bytes(b"version: 1\nrevision: startup-test\nrules: []\n")
    _app_env(monkeypatch, server, migrated_database)
    monkeypatch.setenv("SENTINEL_POLICY_FILE", str(path))
    app = create_app()

    with TestClient(app) as client:
        assert client.get("/health").status_code == 200
        assert app.state.policy.revision == "startup-test"


@pytest.mark.parametrize(
    "content", [None, b"", b"version: 2\nrevision: r\nrules: []\n", b"rules: ["]
)
def test_backend_refuses_to_start_without_a_valid_policy(
    monkeypatch: pytest.MonkeyPatch,
    server: Server,
    migrated_database: str,
    tmp_path: Path,
    content: bytes | None,
) -> None:
    path = tmp_path / "policy.yaml"
    if content is not None:
        path.write_bytes(content)
    _app_env(monkeypatch, server, migrated_database)
    monkeypatch.setenv("SENTINEL_POLICY_FILE", str(path))

    with pytest.raises(PolicyError), TestClient(create_app()):
        pass


def test_backend_refuses_to_start_when_no_policy_is_configured(
    monkeypatch: pytest.MonkeyPatch, server: Server, migrated_database: str
) -> None:
    _app_env(monkeypatch, server, migrated_database)

    with (
        pytest.raises(PolicyError, match="SENTINEL_POLICY_FILE is not set"),
        TestClient(create_app()),
    ):
        pass


def test_check_policy_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    good = tmp_path / "good.yaml"
    good.write_bytes(b"version: 1\nrevision: r9\nrules: []\n")
    bad = tmp_path / "bad.yaml"
    bad.write_bytes(b"version: 1\nrevision: r9\nrules: []\nextra: 1\n")

    # No database settings are configured: check-policy must not need them.
    assert cli.main(["check-policy", str(good)]) == 0
    assert "revision: r9" in capsys.readouterr().out
    assert cli.main(["check-policy", str(bad)]) == 1
    assert "extra" in capsys.readouterr().err
