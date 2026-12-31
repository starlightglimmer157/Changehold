"""Planning fed by real B2 authentication and B3 policy, against real PostgreSQL."""

import secrets
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psycopg
import pytest
from fastapi.testclient import TestClient

from sentinel.connectors.catalogue import ToolCatalogue
from sentinel.connectors.errors import InvalidArgumentsError
from sentinel.connectors.fake import FakeConnector, demo_store
from sentinel.db.database import Database
from sentinel.identity import service
from sentinel.identity.authentication import TokenAuthenticator
from sentinel.identity.schemas import IssueToken, RegisterPrincipal
from sentinel.main import create_app
from sentinel.plans.errors import PolicyDeniedError
from sentinel.plans.models import load_plan
from sentinel.plans.planner import plan_tool_call
from sentinel.policy.errors import PolicyValidationError
from sentinel.policy.loader import parse_policy
from tests.integration.conftest import SAMPLE_POLICY, Server

pytestmark = pytest.mark.integration

Conn = psycopg.Connection[Any]


def _counts(superuser: Conn) -> tuple[Any, ...]:
    row = superuser.execute(
        "SELECT (SELECT count(*) FROM sentinel.principals), (SELECT count(*) FROM"
        " sentinel.agent_tokens), (SELECT count(*) FROM sentinel.actions), (SELECT count(*)"
        " FROM sentinel.approvals), (SELECT count(*) FROM sentinel.audit_events)"
    ).fetchone()
    assert row is not None
    return tuple(row)


def test_plan_binds_the_authenticated_agent_and_writes_nothing(
    database: Database, superuser: Conn
) -> None:
    name = f"agent-{secrets.token_hex(4)}"
    principal = service.register_principal(database, RegisterPrincipal(name=name))
    issued = service.issue_token(database, IssueToken(principal_id=principal.id))
    catalogue = ToolCatalogue([FakeConnector(demo_store())])
    policy = parse_policy(
        f"version: 1\nrevision: it\nrules:\n  - id: w\n    agents: [{name}]\n"
        "    tools: [fake.set_status]\n    decision: approve\n".encode(),
        known_tools=catalogue.tool_names(),
    )

    before = _counts(superuser)
    agent = TokenAuthenticator(database).authenticate(issued.token.get_secret_value())
    plan = plan_tool_call(
        catalogue=catalogue,
        policy=policy,
        agent=agent,
        tool="fake.set_status",
        arguments={"record_id": "rec-0001", "status": "closed"},
        created_at=datetime.now(UTC),
    )

    assert plan.body.agent.principal_id == principal.id
    assert plan.body.agent.token_id == issued.token_id
    assert plan.body.policy.decision == "approve"
    assert plan.body.policy.policy_digest == policy.digest
    assert _counts(superuser) == before  # B4 persists nothing
    assert issued.token.get_secret_value() not in plan.body.canonical_bytes().decode()


def test_plan_hash_agrees_with_postgres_sha256(superuser: Conn, database: Database) -> None:
    """B1 stores sha256(plan_canonical) as a generated column; compare without inserting."""
    name = f"agent-{secrets.token_hex(4)}"
    principal = service.register_principal(database, RegisterPrincipal(name=name))
    issued = service.issue_token(database, IssueToken(principal_id=principal.id))
    agent = TokenAuthenticator(database).authenticate(issued.token.get_secret_value())
    catalogue = ToolCatalogue([FakeConnector(demo_store())])
    policy = parse_policy(
        f"version: 1\nrevision: it\nrules:\n  - id: w\n    agents: [{name}]\n"
        "    tools: [fake.delete_record]\n    decision: approve\n".encode()
    )
    plan = plan_tool_call(
        catalogue=catalogue,
        policy=policy,
        agent=agent,
        tool="fake.delete_record",
        arguments={"record_id": "rec-0002"},
        created_at=datetime.now(UTC),
    )
    canonical = plan.body.canonical_bytes()

    row = superuser.execute("SELECT encode(sha256(%s), 'hex')", (canonical,)).fetchone()

    assert row == (plan.plan_hash,)
    assert load_plan(canonical, plan.plan_hash) == plan


def test_other_agents_are_denied(database: Database) -> None:
    owner = f"agent-{secrets.token_hex(4)}"
    intruder = service.register_principal(
        database, RegisterPrincipal(name=f"agent-{secrets.token_hex(4)}")
    )
    issued = service.issue_token(database, IssueToken(principal_id=intruder.id))
    agent = TokenAuthenticator(database).authenticate(issued.token.get_secret_value())
    policy = parse_policy(
        f"version: 1\nrevision: it\nrules:\n  - id: w\n    agents: [{owner}]\n"
        "    tools: [fake.set_status]\n    decision: allow\n".encode()
    )

    catalogue = ToolCatalogue([FakeConnector(demo_store())])
    with pytest.raises(PolicyDeniedError):
        plan_tool_call(
            catalogue=catalogue,
            policy=policy,
            agent=agent,
            tool="fake.set_status",
            arguments={"record_id": "rec-0001", "status": "closed"},
            created_at=datetime.now(UTC),
        )
    # Claiming the owner's identity in the arguments is not even accepted as input.
    with pytest.raises(InvalidArgumentsError, match=r"\(unknown\): extra_forbidden"):
        plan_tool_call(
            catalogue=catalogue,
            policy=policy,
            agent=agent,
            tool="fake.set_status",
            arguments={"record_id": "rec-0001", "status": "closed", "agent": owner},
            created_at=datetime.now(UTC),
        )


def _app_env(monkeypatch: pytest.MonkeyPatch, server: Server, database: str) -> None:
    for key, value in {
        "SENTINEL_DB_HOST": server.host,
        "SENTINEL_DB_PORT": str(server.port),
        "SENTINEL_DB_NAME": database,
        "SENTINEL_DB_SSLMODE": "disable",
        "SENTINEL_DB_APP_PASSWORD": server.app.password.get_secret_value(),
        "SENTINEL_POLICY_FILE": str(SAMPLE_POLICY),
    }.items():
        monkeypatch.setenv(key, value)


def test_startup_validates_the_policy_against_the_catalogue(
    monkeypatch: pytest.MonkeyPatch, server: Server, migrated_database: str
) -> None:
    _app_env(monkeypatch, server, migrated_database)
    monkeypatch.setenv("SENTINEL_ENVIRONMENT", "development")
    app = create_app()

    with TestClient(app):
        assert "fake.set_status" in app.state.catalogue.tool_names()


def test_production_refuses_a_policy_naming_development_tools(
    monkeypatch: pytest.MonkeyPatch, server: Server, migrated_database: str
) -> None:
    _app_env(monkeypatch, server, migrated_database)
    monkeypatch.setenv("SENTINEL_ENVIRONMENT", "production")

    with pytest.raises(PolicyValidationError, match="unknown tools"), TestClient(create_app()):
        pass


def test_startup_rejects_approval_of_a_read_tool(
    monkeypatch: pytest.MonkeyPatch, server: Server, migrated_database: str, tmp_path: Path
) -> None:
    _app_env(monkeypatch, server, migrated_database)
    monkeypatch.setenv("SENTINEL_ENVIRONMENT", "development")
    path = tmp_path / "policy.yaml"
    path.write_bytes(
        b"version: 1\nrevision: r\nrules:\n  - id: a\n    agents: [data-agent]\n"
        b"    tools: [fake.read_record]\n    decision: approve\n"
    )
    monkeypatch.setenv("SENTINEL_POLICY_FILE", str(path))

    with pytest.raises(PolicyValidationError, match="read-only tools"), TestClient(create_app()):
        pass


def test_startup_rejects_a_policy_with_unknown_tools(
    monkeypatch: pytest.MonkeyPatch, server: Server, migrated_database: str, tmp_path: Path
) -> None:
    _app_env(monkeypatch, server, migrated_database)
    monkeypatch.setenv("SENTINEL_ENVIRONMENT", "development")
    path = tmp_path / "policy.yaml"
    path.write_bytes(
        b"version: 1\nrevision: r\nrules:\n  - id: a\n    agents: [data-agent]\n"
        b"    tools: [postgres.update_customer]\n    decision: allow\n"
    )
    monkeypatch.setenv("SENTINEL_POLICY_FILE", str(path))

    with (
        pytest.raises(PolicyValidationError, match="postgres.update_customer"),
        TestClient(create_app()),
    ):
        pass
