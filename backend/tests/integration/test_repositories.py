"""Repository round trips, run as the runtime role exactly as the backend will."""

import hashlib
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import psycopg
import pytest

from sentinel.db import repositories
from sentinel.db.database import Database
from sentinel.db.models import AgentToken, Principal
from tests.integration.lifecycle_support import new_operator, scenario

pytestmark = pytest.mark.integration


def _later(hours: int = 1) -> datetime:
    return datetime.now(UTC) + timedelta(hours=hours)


def _agent(conn: psycopg.Connection[Any]) -> tuple[Principal, AgentToken]:
    principal = repositories.add_principal(conn, name=f"agent-{secrets.token_hex(4)}")
    token = repositories.add_agent_token(
        conn,
        principal_id=principal.id,
        token_hash=secrets.token_bytes(32),
        expires_at=_later(),
    )
    return principal, token


def test_principal_round_trip(database: Database) -> None:
    with database.transaction() as conn:
        created = repositories.add_principal(conn, name="data-agent")
    with database.transaction() as conn:
        loaded = repositories.get_principal(conn, created.id)

    assert loaded == created
    assert created.revoked_at is None
    assert created.created_at.utcoffset() == timedelta(0)


def test_missing_rows_return_none(database: Database) -> None:
    unknown = uuid4()
    with database.transaction() as conn:
        assert repositories.get_principal(conn, unknown) is None
        assert repositories.get_agent_token(conn, unknown) is None
        assert repositories.get_action(conn, unknown) is None
        assert repositories.get_approval_for_action(conn, unknown) is None
        assert repositories.get_operator(conn, unknown) is None


def test_token_storage_holds_only_the_hash(database: Database, superuser: Any) -> None:
    raw_token = secrets.token_urlsafe(32)  # 256 bits, as B2 will issue
    digest = hashlib.sha256(raw_token.encode()).digest()

    with database.transaction() as conn:
        principal = repositories.add_principal(conn, name=f"agent-{secrets.token_hex(4)}")
        token = repositories.add_agent_token(
            conn, principal_id=principal.id, token_hash=digest, expires_at=_later()
        )

    assert "token_hash" not in AgentToken.model_fields
    with database.transaction() as conn:
        assert repositories.get_agent_token(conn, token.id) == token

    row = superuser.execute(
        "SELECT token_hash, t::text FROM sentinel.agent_tokens t WHERE id = %s", (token.id,)
    ).fetchone()
    stored_hash, whole_row = row
    assert stored_hash == digest
    assert raw_token not in whole_row
    assert raw_token.encode().hex() not in whole_row


@pytest.mark.parametrize(
    "token_hash",
    [
        secrets.token_hex(16),  # a 32-character str: PostgreSQL would store its bytes
        secrets.token_urlsafe(32).encode(),  # raw token bytes, wrong length
        secrets.token_bytes(31),
    ],
)
def test_add_agent_token_accepts_only_a_digest(database: Database, token_hash: Any) -> None:
    with database.transaction() as conn:
        principal = repositories.add_principal(conn, name=f"agent-{secrets.token_hex(4)}")
        with pytest.raises(ValueError, match="32-byte SHA-256 digest"):
            repositories.add_agent_token(
                conn, principal_id=principal.id, token_hash=token_hash, expires_at=_later()
            )


def test_action_round_trip_starts_planned_with_hash(database: Database) -> None:
    run = scenario(database, "allow")
    submitted = run.submit()

    with database.transaction() as conn:
        action = repositories.get_action(conn, submitted.action_id)

    assert action is not None
    assert action.state == "planned"
    assert action.plan_hash == hashlib.sha256(action.plan_canonical).digest()
    assert action.plan_hash.hex() == submitted.plan_hash


def test_approval_round_trip(database: Database) -> None:
    run = scenario(database, "approve")
    submitted = run.submit()
    operator = new_operator(database)

    with database.transaction() as conn:
        outcome = repositories.decide_action(
            conn,
            action_id=submitted.action_id,
            plan_hash=bytes.fromhex(submitted.plan_hash),
            operator_id=operator.id,
            decision="approved",
            valid_seconds=3600,
        )
        approval = repositories.get_approval_for_action(conn, submitted.action_id)

    assert outcome == "approved"
    assert approval is not None
    assert approval.approver_id == operator.id
    assert approval.plan_hash.hex() == submitted.plan_hash
    assert approval.decided_at.utcoffset() == timedelta(0)


def test_audit_events_are_listed_oldest_first_and_bounded(database: Database) -> None:
    submitted = scenario(database, "allow").submit()
    with database.transaction() as conn:
        principal, token = _agent(conn)
        types = ["action.requested", "policy.decided", "action.planned"]
        for event_type in types:
            repositories.append_audit_event(
                conn,
                event_type=event_type,
                actor_type="agent",
                principal_id=principal.id,
                token_id=token.id,
                action_id=submitted.action_id,
                metadata={"step": event_type},
            )

        events = repositories.list_audit_events_for_action(conn, submitted.action_id)
        first_two = repositories.list_audit_events_for_action(conn, submitted.action_id, limit=2)

    # action.created is written by PostgreSQL when the action is created.
    assert [event.event_type for event in events] == ["action.created", *types]
    assert events[1].metadata == {"step": "action.requested"}
    assert [event.id for event in first_two] == [event.id for event in events[:2]]


@pytest.mark.parametrize("limit", [0, 501])
def test_audit_listing_rejects_unbounded_limits(database: Database, limit: int) -> None:
    with database.transaction() as conn, pytest.raises(ValueError, match="limit"):
        repositories.list_audit_events_for_action(conn, uuid4(), limit=limit)


def test_naive_datetimes_are_rejected(database: Database) -> None:
    with database.transaction() as conn:
        principal = repositories.add_principal(conn, name=f"agent-{secrets.token_hex(4)}")
        with pytest.raises(ValueError, match="timezone-aware"):
            repositories.add_agent_token(
                conn,
                principal_id=principal.id,
                token_hash=secrets.token_bytes(32),
                expires_at=datetime.now() + timedelta(hours=1),  # noqa: DTZ005
            )
