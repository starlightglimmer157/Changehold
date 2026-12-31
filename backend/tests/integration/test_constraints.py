"""Schema constraints, exercised as the owning role so grants do not mask them."""

import hashlib
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest
from psycopg import errors
from psycopg.types.json import Jsonb

pytestmark = pytest.mark.integration

Conn = psycopg.Connection[Any]


def _later(hours: int = 1) -> datetime:
    return datetime.now(UTC) + timedelta(hours=hours)


def _principal(conn: Conn) -> UUID:
    row = conn.execute(
        "INSERT INTO sentinel.principals (name) VALUES (%s) RETURNING id",
        (f"agent-{secrets.token_hex(4)}",),
    ).fetchone()
    assert row is not None
    return row[0]  # type: ignore[no-any-return]


def _token(conn: Conn, principal_id: UUID) -> UUID:
    row = conn.execute(
        "INSERT INTO sentinel.agent_tokens (principal_id, token_hash, expires_at)"
        " VALUES (%s, %s, %s) RETURNING id",
        (principal_id, secrets.token_bytes(32), _later()),
    ).fetchone()
    assert row is not None
    return row[0]  # type: ignore[no-any-return]


def _action(conn: Conn, plan: bytes = b'{"op":"update"}') -> tuple[UUID, bytes]:
    principal_id = _principal(conn)
    token_id = _token(conn, principal_id)
    row = conn.execute(
        "INSERT INTO sentinel.actions"
        " (principal_id, token_id, connector, tool, plan_canonical, expires_at)"
        " VALUES (%s, %s, 'postgres', 'postgres.update_customer', %s, %s)"
        " RETURNING id, plan_hash",
        (principal_id, token_id, plan, _later()),
    ).fetchone()
    assert row is not None
    return row[0], row[1]


@pytest.fixture(autouse=True)
def _approver(owner: Conn) -> None:
    """Approvals reference a registered operator (migration 0003)."""
    owner.execute(
        "INSERT INTO sentinel.operators (name) VALUES ('constraints-operator')"
        " ON CONFLICT (name) DO NOTHING"
    )


def _violates(conn: Conn, error: type[Exception], constraint: str, query: Any, params: Any) -> None:
    with pytest.raises(error) as caught:
        conn.execute(query, params)
    assert isinstance(caught.value, errors.Error)
    assert caught.value.diag.constraint_name == constraint


# --- Principals -------------------------------------------------------------------------------


def test_principal_names_are_unique(owner: Conn) -> None:
    name = f"agent-{secrets.token_hex(4)}"
    owner.execute("INSERT INTO sentinel.principals (name) VALUES (%s)", (name,))
    _violates(
        owner,
        errors.UniqueViolation,
        "principals_name_key",
        "INSERT INTO sentinel.principals (name) VALUES (%s)",
        (name,),
    )


@pytest.mark.parametrize("name", ["", "Data-Agent", "-leading", "has space", "x" * 65])
def test_principal_name_format(owner: Conn, name: str) -> None:
    _violates(
        owner,
        errors.CheckViolation,
        "principals_name_format",
        "INSERT INTO sentinel.principals (name) VALUES (%s)",
        (name,),
    )


def test_principal_cannot_be_revoked_before_creation(owner: Conn) -> None:
    _violates(
        owner,
        errors.CheckViolation,
        "principals_revoked_after_created",
        "INSERT INTO sentinel.principals (name, revoked_at) VALUES (%s, now() - interval '1 day')",
        (f"agent-{secrets.token_hex(4)}",),
    )


# --- Agent tokens -----------------------------------------------------------------------------


def test_token_requires_existing_principal(owner: Conn) -> None:
    _violates(
        owner,
        errors.ForeignKeyViolation,
        "agent_tokens_principal_fkey",
        "INSERT INTO sentinel.agent_tokens (principal_id, token_hash, expires_at)"
        " VALUES (%s, %s, %s)",
        (uuid4(), secrets.token_bytes(32), _later()),
    )


def test_token_hashes_are_unique(owner: Conn) -> None:
    principal_id = _principal(owner)
    digest = secrets.token_bytes(32)
    query = (
        "INSERT INTO sentinel.agent_tokens (principal_id, token_hash, expires_at)"
        " VALUES (%s, %s, %s)"
    )
    owner.execute(query, (principal_id, digest, _later()))
    _violates(
        owner,
        errors.UniqueViolation,
        "agent_tokens_token_hash_key",
        query,
        (principal_id, digest, _later()),
    )


@pytest.mark.parametrize("length", [0, 31, 33, 64])
def test_token_hash_must_be_32_bytes(owner: Conn, length: int) -> None:
    _violates(
        owner,
        errors.CheckViolation,
        "agent_tokens_token_hash_sha256",
        "INSERT INTO sentinel.agent_tokens (principal_id, token_hash, expires_at)"
        " VALUES (%s, %s, %s)",
        (_principal(owner), secrets.token_bytes(length), _later()),
    )


def test_raw_token_text_fails_the_length_check(owner: Conn) -> None:
    # PostgreSQL casts the text to bytea; only the length check stops it. The repository's own
    # type check is the primary guard (see test_repositories.py).
    with pytest.raises(errors.CheckViolation):
        owner.execute(
            "INSERT INTO sentinel.agent_tokens (principal_id, token_hash, expires_at)"
            " VALUES (%s, %s, %s)",
            (_principal(owner), secrets.token_urlsafe(32), _later()),
        )


def test_token_must_expire_after_creation(owner: Conn) -> None:
    _violates(
        owner,
        errors.CheckViolation,
        "agent_tokens_expires_after_created",
        "INSERT INTO sentinel.agent_tokens (principal_id, token_hash, expires_at)"
        " VALUES (%s, %s, now())",
        (_principal(owner), secrets.token_bytes(32)),
    )


def test_principal_with_tokens_cannot_be_deleted(owner: Conn) -> None:
    principal_id = _principal(owner)
    _token(owner, principal_id)
    _violates(
        owner,
        errors.RestrictViolation,
        "agent_tokens_principal_fkey",
        "DELETE FROM sentinel.principals WHERE id = %s",
        (principal_id,),
    )


# --- Actions ----------------------------------------------------------------------------------


def test_action_token_must_belong_to_its_principal(owner: Conn) -> None:
    token_of_a = _token(owner, _principal(owner))
    principal_b = _principal(owner)
    _violates(
        owner,
        errors.ForeignKeyViolation,
        "actions_token_fkey",
        "INSERT INTO sentinel.actions"
        " (principal_id, token_id, connector, tool, plan_canonical, expires_at)"
        " VALUES (%s, %s, 'postgres', 'postgres.update_customer', %s, %s)",
        (principal_b, token_of_a, b"{}", _later()),
    )


def test_plan_hash_is_sha256_of_stored_plan(owner: Conn) -> None:
    plan = b'{"op":"delete","row":7}'
    action_id, plan_hash = _action(owner, plan)

    assert plan_hash == hashlib.sha256(plan).digest()
    with pytest.raises(errors.GeneratedAlways):
        owner.execute(
            "UPDATE sentinel.actions SET plan_hash = %s WHERE id = %s",
            (secrets.token_bytes(32), action_id),
        )


def test_the_plan_cannot_be_changed_even_by_the_owner(owner: Conn) -> None:
    # B1 let the owner rewrite plan_canonical (the hash followed). Since 0003 the plan and its
    # identity columns are immutable for every role subject to triggers.
    action_id, before = _action(owner, b'{"value":1}')
    with pytest.raises(errors.RaiseException, match="immutable"):
        owner.execute(
            "UPDATE sentinel.actions SET plan_canonical = %s WHERE id = %s",
            (b'{"value":2}', action_id),
        )
    row = owner.execute(
        "SELECT plan_hash FROM sentinel.actions WHERE id = %s", (action_id,)
    ).fetchone()
    assert row == (before,)


def test_action_state_must_be_known(owner: Conn) -> None:
    principal_id = _principal(owner)
    _violates(
        owner,
        errors.CheckViolation,
        "actions_state_valid",
        "INSERT INTO sentinel.actions"
        " (principal_id, token_id, connector, tool, plan_canonical, expires_at, state)"
        " VALUES (%s, %s, 'postgres', 'postgres.update_customer', '{}', %s, 'done')",
        (principal_id, _token(owner, principal_id), _later()),
    )


def test_new_actions_start_planned(owner: Conn) -> None:
    action_id, _ = _action(owner)
    row = owner.execute("SELECT state FROM sentinel.actions WHERE id = %s", (action_id,)).fetchone()
    assert row == ("planned",)


@pytest.mark.parametrize("size", [0, 1, 65537])
def test_plan_size_is_bounded(owner: Conn, size: int) -> None:
    principal_id = _principal(owner)
    _violates(
        owner,
        errors.CheckViolation,
        "actions_plan_size",
        "INSERT INTO sentinel.actions"
        " (principal_id, token_id, connector, tool, plan_canonical, expires_at)"
        " VALUES (%s, %s, 'postgres', 'postgres.update_customer', %s, %s)",
        (principal_id, _token(owner, principal_id), b"x" * size, _later()),
    )


@pytest.mark.parametrize(
    ("connector", "tool", "constraint"),
    [
        ("Postgres", "postgres.read", "actions_connector_format"),
        ("postgres", "postgres;drop", "actions_tool_format"),
        ("postgres", "", "actions_tool_format"),
    ],
)
def test_connector_and_tool_format(owner: Conn, connector: str, tool: str, constraint: str) -> None:
    principal_id = _principal(owner)
    _violates(
        owner,
        errors.CheckViolation,
        constraint,
        "INSERT INTO sentinel.actions"
        " (principal_id, token_id, connector, tool, plan_canonical, expires_at)"
        " VALUES (%s, %s, %s, %s, '{}', %s)",
        (principal_id, _token(owner, principal_id), connector, tool, _later()),
    )


# --- Approvals --------------------------------------------------------------------------------

_APPROVE = (
    "INSERT INTO sentinel.approvals"
    " (action_id, plan_hash, decision, operator_id, approver_id, expires_at)"
    " VALUES (%s, %s, %s, 'operator@example.test',"
    " (SELECT id FROM sentinel.operators WHERE name = 'constraints-operator'), %s)"
)


def test_approver_must_be_a_registered_operator(owner: Conn) -> None:
    action_id, plan_hash = _action(owner)
    _violates(
        owner,
        errors.ForeignKeyViolation,
        "approvals_approver_fkey",
        "INSERT INTO sentinel.approvals"
        " (action_id, plan_hash, decision, operator_id, approver_id, expires_at)"
        " VALUES (%s, %s, 'rejected', 'x', %s, NULL)",
        (action_id, plan_hash, uuid4()),
    )


def test_approval_must_match_the_stored_plan_hash(owner: Conn) -> None:
    action_id, _ = _action(owner)
    _violates(
        owner,
        errors.ForeignKeyViolation,
        "approvals_action_fkey",
        _APPROVE,
        (action_id, hashlib.sha256(b"a different plan").digest(), "approved", _later()),
    )


def test_approval_cannot_move_to_another_action(owner: Conn) -> None:
    action_a, hash_a = _action(owner, b'{"a":1}')
    action_b, _ = _action(owner, b'{"b":1}')
    owner.execute(_APPROVE, (action_a, hash_a, "approved", _later()))
    _violates(
        owner,
        errors.ForeignKeyViolation,
        "approvals_action_fkey",
        "UPDATE sentinel.approvals SET action_id = %s WHERE action_id = %s",
        (action_b, action_a),
    )


def test_one_decision_per_action(owner: Conn) -> None:
    action_id, plan_hash = _action(owner)
    owner.execute(_APPROVE, (action_id, plan_hash, "rejected", None))
    _violates(
        owner,
        errors.UniqueViolation,
        "approvals_action_id_key",
        _APPROVE,
        (action_id, plan_hash, "approved", _later()),
    )


@pytest.mark.parametrize(
    ("decision", "expires"),
    [("approved", None), ("rejected", "later"), ("approved", "past")],
)
def test_approval_expiry_matches_decision(owner: Conn, decision: str, expires: str | None) -> None:
    action_id, plan_hash = _action(owner)
    expires_at = {None: None, "later": _later(), "past": _later(-1)}[expires]
    _violates(
        owner,
        errors.CheckViolation,
        "approvals_expiry_matches_decision",
        _APPROVE,
        (action_id, plan_hash, decision, expires_at),
    )


def test_approved_action_cannot_be_deleted(owner: Conn) -> None:
    action_id, plan_hash = _action(owner)
    owner.execute(_APPROVE, (action_id, plan_hash, "approved", _later()))
    _violates(
        owner,
        errors.RestrictViolation,
        "approvals_action_fkey",
        "DELETE FROM sentinel.actions WHERE id = %s",
        (action_id,),
    )


# --- Audit events -----------------------------------------------------------------------------

_AUDIT = (
    "INSERT INTO sentinel.audit_events"
    " (event_type, actor_type, principal_id, token_id, operator_id, metadata)"
    " VALUES (%s, %s, %s, %s, %s, %s)"
)


@pytest.mark.parametrize(
    ("actor_type", "has_principal", "has_token", "operator_id"),
    [
        ("agent", True, False, None),
        ("agent", True, True, "operator@example.test"),
        ("operator", False, False, None),
        ("operator", True, True, "operator@example.test"),
        ("system", False, False, "operator@example.test"),
        ("anonymous", True, True, None),
    ],
)
def test_audit_actor_identity_matches_actor_type(
    owner: Conn, actor_type: str, has_principal: bool, has_token: bool, operator_id: str | None
) -> None:
    principal_id = _principal(owner)
    token_id = _token(owner, principal_id)
    _violates(
        owner,
        errors.CheckViolation,
        "audit_events_actor_identity",
        _AUDIT,
        (
            "test.event",
            actor_type,
            principal_id if has_principal else None,
            token_id if has_token else None,
            operator_id,
            Jsonb({}),
        ),
    )


def test_audit_agent_token_must_belong_to_principal(owner: Conn) -> None:
    token_of_a = _token(owner, _principal(owner))
    _violates(
        owner,
        errors.ForeignKeyViolation,
        "audit_events_token_fkey",
        _AUDIT,
        ("test.event", "agent", _principal(owner), token_of_a, None, Jsonb({})),
    )


@pytest.mark.parametrize(
    ("metadata", "constraint"),
    [
        (["not", "an", "object"], "audit_events_metadata_object"),
        ("text", "audit_events_metadata_object"),
        ({"blob": "x" * 17000}, "audit_events_metadata_size"),
    ],
)
def test_audit_metadata_is_a_bounded_object(owner: Conn, metadata: Any, constraint: str) -> None:
    _violates(
        owner,
        errors.CheckViolation,
        constraint,
        _AUDIT,
        ("test.event", "system", None, None, None, Jsonb(metadata)),
    )


@pytest.mark.parametrize("event_type", ["", "Action.Planned", "action..planned", "x" * 65])
def test_audit_event_type_format(owner: Conn, event_type: str) -> None:
    _violates(
        owner,
        errors.CheckViolation,
        "audit_events_event_type_format",
        _AUDIT,
        (event_type, "system", None, None, None, Jsonb({})),
    )


def test_audited_action_cannot_be_deleted(owner: Conn) -> None:
    action_id, _ = _action(owner)
    owner.execute(
        "INSERT INTO sentinel.audit_events (event_type, actor_type, action_id)"
        " VALUES ('action.planned', 'system', %s)",
        (action_id,),
    )
    _violates(
        owner,
        errors.RestrictViolation,
        "audit_events_action_fkey",
        "DELETE FROM sentinel.actions WHERE id = %s",
        (action_id,),
    )
