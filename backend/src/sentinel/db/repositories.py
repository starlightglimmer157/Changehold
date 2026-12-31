"""Data access for the runtime role.

Each function runs fixed, parameterized SQL on a connection the caller obtained from
``Database.transaction()``. Functions never commit or roll back: the caller's transaction block
decides. They hold no business rules. Workflows such as token validation (B2) and state
transitions (B5) belong to their own modules and call these functions.

Integrity is enforced by the schema (constraints, grants, the action state trigger and the
lifecycle functions of migration 0003), not here. These functions add checks only where
PostgreSQL would otherwise silently accept bad input: naive datetimes (read as UTC) and text
passed as a token hash (cast to bytea).
"""

from datetime import datetime
from typing import Any, LiteralString
from uuid import UUID

from psycopg import Connection
from psycopg.rows import class_row
from psycopg.types.json import Jsonb

from sentinel.db.models import (
    Action,
    ActorType,
    AgentToken,
    Approval,
    ApprovalDecision,
    AuditEvent,
    ClaimResult,
    Operator,
    OperatorRevocation,
    Principal,
    TokenAuthRecord,
    TokenRevocation,
)

MAX_AUDIT_EVENTS_PER_PAGE = 500
TOKEN_HASH_BYTES = 32


def _require_aware(value: datetime | None, name: str) -> None:
    if value is not None and value.utcoffset() is None:
        raise ValueError(f"{name} must be timezone-aware")


def _one[T](row: T | None) -> T:
    if row is None:
        raise RuntimeError("INSERT ... RETURNING produced no row")
    return row


def transaction_now(conn: Connection[Any]) -> datetime:
    """PostgreSQL's ``now()``: the start of the current transaction, the same value column
    defaults such as ``created_at`` receive."""
    row = conn.execute("SELECT now()").fetchone()
    if row is None:
        raise RuntimeError("SELECT now() produced no row")
    value: datetime = row[0]
    return value


# --- Principals ---------------------------------------------------------------------------


def add_principal(conn: Connection[Any], *, name: str) -> Principal:
    with conn.cursor(row_factory=class_row(Principal)) as cur:
        cur.execute(
            "INSERT INTO sentinel.principals (name) VALUES (%s)"
            " RETURNING id, name, created_at, revoked_at",
            (name,),
        )
        return _one(cur.fetchone())


def get_principal(conn: Connection[Any], principal_id: UUID) -> Principal | None:
    with conn.cursor(row_factory=class_row(Principal)) as cur:
        cur.execute(
            "SELECT id, name, created_at, revoked_at FROM sentinel.principals WHERE id = %s",
            (principal_id,),
        )
        return cur.fetchone()


def get_principal_by_name(conn: Connection[Any], name: str) -> Principal | None:
    with conn.cursor(row_factory=class_row(Principal)) as cur:
        cur.execute(
            "SELECT id, name, created_at, revoked_at FROM sentinel.principals WHERE name = %s",
            (name,),
        )
        return cur.fetchone()


# --- Agent tokens -------------------------------------------------------------------------


def add_agent_token(
    conn: Connection[Any], *, principal_id: UUID, token_hash: bytes, expires_at: datetime
) -> AgentToken:
    """Store a token's SHA-256 hash. The raw token must never be passed to the database."""
    # PostgreSQL silently casts text to bytea, so a raw token passed as str of the right length
    # would otherwise be stored. Only a 32-byte digest is accepted.
    if not isinstance(token_hash, bytes) or len(token_hash) != TOKEN_HASH_BYTES:
        raise ValueError(f"token_hash must be a {TOKEN_HASH_BYTES}-byte SHA-256 digest")
    _require_aware(expires_at, "expires_at")
    with conn.cursor(row_factory=class_row(AgentToken)) as cur:
        cur.execute(
            "INSERT INTO sentinel.agent_tokens (principal_id, token_hash, expires_at)"
            " VALUES (%s, %s, %s)"
            " RETURNING id, principal_id, created_at, expires_at, revoked_at",
            (principal_id, token_hash, expires_at),
        )
        return _one(cur.fetchone())


def get_agent_token(conn: Connection[Any], token_id: UUID) -> AgentToken | None:
    with conn.cursor(row_factory=class_row(AgentToken)) as cur:
        cur.execute(
            "SELECT id, principal_id, created_at, expires_at, revoked_at"
            " FROM sentinel.agent_tokens WHERE id = %s",
            (token_id,),
        )
        return cur.fetchone()


def find_token_for_authentication(
    conn: Connection[Any], token_hash: bytes
) -> TokenAuthRecord | None:
    """Look a token up by digest (unique index) together with its principal's status."""
    with conn.cursor(row_factory=class_row(TokenAuthRecord)) as cur:
        cur.execute(
            "SELECT t.id AS token_id, t.principal_id, p.name AS principal_name, t.expires_at,"
            " t.revoked_at AS token_revoked_at, p.revoked_at AS principal_revoked_at,"
            " now() AS checked_at"
            " FROM sentinel.agent_tokens t JOIN sentinel.principals p ON p.id = t.principal_id"
            " WHERE t.token_hash = %s",
            (token_hash,),
        )
        return cur.fetchone()


def revoke_agent_token(conn: Connection[Any], token_id: UUID) -> TokenRevocation | None:
    """Revoke through ``sentinel.revoke_agent_token`` (migration 0002). Returns ``None`` for an
    unknown token. Revoking twice keeps the first ``revoked_at``."""
    with conn.cursor(row_factory=class_row(TokenRevocation)) as cur:
        cur.execute(
            "SELECT token_revoked_at AS revoked_at, newly_revoked"
            " FROM sentinel.revoke_agent_token(%s)",
            (token_id,),
        )
        return cur.fetchone()


# --- Operators ----------------------------------------------------------------------------


def add_operator(conn: Connection[Any], *, name: str) -> Operator:
    with conn.cursor(row_factory=class_row(Operator)) as cur:
        cur.execute(
            "INSERT INTO sentinel.operators (name) VALUES (%s)"
            " RETURNING id, name, created_at, revoked_at",
            (name,),
        )
        return _one(cur.fetchone())


def get_operator(conn: Connection[Any], operator_id: UUID) -> Operator | None:
    with conn.cursor(row_factory=class_row(Operator)) as cur:
        cur.execute(
            "SELECT id, name, created_at, revoked_at FROM sentinel.operators WHERE id = %s",
            (operator_id,),
        )
        return cur.fetchone()


def get_operator_by_name(conn: Connection[Any], name: str) -> Operator | None:
    with conn.cursor(row_factory=class_row(Operator)) as cur:
        cur.execute(
            "SELECT id, name, created_at, revoked_at FROM sentinel.operators WHERE name = %s",
            (name,),
        )
        return cur.fetchone()


def revoke_operator(conn: Connection[Any], operator_id: UUID) -> OperatorRevocation | None:
    with conn.cursor(row_factory=class_row(OperatorRevocation)) as cur:
        cur.execute(
            "SELECT operator_revoked_at AS revoked_at, newly_revoked"
            " FROM sentinel.revoke_operator(%s)",
            (operator_id,),
        )
        return cur.fetchone()


# --- Actions ------------------------------------------------------------------------------
# The runtime role cannot write actions or approvals directly (migration 0003). Every change
# below is one call to a SECURITY DEFINER function that checks state, hash and identity inside
# the row lock. Functions return an outcome word for expected results and raise
# InvalidParameterValue (22023) with a code word for invalid input.


def _outcome(conn: Connection[Any], query: LiteralString, params: tuple[Any, ...]) -> str:
    row = conn.execute(query, params).fetchone()
    if row is None or not isinstance(row[0], str):
        raise RuntimeError("lifecycle function returned no outcome")
    return row[0]


def create_action(conn: Connection[Any], *, plan_canonical: bytes, plan_hash: bytes) -> UUID:
    """Store a sealed plan. PostgreSQL derives every column from the bytes."""
    row = conn.execute(
        "SELECT sentinel.create_action(%s, %s)", (plan_canonical, plan_hash)
    ).fetchone()
    if row is None or not isinstance(row[0], UUID):
        raise RuntimeError("create_action returned no id")
    return row[0]


def get_action(conn: Connection[Any], action_id: UUID) -> Action | None:
    with conn.cursor(row_factory=class_row(Action)) as cur:
        cur.execute(
            "SELECT id, principal_id, token_id, connector, tool, state, plan_canonical,"
            " plan_hash, created_at, expires_at, requires_approval, state_changed_at,"
            " state_reason, claim_id, claimed_at, lease_expires_at"
            " FROM sentinel.actions WHERE id = %s",
            (action_id,),
        )
        return cur.fetchone()


def get_created_plan_hash(conn: Connection[Any], action_id: UUID) -> str | None:
    """The plan hash recorded in the append-only ``action.created`` audit event."""
    row = conn.execute(
        "SELECT metadata ->> 'plan_hash' FROM sentinel.audit_events"
        " WHERE action_id = %s AND event_type = 'action.created'"
        " ORDER BY created_at, id LIMIT 1",
        (action_id,),
    ).fetchone()
    return None if row is None else row[0]


def decide_action(
    conn: Connection[Any],
    *,
    action_id: UUID,
    plan_hash: bytes,
    operator_id: UUID,
    decision: ApprovalDecision,
    valid_seconds: int | None,
) -> str:
    return _outcome(
        conn,
        "SELECT sentinel.decide_action(%s, %s, %s, %s, %s)",
        (action_id, plan_hash, operator_id, decision, valid_seconds),
    )


def invalidate_action(conn: Connection[Any], *, action_id: UUID, state: str, reason: str) -> str:
    return _outcome(
        conn, "SELECT sentinel.invalidate_action(%s, %s, %s)", (action_id, state, reason)
    )


def cancel_action(
    conn: Connection[Any],
    *,
    action_id: UUID,
    operator_id: UUID | None = None,
    token_id: UUID | None = None,
) -> str:
    return _outcome(
        conn, "SELECT sentinel.cancel_action(%s, %s, %s)", (action_id, operator_id, token_id)
    )


def claim_action(conn: Connection[Any], *, action_id: UUID, lease_seconds: int) -> ClaimResult:
    with conn.cursor(row_factory=class_row(ClaimResult)) as cur:
        cur.execute(
            "SELECT outcome, claim_id, lease_expires_at FROM sentinel.claim_action(%s, %s)",
            (action_id, lease_seconds),
        )
        return _one(cur.fetchone())


def finish_action(
    conn: Connection[Any], *, action_id: UUID, claim_id: UUID, state: str, reason: str
) -> str:
    return _outcome(
        conn,
        "SELECT sentinel.finish_action(%s, %s, %s, %s)",
        (action_id, claim_id, state, reason),
    )


def recover_abandoned_actions(conn: Connection[Any], *, limit: int) -> int:
    row = conn.execute("SELECT sentinel.recover_abandoned_actions(%s)", (limit,)).fetchone()
    return 0 if row is None else int(row[0])


def expire_due_actions(conn: Connection[Any], *, limit: int) -> int:
    row = conn.execute("SELECT sentinel.expire_due_actions(%s)", (limit,)).fetchone()
    return 0 if row is None else int(row[0])


# --- Approvals ----------------------------------------------------------------------------


def get_approval_for_action(conn: Connection[Any], action_id: UUID) -> Approval | None:
    with conn.cursor(row_factory=class_row(Approval)) as cur:
        cur.execute(
            "SELECT id, action_id, plan_hash, decision, operator_id, approver_id, decided_at,"
            " expires_at FROM sentinel.approvals WHERE action_id = %s",
            (action_id,),
        )
        return cur.fetchone()


# --- Audit events -------------------------------------------------------------------------


def append_audit_event(
    conn: Connection[Any],
    *,
    event_type: str,
    actor_type: ActorType,
    principal_id: UUID | None = None,
    token_id: UUID | None = None,
    operator_id: str | None = None,
    action_id: UUID | None = None,
    metadata: dict[str, Any] | None = None,
) -> AuditEvent:
    """Append an event. Callers must redact metadata first (redaction arrives in B11)."""
    with conn.cursor(row_factory=class_row(AuditEvent)) as cur:
        cur.execute(
            "INSERT INTO sentinel.audit_events"
            " (event_type, actor_type, principal_id, token_id, operator_id, action_id, metadata)"
            " VALUES (%s, %s, %s, %s, %s, %s, %s)"
            " RETURNING id, event_type, actor_type, principal_id, token_id, operator_id,"
            " action_id, metadata, created_at",
            (
                event_type,
                actor_type,
                principal_id,
                token_id,
                operator_id,
                action_id,
                Jsonb(metadata if metadata is not None else {}),
            ),
        )
        return _one(cur.fetchone())


def list_audit_events_for_action(
    conn: Connection[Any], action_id: UUID, *, limit: int = 100
) -> list[AuditEvent]:
    """Events for one action, oldest first, at most ``limit`` (1 to 500)."""
    if not 1 <= limit <= MAX_AUDIT_EVENTS_PER_PAGE:
        raise ValueError(f"limit must be between 1 and {MAX_AUDIT_EVENTS_PER_PAGE}")
    with conn.cursor(row_factory=class_row(AuditEvent)) as cur:
        cur.execute(
            "SELECT id, event_type, actor_type, principal_id, token_id, operator_id, action_id,"
            " metadata, created_at FROM sentinel.audit_events WHERE action_id = %s"
            " ORDER BY created_at, id LIMIT %s",
            (action_id, limit),
        )
        return cur.fetchall()
