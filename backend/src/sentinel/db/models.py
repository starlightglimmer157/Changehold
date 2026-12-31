"""Persistence models: immutable, validated views of stored rows."""

from typing import Any, Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict

ActionState = Literal[
    "planned",
    "pending",
    "approved",
    "rejected",
    "expired",
    "cancelled",
    "applying",
    "applied",
    "stale",
    "failed",
    "unknown",
]
ApprovalDecision = Literal["approved", "rejected"]
ActorType = Literal["agent", "operator", "system", "anonymous"]


class _Row(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)


class Principal(_Row):
    """A registered agent."""

    id: UUID
    name: str
    created_at: AwareDatetime
    revoked_at: AwareDatetime | None


class AgentToken(_Row):
    """Token metadata. The hash is deliberately left out so it cannot leak through this model."""

    id: UUID
    principal_id: UUID
    created_at: AwareDatetime
    expires_at: AwareDatetime
    revoked_at: AwareDatetime | None


class Action(_Row):
    """An action row. ``principal_id`` to ``expires_at`` duplicate the plan and are verified
    against it on every load (``sentinel.actions.store``)."""

    id: UUID
    principal_id: UUID
    token_id: UUID
    connector: str
    tool: str
    state: ActionState
    plan_canonical: bytes
    plan_hash: bytes
    created_at: AwareDatetime
    expires_at: AwareDatetime
    requires_approval: bool
    state_changed_at: AwareDatetime
    state_reason: str | None
    claim_id: UUID | None
    claimed_at: AwareDatetime | None
    lease_expires_at: AwareDatetime | None


class Approval(_Row):
    """A human decision on one action's plan hash."""

    id: UUID
    action_id: UUID
    plan_hash: bytes
    decision: ApprovalDecision
    operator_id: str
    approver_id: UUID
    decided_at: AwareDatetime
    expires_at: AwareDatetime | None


class Operator(_Row):
    """A registered human approver. An identity record, not an authenticated session (B8)."""

    id: UUID
    name: str
    created_at: AwareDatetime
    revoked_at: AwareDatetime | None


class OperatorRevocation(_Row):
    revoked_at: AwareDatetime
    newly_revoked: bool


class ClaimResult(_Row):
    outcome: str
    claim_id: UUID | None
    lease_expires_at: AwareDatetime | None


class TokenAuthRecord(_Row):
    """Everything authentication needs about one token, read in a single query."""

    token_id: UUID
    principal_id: UUID
    principal_name: str
    expires_at: AwareDatetime
    token_revoked_at: AwareDatetime | None
    principal_revoked_at: AwareDatetime | None
    checked_at: AwareDatetime  # PostgreSQL's now(): the clock expiry is judged against


class TokenRevocation(_Row):
    revoked_at: AwareDatetime
    newly_revoked: bool


class AuditEvent(_Row):
    id: UUID
    event_type: str
    actor_type: ActorType
    principal_id: UUID | None
    token_id: UUID | None
    operator_id: str | None
    action_id: UUID | None
    metadata: dict[str, Any]
    created_at: AwareDatetime
