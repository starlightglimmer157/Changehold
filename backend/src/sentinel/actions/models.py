"""Lifecycle types shared by the action services."""

from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from sentinel.db.models import Action, ActionState
from sentinel.plans.models import Plan

# Reason codes recorded in actions.state_reason and audit metadata. Fixed words only: a
# connector's or database's error text is never recorded.
ReasonCode = Literal[
    "plan_expired",
    "agent_inactive",
    "policy_changed",
    "tool_unavailable",
    "tool_changed",
    "arguments_invalid",
    "target_changed",
    "integrity_check_failed",
    "precondition_failed",
    "apply_failed",
    "apply_unavailable",
    "apply_outcome_uncertain",
    "applied_by_connector",
    "outcome_not_recorded",
]


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)


class TrustedOperator(_Frozen):
    """A human approver, as vouched for by a trusted internal caller.

    Until B8 adds authentication, the CLI and internal service code are the only trusted
    callers. Build this only with ``operators.load_trusted_operator`` from an identifier the
    operator supplied on a trusted channel, never from anything an agent sent.
    """

    id: UUID
    name: str


class SubmittedAction(_Frozen):
    action_id: UUID
    plan_hash: str
    state: ActionState


class LoadedAction(_Frozen):
    """An action whose row, plan bytes, plan hash and creation record all agree.

    Decisions are made from ``plan``, never from the duplicated row columns.
    """

    row: Action
    plan: Plan


ExecutionOutcome = Literal[
    "applied",
    "stale",
    "failed",
    "unknown",
    "expired",
    "not_claimable",
]


class ExecutionResult(_Frozen):
    action_id: UUID
    outcome: ExecutionOutcome
    reason: str | None
