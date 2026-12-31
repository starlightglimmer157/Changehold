"""Human decisions on pending actions, and cancellation.

An approval binds to the action id and the exact plan hash the operator reviewed. PostgreSQL
(``sentinel.decide_action``) checks, under the action's row lock, that the operator is active,
the hash matches, the action is still ``pending`` and unexpired, and no decision exists yet.
"""

from datetime import timedelta
from uuid import UUID

from sentinel.actions.errors import DecisionRefusedError
from sentinel.actions.models import TrustedOperator
from sentinel.actions.store import load_action
from sentinel.db import repositories
from sentinel.db.database import Database
from sentinel.identity.schemas import AuthenticatedAgent

DEFAULT_APPROVAL_VALIDITY = timedelta(hours=1)
MAX_APPROVAL_VALIDITY = timedelta(hours=24)


def _hash_bytes(plan_hash: str) -> bytes:
    if len(plan_hash) != 64 or plan_hash != plan_hash.lower():
        raise DecisionRefusedError("plan_hash_invalid")
    try:
        return bytes.fromhex(plan_hash)
    except ValueError:
        raise DecisionRefusedError("plan_hash_invalid") from None


def _decide(
    database: Database,
    operator: TrustedOperator,
    action_id: UUID,
    plan_hash: str,
    decision: str,
    valid_seconds: int | None,
) -> None:
    if not isinstance(operator, TrustedOperator):
        raise TypeError("operator must be a TrustedOperator from load_trusted_operator")
    expected = _hash_bytes(plan_hash)
    # Refuse to decide on a plan that does not verify, even if the hash matches the row.
    load_action(database, action_id)
    with database.transaction() as conn:
        outcome = repositories.decide_action(
            conn,
            action_id=action_id,
            plan_hash=expected,
            operator_id=operator.id,
            decision=decision,  # type: ignore[arg-type]
            valid_seconds=valid_seconds,
        )
    if outcome != decision:
        raise DecisionRefusedError(outcome)


def approve_action(
    database: Database,
    operator: TrustedOperator,
    action_id: UUID,
    plan_hash: str,
    valid_for: timedelta = DEFAULT_APPROVAL_VALIDITY,
) -> None:
    """Approve the plan with exactly this hash. The approval expires after ``valid_for`` or
    with the plan, whichever is sooner, measured by PostgreSQL's clock."""
    if not timedelta(seconds=1) <= valid_for <= MAX_APPROVAL_VALIDITY:
        raise DecisionRefusedError("validity_out_of_range")
    _decide(database, operator, action_id, plan_hash, "approved", int(valid_for.total_seconds()))


def reject_action(
    database: Database, operator: TrustedOperator, action_id: UUID, plan_hash: str
) -> None:
    """Reject the plan with exactly this hash. Rejection is terminal."""
    _decide(database, operator, action_id, plan_hash, "rejected", None)


def cancel_action_as_operator(
    database: Database, operator: TrustedOperator, action_id: UUID
) -> None:
    if not isinstance(operator, TrustedOperator):
        raise TypeError("operator must be a TrustedOperator from load_trusted_operator")
    with database.transaction() as conn:
        outcome = repositories.cancel_action(conn, action_id=action_id, operator_id=operator.id)
    if outcome != "cancelled":
        raise DecisionRefusedError(outcome)


def cancel_action_as_agent(database: Database, agent: AuthenticatedAgent, action_id: UUID) -> None:
    """An agent may cancel its own actions, never another agent's."""
    if not isinstance(agent, AuthenticatedAgent):
        raise TypeError("agent must be an AuthenticatedAgent from token authentication")
    with database.transaction() as conn:
        outcome = repositories.cancel_action(conn, action_id=action_id, token_id=agent.token_id)
    if outcome != "cancelled":
        raise DecisionRefusedError(outcome)
