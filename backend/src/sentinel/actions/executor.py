"""Revalidate, claim and apply one action, recording exactly one outcome.

1. Load the action and verify it against its own plan (``store.load_action``).
2. Revalidate, outside any transaction: expiry, agent identity, policy digest and decision,
   tool definition, arguments, then re-resolve and re-plan against the target. Any failure
   marks the action ``stale`` or ``expired`` and nothing is applied.
3. Claim: one conditional transition to ``applying`` in PostgreSQL, which rechecks expiry,
   the approval, the approver and the agent under the row lock. Committed before step 4.
4. Apply through the connector, with no database transaction open.
5. Record the outcome, only if this worker still holds the claim.

Sentinel guarantees at most one apply attempt per action, not exactly-once effects. A crash
between 3 and 5 leaves the action ``applying``; recovery marks it ``unknown`` after the lease,
and nothing ever retries it.
"""

import logging
from datetime import timedelta
from typing import Any
from uuid import UUID

from sentinel.actions.errors import ActionIntegrityError
from sentinel.actions.models import ExecutionOutcome, ExecutionResult, LoadedAction, ReasonCode
from sentinel.actions.store import database_now, load_action
from sentinel.connectors.base import ApplyResult, Connector, ToolArguments, ToolDefinition
from sentinel.connectors.catalogue import ToolCatalogue
from sentinel.connectors.errors import (
    ApplyFailedError,
    ApplyUnavailableError,
    ConnectorError,
    InvalidArgumentsError,
    PreconditionFailedError,
    UnknownToolError,
)
from sentinel.db import repositories
from sentinel.db.database import Database
from sentinel.plans.canonical import canonical_json, thaw_json
from sentinel.plans.models import Plan
from sentinel.policy.evaluator import evaluate
from sentinel.policy.models import Policy

logger = logging.getLogger(__name__)

DEFAULT_LEASE = timedelta(minutes=10)
CLAIMABLE_STATES = ("planned", "approved")


def recover_abandoned_actions(database: Database, limit: int = 100) -> int:
    """Mark ``applying`` actions whose lease has passed as ``unknown``. Never retries.

    An expired lease does not prove the worker stopped or that the target is unchanged.
    """
    with database.transaction() as conn:
        return repositories.recover_abandoned_actions(conn, limit=limit)


def expire_due_actions(database: Database, limit: int = 100) -> int:
    """Mark unclaimed ``planned``, ``pending`` and ``approved`` actions past expiry ``expired``."""
    with database.transaction() as conn:
        return repositories.expire_due_actions(conn, limit=limit)


class _Invalid(Exception):
    def __init__(self, state: str, reason: ReasonCode) -> None:
        self.state = state
        self.reason = reason


def _canonical(value: Any) -> bytes:
    """Canonical bytes of a model, or of a sequence of models, for comparison."""
    if isinstance(value, tuple | list):
        return canonical_json([item.model_dump(mode="json") for item in value])
    return canonical_json(value.model_dump(mode="json"))


class Executor:
    def __init__(
        self,
        *,
        database: Database,
        catalogue: ToolCatalogue,
        policy: Policy,
        lease: timedelta = DEFAULT_LEASE,
    ) -> None:
        seconds = lease.total_seconds()
        if not 1 <= seconds <= 86400 or seconds != int(seconds):
            raise ValueError("lease must be a whole number of seconds between 1 and 86400")
        self._database = database
        self._catalogue = catalogue
        self._policy = policy
        self._lease_seconds = int(seconds)

    # --- Public ---------------------------------------------------------------------------

    def execute(self, action_id: UUID) -> ExecutionResult:
        try:
            loaded = load_action(self._database, action_id)
        except ActionIntegrityError:
            self._invalidate(action_id, "stale", "integrity_check_failed")
            raise
        if loaded.row.state not in CLAIMABLE_STATES:
            return ExecutionResult(action_id=action_id, outcome="not_claimable", reason=None)

        try:
            connector = self._revalidate(loaded)
        except _Invalid as invalid:
            return self._invalidate(action_id, invalid.state, invalid.reason)

        with self._database.transaction() as conn:
            claim = repositories.claim_action(
                conn, action_id=action_id, lease_seconds=self._lease_seconds
            )
        if claim.outcome != "claimed" or claim.claim_id is None:
            return self._unclaimed(action_id, claim.outcome)

        # The claim is committed. Every path below records an outcome or, if this process
        # dies, leaves the action ``applying`` for recovery to mark ``unknown``.
        state, reason = self._apply(connector, loaded.plan)
        return self._finish(action_id, claim.claim_id, state, reason)

    def recover_abandoned(self, limit: int = 100) -> int:
        return recover_abandoned_actions(self._database, limit)

    def expire_due(self, limit: int = 100) -> int:
        return expire_due_actions(self._database, limit)

    # --- Steps ----------------------------------------------------------------------------

    def _revalidate(self, loaded: LoadedAction) -> Connector:
        body = loaded.plan.body
        now = database_now(self._database)
        if body.expires_at <= now:
            raise _Invalid("expired", "plan_expired")

        # Identity: current database state, not what the plan says.
        with self._database.transaction() as conn:
            principal = repositories.get_principal(conn, body.agent.principal_id)
            token = repositories.get_agent_token(conn, body.agent.token_id)
        if (
            principal is None
            or token is None
            or token.principal_id != principal.id
            or principal.name != body.agent.principal_name
            or principal.revoked_at is not None
            or token.revoked_at is not None
            or token.expires_at <= now
        ):
            raise _Invalid("stale", "agent_inactive")

        # Policy: the exact bytes must be the ones the plan was made under (decision 0006).
        if self._policy.digest != body.policy.policy_digest:
            raise _Invalid("stale", "policy_changed")
        decision = evaluate(self._policy, body.agent, body.tool)
        if (
            decision.decision != body.policy.decision
            or decision.rule_id != body.policy.rule_id
            or decision.policy_revision != body.policy.policy_revision
        ):
            raise _Invalid("stale", "policy_changed")

        # Tool: still offered, with the same definition.
        try:
            connector, definition = self._catalogue.tool(body.tool)
        except UnknownToolError:
            raise _Invalid("stale", "tool_unavailable") from None
        if (
            definition.connector != body.connector
            or type(connector).id != body.connector
            or definition.fingerprint() != body.schema_fingerprint
            or definition.schema_version != body.schema_version
            or definition.effect_class != body.effect_class
            or definition.guarantee != body.guarantee
        ):
            raise _Invalid("stale", "tool_changed")

        arguments = self._revalidate_arguments(definition, loaded.plan)
        self._revalidate_target(connector, definition, arguments, loaded.plan)
        return connector

    def _revalidate_arguments(self, definition: ToolDefinition, plan: Plan) -> ToolArguments:
        try:
            validated = self._catalogue.validate_arguments(
                definition, thaw_json(plan.body.arguments)
            )
            frozen = self._catalogue.freeze_arguments(definition, validated)
        except InvalidArgumentsError:
            raise _Invalid("stale", "arguments_invalid") from None
        if canonical_json(frozen) != canonical_json(plan.body.arguments):
            raise _Invalid("stale", "arguments_invalid")
        return validated

    def _revalidate_target(
        self,
        connector: Connector,
        definition: ToolDefinition,
        arguments: ToolArguments,
        plan: Plan,
    ) -> None:
        """Re-resolve and re-plan; the result must be byte-for-byte what was approved.

        This detects drift before claiming. It is not a substitute for the connector checking
        preconditions atomically with the write: the target can still change afterwards.
        """
        body = plan.body
        try:
            resolution = connector.resolve(definition, arguments)
            change = connector.plan(definition, arguments, resolution)
        except ConnectorError:
            raise _Invalid("stale", "target_changed") from None
        if (
            _canonical(resolution.target) != _canonical(body.target)
            or _canonical(resolution.resources) != _canonical(body.resources)
            or _canonical(change.effects) != _canonical(body.effects)
            or _canonical(change.preconditions) != _canonical(body.preconditions)
        ):
            raise _Invalid("stale", "target_changed")

    def _apply(self, connector: Connector, plan: Plan) -> tuple[str, str]:
        try:
            result = connector.apply(plan)
        except PreconditionFailedError:
            return "stale", "precondition_failed"
        except ApplyUnavailableError:
            return "failed", "apply_unavailable"
        except ApplyFailedError:
            return "failed", "apply_failed"
        except Exception as error:  # the target may have changed: never guess
            logger.warning("apply outcome uncertain (%s)", type(error).__name__)
            return "unknown", "apply_outcome_uncertain"
        if not isinstance(result, ApplyResult):
            return "unknown", "apply_outcome_uncertain"
        return "applied", "applied_by_connector"

    def _finish(self, action_id: UUID, claim_id: UUID, state: str, reason: str) -> ExecutionResult:
        with self._database.transaction() as conn:
            recorded = repositories.finish_action(
                conn, action_id=action_id, claim_id=claim_id, state=state, reason=reason
            )
            if recorded != "recorded":
                # Recovery already declared the outcome unknown. That stands; keep what this
                # worker observed as evidence for a human to reconcile.
                repositories.append_audit_event(
                    conn,
                    event_type="action.outcome_after_recovery",
                    actor_type="system",
                    action_id=action_id,
                    metadata={"observed": state, "reason": reason, "claim_id": str(claim_id)},
                )
        if recorded != "recorded":
            logger.warning("action %s outcome %s arrived after recovery", action_id, state)
            return ExecutionResult(
                action_id=action_id, outcome="unknown", reason="outcome_not_recorded"
            )
        outcome: ExecutionOutcome = state  # type: ignore[assignment]
        return ExecutionResult(action_id=action_id, outcome=outcome, reason=reason)

    def _invalidate(self, action_id: UUID, state: str, reason: str) -> ExecutionResult:
        with self._database.transaction() as conn:
            outcome = repositories.invalidate_action(
                conn, action_id=action_id, state=state, reason=reason
            )
        logger.info("action %s not executed: %s (%s)", action_id, reason, outcome)
        if outcome == state:
            return ExecutionResult(action_id=action_id, outcome=state, reason=reason)  # type: ignore[arg-type]
        return ExecutionResult(action_id=action_id, outcome="not_claimable", reason=None)

    def _unclaimed(self, action_id: UUID, outcome: str) -> ExecutionResult:
        with self._database.transaction() as conn:
            row = repositories.get_action(conn, action_id)
        reason = None if row is None else row.state_reason
        if outcome in ("expired", "stale"):
            return ExecutionResult(action_id=action_id, outcome=outcome, reason=reason)  # type: ignore[arg-type]
        return ExecutionResult(action_id=action_id, outcome="not_claimable", reason=None)
