"""Storing plans as actions, and loading them back with every integrity check.

Storing: the plan's tool must declare its plan data safe to store, the plan must round-trip
through ``load_plan``, and PostgreSQL derives every action column from the plan bytes.

Loading: the row's bytes must hash to the row's hash, decode to a canonical plan, agree with
every duplicated column, and match the hash in the append-only ``action.created`` audit event.
"""

from collections.abc import Mapping
from datetime import timedelta
from typing import Any
from uuid import UUID

from psycopg import errors

from sentinel.actions.errors import (
    ActionIntegrityError,
    ActionNotFoundError,
    ActionRejectedError,
    SensitiveDataGateError,
)
from sentinel.actions.models import LoadedAction, SubmittedAction
from sentinel.connectors.catalogue import ToolCatalogue
from sentinel.db import repositories
from sentinel.db.database import Database
from sentinel.db.models import Action
from sentinel.identity.schemas import AuthenticatedAgent
from sentinel.plans.errors import PlanError
from sentinel.plans.models import Plan, load_plan
from sentinel.plans.planner import DEFAULT_PLAN_LIFETIME, plan_tool_call
from sentinel.policy.models import Policy


def database_now(database: Database) -> Any:
    with database.transaction() as conn:
        return repositories.transaction_now(conn)


def submit_tool_call(
    *,
    database: Database,
    catalogue: ToolCatalogue,
    policy: Policy,
    agent: AuthenticatedAgent,
    tool: str,
    arguments: Mapping[str, Any],
    lifetime: timedelta = DEFAULT_PLAN_LIFETIME,
) -> SubmittedAction:
    """Plan a tool call and store it as an action. ``deny`` raises and stores nothing.

    The plan's ``created_at`` is PostgreSQL's clock. Planning runs outside any transaction, so
    no database transaction is held while the connector reads the target.
    """
    plan = plan_tool_call(
        catalogue=catalogue,
        policy=policy,
        agent=agent,
        tool=tool,
        arguments=arguments,
        created_at=database_now(database),
        lifetime=lifetime,
    )
    return persist_plan(database=database, catalogue=catalogue, plan=plan)


def persist_plan(*, database: Database, catalogue: ToolCatalogue, plan: Plan) -> SubmittedAction:
    _, definition = catalogue.tool(plan.body.tool)
    if definition.plan_data_safe_to_store is not True:
        raise SensitiveDataGateError(
            f"{definition.name} has not declared its plan data safe to store; nothing was stored"
        )
    canonical = plan.body.canonical_bytes()
    load_plan(canonical, plan.plan_hash)  # the exact bytes stored must load back as this plan
    try:
        with database.transaction() as conn:
            action_id = repositories.create_action(
                conn, plan_canonical=canonical, plan_hash=bytes.fromhex(plan.plan_hash)
            )
            row = repositories.get_action(conn, action_id)
    except errors.InvalidParameterValue as error:
        raise ActionRejectedError(error.diag.message_primary or "invalid") from None
    if row is None:
        raise RuntimeError("created action not found")
    return SubmittedAction(action_id=action_id, plan_hash=plan.plan_hash, state=row.state)


def verify_row(row: Action, created_hash: str | None) -> Plan:
    """The plan a row stores, after checking that every duplicated value agrees with it.

    Comparisons are explicit and typed (UUIDs, strings, aware datetimes, booleans, hex digests),
    never model equality, which treats ``1`` and ``True`` alike.
    """
    stored_hash = row.plan_hash.hex()
    try:
        plan = load_plan(row.plan_canonical, stored_hash)
    except PlanError:
        raise ActionIntegrityError("the stored plan does not verify") from None
    body = plan.body
    checks = {
        "creation record": created_hash is not None and created_hash == stored_hash,
        "principal_id": row.principal_id == body.agent.principal_id,
        "token_id": row.token_id == body.agent.token_id,
        "connector": type(row.connector) is str and row.connector == body.connector,
        "tool": type(row.tool) is str and row.tool == body.tool,
        "expires_at": row.expires_at == body.expires_at,
        "requires_approval": row.requires_approval is (body.policy.decision == "approve"),
        "decision": body.policy.decision in ("allow", "approve"),
    }
    failed = sorted(name for name, ok in checks.items() if not ok)
    if failed:
        raise ActionIntegrityError(f"stored action disagrees with its plan: {', '.join(failed)}")
    return plan


def load_action(database: Database, action_id: UUID) -> LoadedAction:
    with database.transaction() as conn:
        row = repositories.get_action(conn, action_id)
        created_hash = repositories.get_created_plan_hash(conn, action_id)
    if row is None:
        raise ActionNotFoundError("No such action")
    return LoadedAction(row=row, plan=verify_row(row, created_hash))
