"""The plan size limit and hash agree with the table the plan is stored in.

Since B5 the runtime role stores plans only through ``sentinel.create_action``, which needs a
real agent and a recent ``created_at``, so the padded plans are built from a real one.
"""

from datetime import UTC, datetime

import pytest
from psycopg import errors

from sentinel.actions.store import database_now
from sentinel.db import repositories
from sentinel.db.database import Database
from sentinel.plans.models import MAX_PLAN_BYTES, PlanBody, load_plan, seal_plan
from sentinel.plans.planner import plan_tool_call
from tests.integration.lifecycle_support import scenario
from tests.unit.test_plan_integrity import body_of_size

pytestmark = pytest.mark.integration


def _real_body(database: Database) -> PlanBody:
    run = scenario(database, "approve")
    plan = plan_tool_call(
        catalogue=run.catalogue,
        policy=run.policy,
        agent=run.agent,
        tool="ledger.set_status",
        arguments={"record_id": run.store.add(), "status": "closed"},
        created_at=database_now(database),
    )
    return plan.body


def _store(database: Database, canonical: bytes, plan_hash: bytes) -> tuple[bytes, bytes]:
    with database.transaction() as conn:
        action_id = repositories.create_action(conn, plan_canonical=canonical, plan_hash=plan_hash)
    with database.transaction() as conn:
        stored = repositories.get_action(conn, action_id)
    assert stored is not None
    return stored.plan_canonical, stored.plan_hash


def test_the_largest_allowed_plan_round_trips_through_postgresql(database: Database) -> None:
    plan = seal_plan(body_of_size(MAX_PLAN_BYTES, _real_body(database)))
    canonical = plan.body.canonical_bytes()
    assert len(canonical) == MAX_PLAN_BYTES

    stored_canonical, stored_hash = _store(database, canonical, bytes.fromhex(plan.plan_hash))

    assert stored_hash.hex() == plan.plan_hash
    assert load_plan(stored_canonical, stored_hash.hex()) == plan


def test_postgresql_refuses_one_byte_more(database: Database) -> None:
    import hashlib  # noqa: PLC0415

    oversized = body_of_size(MAX_PLAN_BYTES + 1, _real_body(database)).canonical_bytes()
    with pytest.raises(errors.InvalidParameterValue, match="plan_too_large"):
        _store(database, oversized, hashlib.sha256(oversized).digest())


def test_created_at_is_the_database_clock(database: Database) -> None:
    before = database_now(database)
    body = _real_body(database)
    assert before <= body.created_at <= datetime.now(UTC)
