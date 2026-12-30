"""B4.1: the plan size limit and hash agree with the B1 table the plan will be stored in."""

import secrets
from datetime import UTC, datetime, timedelta

import pytest
from psycopg import errors

from sentinel.db import repositories
from sentinel.db.database import Database
from sentinel.plans.models import MAX_PLAN_BYTES, load_plan, seal_plan
from tests.unit.test_plan_integrity import body_of_size

pytestmark = pytest.mark.integration


def _store(database: Database, canonical: bytes) -> tuple[bytes, bytes]:
    with database.transaction() as conn:
        principal = repositories.add_principal(conn, name=f"agent-{secrets.token_hex(4)}")
        token = repositories.add_agent_token(
            conn,
            principal_id=principal.id,
            token_hash=secrets.token_bytes(32),
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
        action = repositories.add_action(
            conn,
            principal_id=principal.id,
            token_id=token.id,
            connector="fake",
            tool="fake.set_status",
            plan_canonical=canonical,
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
    with database.transaction() as conn:
        stored = repositories.get_action(conn, action.id)
    assert stored is not None
    return stored.plan_canonical, stored.plan_hash


def test_the_largest_allowed_plan_round_trips_through_postgresql(database: Database) -> None:
    plan = seal_plan(body_of_size(MAX_PLAN_BYTES))

    canonical, stored_hash = _store(database, plan.body.canonical_bytes())

    assert stored_hash.hex() == plan.plan_hash
    assert load_plan(canonical, stored_hash.hex()) == plan


def test_postgresql_refuses_one_byte_more(database: Database) -> None:
    oversized = body_of_size(MAX_PLAN_BYTES + 1).canonical_bytes()
    with pytest.raises(errors.CheckViolation, match="actions_plan_size"):
        _store(database, oversized)
