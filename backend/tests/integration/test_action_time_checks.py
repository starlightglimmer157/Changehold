"""B5: expiry, approval validity and leases are measured against the current time.

PostgreSQL's ``now()`` is the start of the current transaction. A lifecycle function that
compared against it would act on a clock that had already moved on whenever its transaction
waited for a row lock or simply ran for a while: it could claim a plan that had expired in the
meantime, or give an approval or lease a start time that is too early.

These tests make a runtime-role transaction begin before a deadline and then wait for a row lock
until after it. Only the lock holder is a privileged (owner) connection, because the runtime
role has no UPDATE privilege and cannot take a row lock itself. Everything under test runs as
the runtime role through the application's pool, against a real PostgreSQL.
"""

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any
from uuid import UUID

import psycopg
import pytest

from sentinel.actions import approval
from sentinel.actions.models import SubmittedAction
from sentinel.actions.store import database_now, persist_plan
from sentinel.db import repositories
from sentinel.db.database import Database
from sentinel.plans.planner import plan_tool_call
from tests.integration.lifecycle_support import Scenario, new_operator, scenario

pytestmark = pytest.mark.integration

Conn = psycopg.Connection[Any]

# How long the row lock is held beyond the deadline, and how far ahead deadlines are set. The
# transaction under test must begin before its deadline, so the lead leaves room for slow setup.
LEAD = 4
MARGIN = timedelta(seconds=0.5)


def _clock(conn: Conn) -> datetime:
    row = conn.execute("SELECT clock_timestamp()").fetchone()
    assert row is not None
    value: datetime = row[0]
    return value


def _wait_until(conn: Conn, moment: datetime) -> None:
    while (remaining := (moment - _clock(conn)).total_seconds()) > 0:
        time.sleep(min(0.2, remaining))


def _expiring_in(run: Scenario, seconds: int) -> SubmittedAction:
    """Store a plan that expires about ``seconds`` from now.

    Plans live at least a minute and ``create_action`` accepts a ``created_at`` at most five
    minutes old, so the plan is created already most of the way through a five-minute life.
    """
    plan = plan_tool_call(
        catalogue=run.catalogue,
        policy=run.policy,
        agent=run.agent,
        tool="ledger.set_status",
        arguments={"record_id": run.store.add(), "status": "closed"},
        created_at=database_now(run.database) - timedelta(seconds=300 - seconds),
        lifetime=timedelta(minutes=5),
    )
    return persist_plan(database=run.database, catalogue=run.catalogue, plan=plan)


def _plan_expiry(superuser: Conn, action_id: UUID) -> datetime:
    row = superuser.execute(
        "SELECT expires_at FROM sentinel.actions WHERE id = %s", (action_id,)
    ).fetchone()
    assert row is not None
    value: datetime = row[0]
    return value


def _state(superuser: Conn, action_id: UUID) -> tuple[str, str | None]:
    row = superuser.execute(
        "SELECT state, state_reason FROM sentinel.actions WHERE id = %s", (action_id,)
    ).fetchone()
    assert row is not None
    return row[0], row[1]


@dataclass(frozen=True)
class Attempt:
    started: datetime  # now() of the runtime-role transaction: the time it began
    finished: datetime  # the real time once the lifecycle function had returned
    value: Any  # what the lifecycle function returned


def _run_behind_a_lock(
    owner: Conn,
    database: Database,
    action_id: UUID,
    release_at: datetime,
    call: Callable[[Conn], Any],
) -> Attempt:
    """Run ``call`` in a runtime-role transaction that must wait for the action's row lock.

    The owner holds ``FOR UPDATE`` on the action until ``release_at``, so the transaction begins
    first and the lifecycle function only gets the lock afterwards.
    """
    result: dict[str, Any] = {}
    begun = threading.Event()

    def work() -> None:
        try:
            with database.transaction() as conn:
                result["started"] = conn.execute("SELECT now()").fetchone()[0]  # type: ignore[index]
                begun.set()
                result["value"] = call(conn)
                result["finished"] = _clock(conn)
        except BaseException as error:  # reported to the test thread below
            result["error"] = error
        finally:
            begun.set()

    with owner.transaction():
        owner.execute("SELECT 1 FROM sentinel.actions WHERE id = %s FOR UPDATE", (action_id,))
        worker = threading.Thread(target=work)
        worker.start()
        assert begun.wait(10)
        _wait_until(owner, release_at)
        assert worker.is_alive(), "the lifecycle function should still be waiting for the lock"
    worker.join(30)
    assert not worker.is_alive()
    if "error" in result:
        raise result["error"]
    return Attempt(result["started"], result["finished"], result["value"])


def _claim(action_id: UUID, lease_seconds: int = 60) -> Callable[[Conn], Any]:
    return lambda conn: repositories.claim_action(
        conn, action_id=action_id, lease_seconds=lease_seconds
    )


# --- Plan expiry ------------------------------------------------------------------------------


def test_a_claim_that_waited_for_a_lock_past_plan_expiry_is_refused(
    database: Database, owner: Conn, superuser: Conn
) -> None:
    run = scenario(database, "allow")
    submitted = _expiring_in(run, LEAD)
    expires_at = _plan_expiry(superuser, submitted.action_id)

    attempt = _run_behind_a_lock(
        owner, database, submitted.action_id, expires_at + MARGIN, _claim(submitted.action_id)
    )

    # The transaction began while the plan was valid; once it held the lock, the plan had expired.
    assert attempt.started < expires_at < attempt.finished
    assert attempt.value.outcome == "expired"
    assert attempt.value.claim_id is None
    assert _state(superuser, submitted.action_id) == ("expired", "plan_expired")


def test_a_decision_that_waited_for_a_lock_past_plan_expiry_is_refused(
    database: Database, owner: Conn, superuser: Conn
) -> None:
    run = scenario(database, "approve")
    submitted = _expiring_in(run, LEAD)
    operator = new_operator(database)
    expires_at = _plan_expiry(superuser, submitted.action_id)

    attempt = _run_behind_a_lock(
        owner,
        database,
        submitted.action_id,
        expires_at + MARGIN,
        lambda conn: repositories.decide_action(
            conn,
            action_id=submitted.action_id,
            plan_hash=bytes.fromhex(submitted.plan_hash),
            operator_id=operator.id,
            decision="approved",
            valid_seconds=600,
        ),
    )

    assert attempt.started < expires_at < attempt.finished
    assert attempt.value == "expired"
    assert _state(superuser, submitted.action_id) == ("expired", "plan_expired")
    count = superuser.execute(
        "SELECT count(*) FROM sentinel.approvals WHERE action_id = %s", (submitted.action_id,)
    ).fetchone()
    assert count == (0,)


# --- Approval validity ------------------------------------------------------------------------


def test_a_claim_that_waited_for_a_lock_past_approval_expiry_is_refused(
    database: Database, owner: Conn, superuser: Conn
) -> None:
    run = scenario(database, "approve")
    submitted = run.submit()
    approval.approve_action(
        database,
        new_operator(database),
        submitted.action_id,
        submitted.plan_hash,
        valid_for=timedelta(seconds=LEAD),
    )
    row = superuser.execute(
        "SELECT expires_at FROM sentinel.approvals WHERE action_id = %s", (submitted.action_id,)
    ).fetchone()
    assert row is not None
    approval_expires_at: datetime = row[0]

    attempt = _run_behind_a_lock(
        owner,
        database,
        submitted.action_id,
        approval_expires_at + MARGIN,
        _claim(submitted.action_id),
    )

    assert attempt.started < approval_expires_at < attempt.finished
    assert attempt.value.outcome == "expired"
    assert _state(superuser, submitted.action_id) == ("expired", "approval_expired")


def test_approval_validity_runs_from_the_decision_not_from_the_transaction_start(
    database: Database, owner: Conn, superuser: Conn
) -> None:
    run = scenario(database, "approve")
    submitted = run.submit()
    operator = new_operator(database)

    attempt = _run_behind_a_lock(
        owner,
        database,
        submitted.action_id,
        _clock(owner) + timedelta(seconds=3),
        lambda conn: repositories.decide_action(
            conn,
            action_id=submitted.action_id,
            plan_hash=bytes.fromhex(submitted.plan_hash),
            operator_id=operator.id,
            decision="approved",
            valid_seconds=60,
        ),
    )

    assert attempt.value == "approved"
    row = superuser.execute(
        "SELECT expires_at FROM sentinel.approvals WHERE action_id = %s", (submitted.action_id,)
    ).fetchone()
    assert row is not None
    # Sixty seconds from when the decision was recorded, which is after the three-second wait.
    remaining = row[0] - attempt.finished
    assert timedelta(seconds=59) <= remaining <= timedelta(seconds=60)


# --- Agent token expiry at the claim ----------------------------------------------------------


def test_a_claim_that_waited_for_a_lock_past_token_expiry_is_refused(
    database: Database, owner: Conn, superuser: Conn
) -> None:
    run = scenario(database, "allow")
    submitted = run.submit()
    # Issued tokens last at least five minutes, so shorten this one as the owner.
    row = owner.execute(
        "UPDATE sentinel.agent_tokens SET expires_at = clock_timestamp() + %s"
        " WHERE id = %s RETURNING expires_at",
        (timedelta(seconds=LEAD), run.agent.token_id),
    ).fetchone()
    assert row is not None
    token_expires_at: datetime = row[0]

    attempt = _run_behind_a_lock(
        owner,
        database,
        submitted.action_id,
        token_expires_at + MARGIN,
        _claim(submitted.action_id),
    )

    assert attempt.started < token_expires_at < attempt.finished
    assert attempt.value.outcome == "stale"
    assert _state(superuser, submitted.action_id) == ("stale", "agent_inactive")


# --- Claim lease ------------------------------------------------------------------------------


def test_a_lease_starts_when_the_claim_is_recorded_not_when_its_transaction_began(
    database: Database, owner: Conn, superuser: Conn
) -> None:
    run = scenario(database, "allow")
    submitted = run.submit()
    release_at = _clock(owner) + timedelta(seconds=3)

    attempt = _run_behind_a_lock(
        owner, database, submitted.action_id, release_at, _claim(submitted.action_id)
    )

    claim = attempt.value
    assert claim.outcome == "claimed"
    row = superuser.execute(
        "SELECT claimed_at FROM sentinel.actions WHERE id = %s", (submitted.action_id,)
    ).fetchone()
    assert row is not None
    assert row[0] >= release_at  # recorded after the wait, not at the transaction start
    remaining = claim.lease_expires_at - attempt.finished
    assert timedelta(seconds=59) <= remaining <= timedelta(seconds=60)


# --- Sweeps -----------------------------------------------------------------------------------


def test_recovery_sees_leases_that_expired_after_its_transaction_began(
    database: Database, superuser: Conn
) -> None:
    run = scenario(database, "allow")
    submitted = run.submit()
    with database.transaction() as conn:
        claim = repositories.claim_action(conn, action_id=submitted.action_id, lease_seconds=1)
    assert claim.outcome == "claimed"
    assert claim.lease_expires_at is not None

    with database.transaction() as conn:
        began = conn.execute("SELECT now()").fetchone()
        assert began is not None and began[0] < claim.lease_expires_at
        _wait_until(conn, claim.lease_expires_at + MARGIN)  # the lease ends inside this transaction
        recovered = repositories.recover_abandoned_actions(conn, limit=1000)

    assert recovered >= 1
    assert _state(superuser, submitted.action_id) == ("unknown", "lease_expired")


def test_recovery_leaves_a_live_lease_alone(database: Database, superuser: Conn) -> None:
    run = scenario(database, "allow")
    submitted = run.submit()
    with database.transaction() as conn:
        repositories.claim_action(conn, action_id=submitted.action_id, lease_seconds=600)

    with database.transaction() as conn:
        repositories.recover_abandoned_actions(conn, limit=1000)

    assert _state(superuser, submitted.action_id) == ("applying", None)


def test_the_expiry_sweep_sees_plans_that_expired_after_its_transaction_began(
    database: Database, superuser: Conn
) -> None:
    run = scenario(database, "approve")
    submitted = _expiring_in(run, LEAD)
    expires_at = _plan_expiry(superuser, submitted.action_id)

    with database.transaction() as conn:
        began = conn.execute("SELECT now()").fetchone()
        assert began is not None and began[0] < expires_at
        _wait_until(conn, expires_at + MARGIN)  # the plan expires inside this transaction
        expired = repositories.expire_due_actions(conn, limit=1000)

    assert expired >= 1
    assert _state(superuser, submitted.action_id) == ("expired", "plan_expired")


def test_the_expiry_sweep_leaves_a_live_plan_alone(database: Database, superuser: Conn) -> None:
    submitted = scenario(database, "approve").submit()

    with database.transaction() as conn:
        repositories.expire_due_actions(conn, limit=1000)

    assert _state(superuser, submitted.action_id) == ("pending", None)
