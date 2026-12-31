"""B5: one apply attempt per action under concurrency, crashes and late workers."""

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from typing import Any
from uuid import UUID

import psycopg
import pytest

from sentinel.actions.executor import Executor
from sentinel.db import repositories
from sentinel.db.database import Database
from tests.integration.conftest import Server
from tests.integration.lifecycle_support import (
    Scenario,
    SimulatedCrash,
    new_operator,
    scenario,
)

pytestmark = pytest.mark.integration

Conn = psycopg.Connection[Any]


def _state(superuser: Conn, action_id: UUID) -> tuple[str, str | None]:
    row = superuser.execute(
        "SELECT state, state_reason FROM sentinel.actions WHERE id = %s", (action_id,)
    ).fetchone()
    assert row is not None
    return row[0], row[1]


def _claims(superuser: Conn, action_id: UUID) -> int:
    row = superuser.execute(
        "SELECT count(*) FROM sentinel.audit_events"
        " WHERE action_id = %s AND event_type = 'action.claimed'",
        (action_id,),
    ).fetchone()
    assert row is not None
    return int(row[0])


def test_simultaneous_claims_have_exactly_one_winner(
    server: Server, migrated_database: str, database: Database, superuser: Conn
) -> None:
    """Many connections call the claim function at the same moment."""
    action_id = scenario(database, "allow").submit().action_id
    workers = 8
    barrier = threading.Barrier(workers)

    def claim() -> str:
        with server.connect(migrated_database, server.app) as conn:
            barrier.wait()
            return repositories.claim_action(conn, action_id=action_id, lease_seconds=60).outcome

    with ThreadPoolExecutor(workers) as pool:
        outcomes = list(pool.map(lambda _: claim(), range(workers)))

    assert sorted(outcomes) == ["claimed"] + ["not_claimable"] * (workers - 1)
    assert _claims(superuser, action_id) == 1
    assert _state(superuser, action_id) == ("applying", None)


def test_concurrent_executors_apply_at_most_once(database: Database, superuser: Conn) -> None:
    run = scenario(database, "allow")
    record_id = run.store.add()
    action_id = run.submit(record_id=record_id).action_id
    workers = 6
    barrier = threading.Barrier(workers)

    def execute() -> str:
        executor = Executor(database=database, catalogue=run.catalogue, policy=run.policy)
        barrier.wait()
        return executor.execute(action_id).outcome

    with ThreadPoolExecutor(workers) as pool:
        outcomes = list(pool.map(lambda _: execute(), range(workers)))

    assert outcomes.count("applied") == 1
    assert run.store.apply_calls == 1
    assert run.store.records[record_id].version == 2
    assert _claims(superuser, action_id) == 1


def test_a_second_worker_cannot_start_while_the_first_applies(
    database: Database, superuser: Conn
) -> None:
    run = scenario(database, "allow")
    action_id = run.submit().action_id
    run.store.mode = "block"
    first = Executor(database=database, catalogue=run.catalogue, policy=run.policy)

    with ThreadPoolExecutor(1) as pool:
        running = pool.submit(first.execute, action_id)
        assert run.store.entered_apply.wait(10)
        second = Executor(database=database, catalogue=run.catalogue, policy=run.policy)
        assert second.execute(action_id).outcome == "not_claimable"
        run.store.release.set()
        assert running.result(timeout=30).outcome == "applied"

    assert run.store.apply_calls == 1


def _crash_after_claim(run: Scenario, lease: timedelta) -> UUID:
    action_id = run.submit().action_id
    run.store.mode = "crash"
    executor = Executor(
        database=run.database, catalogue=run.catalogue, policy=run.policy, lease=lease
    )
    with pytest.raises(SimulatedCrash):
        executor.execute(action_id)
    return action_id


def test_crash_after_claim_leaves_applying_until_the_lease_passes(
    database: Database, superuser: Conn
) -> None:
    run = scenario(database, "allow")
    action_id = _crash_after_claim(run, timedelta(seconds=60))
    executor = Executor(database=database, catalogue=run.catalogue, policy=run.policy)

    assert _state(superuser, action_id) == ("applying", None)
    assert executor.recover_abandoned() == 0  # lease not yet passed
    assert executor.execute(action_id).outcome == "not_claimable"
    assert run.store.apply_calls == 1


def test_abandoned_action_becomes_unknown_and_is_never_retried(
    database: Database, superuser: Conn
) -> None:
    run = scenario(database, "allow")
    action_id = _crash_after_claim(run, timedelta(seconds=1))
    time.sleep(2)
    run.store.mode = "normal"
    executor = Executor(database=database, catalogue=run.catalogue, policy=run.policy)

    assert executor.recover_abandoned() >= 1
    assert _state(superuser, action_id) == ("unknown", "lease_expired")
    assert executor.execute(action_id).outcome == "not_claimable"
    assert executor.recover_abandoned() == 0 or _state(superuser, action_id)[0] == "unknown"
    assert run.store.apply_calls == 1


def test_a_late_worker_cannot_overwrite_unknown(database: Database, superuser: Conn) -> None:
    run = scenario(database, "allow")
    action_id = run.submit().action_id
    with database.transaction() as conn:
        claim = repositories.claim_action(conn, action_id=action_id, lease_seconds=1)
    assert claim.claim_id is not None
    time.sleep(2)
    with database.transaction() as conn:
        assert repositories.recover_abandoned_actions(conn, limit=100) >= 1

    for outcome in ("applied", "failed", "stale", "unknown"):
        with database.transaction() as conn:
            assert (
                repositories.finish_action(
                    conn,
                    action_id=action_id,
                    claim_id=claim.claim_id,
                    state=outcome,
                    reason="applied_by_connector",
                )
                == "not_claim_holder"
            )
    assert _state(superuser, action_id) == ("unknown", "lease_expired")


def test_a_late_executor_records_evidence_but_not_the_state(
    database: Database, superuser: Conn
) -> None:
    run = scenario(database, "allow")
    record_id = run.store.add()
    action_id = run.submit(record_id=record_id).action_id
    run.store.mode = "block"
    executor = Executor(
        database=database, catalogue=run.catalogue, policy=run.policy, lease=timedelta(seconds=1)
    )

    with ThreadPoolExecutor(1) as pool:
        running = pool.submit(executor.execute, action_id)
        assert run.store.entered_apply.wait(10)
        time.sleep(2)
        assert executor.recover_abandoned() >= 1
        run.store.release.set()
        result = running.result(timeout=30)

    assert (result.outcome, result.reason) == ("unknown", "outcome_not_recorded")
    assert _state(superuser, action_id) == ("unknown", "lease_expired")
    assert run.store.records[record_id].status == "closed"  # the target did change
    evidence = superuser.execute(
        "SELECT metadata ->> 'observed' FROM sentinel.audit_events"
        " WHERE action_id = %s AND event_type = 'action.outcome_after_recovery'",
        (action_id,),
    ).fetchone()
    assert evidence == ("applied",)


def test_another_workers_claim_id_cannot_finish(database: Database, superuser: Conn) -> None:
    run = scenario(database, "allow")
    action_id = run.submit().action_id
    with database.transaction() as conn:
        repositories.claim_action(conn, action_id=action_id, lease_seconds=60)
    with database.transaction() as conn:
        assert (
            repositories.finish_action(
                conn,
                action_id=action_id,
                claim_id=action_id,
                state="applied",
                reason="applied_by_connector",
            )
            == "not_claim_holder"
        )
    assert _state(superuser, action_id) == ("applying", None)


def test_simultaneous_decisions_record_exactly_one(
    server: Server, migrated_database: str, database: Database, superuser: Conn
) -> None:
    """Several operators approve or reject the same pending action at the same moment."""
    submitted = scenario(database, "approve").submit()
    workers = 6
    operators = [new_operator(database) for _ in range(workers)]
    barrier = threading.Barrier(workers)

    def decide(index: int) -> str:
        decision = "approved" if index % 2 == 0 else "rejected"
        with server.connect(migrated_database, server.app) as conn:
            barrier.wait()
            return repositories.decide_action(
                conn,
                action_id=submitted.action_id,
                plan_hash=bytes.fromhex(submitted.plan_hash),
                operator_id=operators[index].id,
                decision=decision,  # type: ignore[arg-type]
                valid_seconds=600 if decision == "approved" else None,
            )

    with ThreadPoolExecutor(workers) as pool:
        outcomes = list(pool.map(decide, range(workers)))

    winners = [o for o in outcomes if o in ("approved", "rejected")]
    assert len(winners) == 1
    assert outcomes.count("not_pending") == workers - 1
    rows = superuser.execute(
        "SELECT decision FROM sentinel.approvals WHERE action_id = %s", (submitted.action_id,)
    ).fetchall()
    assert rows == [(winners[0],)]
    assert _state(superuser, submitted.action_id)[0] == winners[0]


def _race_claim_and_cancel(
    server: Server, migrated_database: str, action_id: UUID, operator_id: UUID
) -> tuple[str, str]:
    barrier = threading.Barrier(2)

    def claim() -> str:
        with server.connect(migrated_database, server.app) as conn:
            barrier.wait()
            return repositories.claim_action(conn, action_id=action_id, lease_seconds=60).outcome

    def cancel() -> str:
        with server.connect(migrated_database, server.app) as conn:
            barrier.wait()
            return repositories.cancel_action(conn, action_id=action_id, operator_id=operator_id)

    with ThreadPoolExecutor(2) as pool:
        claimed = pool.submit(claim)
        cancelled = pool.submit(cancel)
        return claimed.result(timeout=30), cancelled.result(timeout=30)


def test_a_claim_and_a_cancellation_cannot_both_succeed(
    server: Server, migrated_database: str, database: Database, superuser: Conn
) -> None:
    for _ in range(5):
        action_id = scenario(database, "allow").submit().action_id
        operator = new_operator(database)

        outcomes = _race_claim_and_cancel(server, migrated_database, action_id, operator.id)

        assert outcomes in (("claimed", "not_cancellable"), ("not_claimable", "cancelled"))
        state = _state(superuser, action_id)[0]
        assert state == ("applying" if outcomes[0] == "claimed" else "cancelled")
