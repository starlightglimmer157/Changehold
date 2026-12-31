"""B5: persistence, approval, revalidation and execution outcomes, against real PostgreSQL.

Every test inspects stored rows, audit events and the test connector's records, not only return
values.
"""

import hashlib
import json
import secrets
import time
from datetime import timedelta
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest

from sentinel.actions import approval, operators
from sentinel.actions.errors import (
    ActionIntegrityError,
    ActionRejectedError,
    DecisionRefusedError,
    OperatorInactiveError,
    OperatorNotFoundError,
    SensitiveDataGateError,
)
from sentinel.actions.executor import Executor
from sentinel.actions.models import TrustedOperator
from sentinel.actions.store import database_now, load_action, persist_plan, submit_tool_call
from sentinel.connectors.catalogue import ToolCatalogue
from sentinel.connectors.fake import FakeConnector, demo_store
from sentinel.db import repositories
from sentinel.db.database import Database
from sentinel.identity import service
from sentinel.plans.errors import PolicyDeniedError
from sentinel.plans.planner import plan_tool_call
from sentinel.policy.loader import parse_policy
from tests.integration.lifecycle_support import (
    LedgerStore,
    Scenario,
    ledger_catalogue,
    new_operator,
    policy_for,
    scenario,
)

pytestmark = pytest.mark.integration

Conn = psycopg.Connection[Any]


def _row(superuser: Conn, action_id: UUID) -> dict[str, Any]:
    cur = superuser.execute(
        "SELECT state, state_reason, requires_approval, claim_id FROM sentinel.actions"
        " WHERE id = %s",
        (action_id,),
    )
    values = cur.fetchone()
    assert values is not None
    return dict(zip([c.name for c in cur.description or ()], values, strict=True))


def _events(superuser: Conn, action_id: UUID) -> list[str]:
    rows = superuser.execute(
        "SELECT event_type FROM sentinel.audit_events WHERE action_id = %s ORDER BY created_at, id",
        (action_id,),
    ).fetchall()
    return [r[0] for r in rows]


def _executor(run: Scenario, **kwargs: Any) -> Executor:
    return Executor(
        database=run.database,
        catalogue=kwargs.pop("catalogue", run.catalogue),
        policy=kwargs.pop("policy", run.policy),
        **kwargs,
    )


def _approve(run: Scenario, submitted: Any, operator: TrustedOperator | None = None) -> None:
    approval.approve_action(
        run.database,
        operator or new_operator(run.database),
        submitted.action_id,
        submitted.plan_hash,
    )


# --- Persistence ------------------------------------------------------------------------------


def test_allow_stores_a_planned_action_derived_from_the_plan(
    database: Database, superuser: Conn
) -> None:
    run = scenario(database, "allow")
    submitted = run.submit()

    loaded = load_action(database, submitted.action_id)
    body = loaded.plan.body
    assert submitted.state == "planned"
    assert loaded.row.plan_canonical == body.canonical_bytes()
    assert loaded.row.plan_hash == hashlib.sha256(loaded.row.plan_canonical).digest()
    assert (loaded.row.principal_id, loaded.row.token_id) == (
        run.agent.principal_id,
        run.agent.token_id,
    )
    assert (loaded.row.connector, loaded.row.tool) == ("ledger", "ledger.set_status")
    assert loaded.row.expires_at == body.expires_at
    assert _row(superuser, submitted.action_id)["requires_approval"] is False
    assert _events(superuser, submitted.action_id) == ["action.created"]


def test_approve_stores_a_pending_action(database: Database, superuser: Conn) -> None:
    submitted = scenario(database, "approve").submit()
    row = _row(superuser, submitted.action_id)
    assert (submitted.state, row["requires_approval"]) == ("pending", True)


def test_deny_stores_nothing(database: Database, superuser: Conn) -> None:
    run = scenario(database, "deny")
    before = superuser.execute("SELECT count(*) FROM sentinel.actions").fetchone()
    with pytest.raises(PolicyDeniedError):
        run.submit()
    assert superuser.execute("SELECT count(*) FROM sentinel.actions").fetchone() == before


@pytest.mark.parametrize("declaration", [None, False])
def test_tools_must_declare_their_plan_data_safe_to_store(
    database: Database, superuser: Conn, declaration: bool | None
) -> None:
    store = LedgerStore()
    run = scenario(database, "allow")
    run.catalogue = ledger_catalogue(store, safe_to_store=declaration)
    run.store = store
    before = superuser.execute("SELECT count(*) FROM sentinel.actions").fetchone()

    with pytest.raises(SensitiveDataGateError, match="not declared"):
        run.submit()
    assert superuser.execute("SELECT count(*) FROM sentinel.actions").fetchone() == before


def _plan(run: Scenario, **kwargs: Any) -> Any:
    return plan_tool_call(
        catalogue=run.catalogue,
        policy=run.policy,
        agent=run.agent,
        tool="ledger.set_status",
        arguments={"record_id": run.store.add(), "status": "closed"},
        created_at=kwargs.pop("created_at", database_now(run.database)),
        **kwargs,
    )


def test_create_rejects_bytes_that_do_not_match_the_hash(database: Database) -> None:
    plan = _plan(scenario(database, "allow"))
    canonical = plan.body.canonical_bytes()
    with (
        database.transaction() as conn,
        pytest.raises(psycopg.errors.InvalidParameterValue, match="plan_hash_mismatch"),
    ):
        repositories.create_action(
            conn,
            plan_canonical=canonical.replace(b"closed", b"archiv"),
            plan_hash=bytes.fromhex(plan.plan_hash),
        )


@pytest.mark.parametrize(
    ("mutate", "code"),
    [
        (lambda d: d.update(format="sentinel.plan/2"), "plan_format_unsupported"),
        (lambda d: d["policy"].update(decision="deny"), "plan_not_executable"),
        (lambda d: d.update(effect_class="read"), "plan_not_executable"),
        (lambda d: d.update(tool="other.set_status"), "plan_fields_invalid"),
        (lambda d: d["agent"].update(principal_id="not-a-uuid"), "plan_fields_invalid"),
        (lambda d: d["agent"].update(token_id=str(uuid4())), "agent_inactive"),
        (
            lambda d: d.update(created_at="2020-01-01T00:00:00.000000Z"),
            "plan_created_at_out_of_range",
        ),
    ],
)
def test_create_derives_and_checks_every_column_from_the_bytes(
    database: Database, mutate: Any, code: str
) -> None:
    """Even bytes that bypass the Python checks cannot create an inconsistent action."""
    document = json.loads(_plan(scenario(database, "allow")).body.canonical_bytes())
    mutate(document)
    data = json.dumps(document, separators=(",", ":")).encode()
    with (
        database.transaction() as conn,
        pytest.raises(psycopg.errors.InvalidParameterValue, match=code),
    ):
        repositories.create_action(
            conn, plan_canonical=data, plan_hash=hashlib.sha256(data).digest()
        )


def test_create_rejects_an_expired_plan(database: Database) -> None:
    run = scenario(database, "allow")
    old = database_now(database) - timedelta(minutes=4)
    plan = _plan(run, created_at=old, lifetime=timedelta(minutes=1))
    with pytest.raises(ActionRejectedError, match="plan_expired"):
        persist_plan(database=database, catalogue=run.catalogue, plan=plan)


def test_create_rejects_a_revoked_token(database: Database) -> None:
    run = scenario(database, "allow")
    plan = _plan(run)
    service.revoke_token(database, run.agent.token_id)
    with pytest.raises(ActionRejectedError, match="agent_inactive"):
        persist_plan(database=database, catalogue=run.catalogue, plan=plan)


_TAMPERABLE = {"tool", "connector", "expires_at", "requires_approval", "state", "plan_canonical"}


def _tamper(superuser: Conn, action_id: UUID, **values: Any) -> None:
    """A privileged write that skips triggers, as a superuser or replica session could.

    CHECK constraints still apply, so related columns must be changed together.
    """
    assert set(values) <= _TAMPERABLE
    assignments = ", ".join(f"{column} = %s" for column in values)
    with superuser.transaction():
        superuser.execute("SET LOCAL session_replication_role = replica")
        superuser.execute(
            f"UPDATE sentinel.actions SET {assignments} WHERE id = %s",  # noqa: S608
            (*values.values(), action_id),
        )


@pytest.mark.parametrize(
    ("decision", "values"),
    [
        ("approve", {"tool": "ledger.delete_record"}),
        ("approve", {"tool": "ledger2.set_status", "connector": "ledger2"}),
        ("approve", {"expires_at": "2999-01-01T00:00:00Z"}),
        # An approve plan disguised as an allow plan, to skip the human.
        ("approve", {"state": "planned", "requires_approval": False}),
    ],
    ids=["tool", "connector", "expiry", "skip-approval"],
)
def test_tampered_columns_are_detected_and_never_executed(
    database: Database, superuser: Conn, decision: str, values: dict[str, Any]
) -> None:
    run = scenario(database, decision)
    submitted = run.submit()
    if "state" not in values:
        _approve(run, submitted)
    _tamper(superuser, submitted.action_id, **values)

    with pytest.raises(ActionIntegrityError):
        _executor(run).execute(submitted.action_id)
    assert run.store.apply_calls == 0
    assert _row(superuser, submitted.action_id)["state"] == "stale"


def test_rewritten_plan_bytes_are_detected_by_the_creation_record(
    database: Database, superuser: Conn
) -> None:
    """A superuser can rewrite the bytes (the hash column follows), but not the audit event."""
    run = scenario(database, "allow")
    submitted = run.submit()
    original = load_action(database, submitted.action_id).row.plan_canonical
    forged = original.replace(b'"status":"closed"', b'"status":"archived"')
    assert forged != original
    _tamper(superuser, submitted.action_id, plan_canonical=forged)

    with pytest.raises(ActionIntegrityError):
        _executor(run).execute(submitted.action_id)
    assert run.store.apply_calls == 0


# --- Approval ---------------------------------------------------------------------------------


def test_valid_approval_binds_the_operator_and_hash(database: Database, superuser: Conn) -> None:
    run = scenario(database, "approve")
    submitted = run.submit()
    operator = new_operator(database)

    approval.approve_action(database, operator, submitted.action_id, submitted.plan_hash)

    row = superuser.execute(
        "SELECT approver_id, encode(plan_hash, 'hex'), decision, expires_at > decided_at"
        " FROM sentinel.approvals WHERE action_id = %s",
        (submitted.action_id,),
    ).fetchone()
    assert row == (operator.id, submitted.plan_hash, "approved", True)
    assert _row(superuser, submitted.action_id)["state"] == "approved"
    assert _events(superuser, submitted.action_id) == ["action.created", "action.approved"]


def test_approval_for_a_different_hash_is_refused(database: Database, superuser: Conn) -> None:
    run = scenario(database, "approve")
    submitted = run.submit()
    other = run.submit()

    with pytest.raises(DecisionRefusedError, match="plan_hash_mismatch"):
        approval.approve_action(
            database, new_operator(database), submitted.action_id, other.plan_hash
        )
    assert _row(superuser, submitted.action_id)["state"] == "pending"


def test_an_agent_cannot_approve(database: Database, superuser: Conn) -> None:
    run = scenario(database, "approve")
    submitted = run.submit()

    # An agent's principal id is not an operator; nor is any identifier an agent might send.
    for claimed in (str(run.agent.principal_id), run.agent.principal_name):
        with pytest.raises(OperatorNotFoundError):
            operators.load_trusted_operator(database, claimed)
    forged = TrustedOperator(id=run.agent.principal_id, name=run.agent.principal_name)
    with pytest.raises(DecisionRefusedError, match="operator_inactive"):
        approval.approve_action(database, forged, submitted.action_id, submitted.plan_hash)
    assert _row(superuser, submitted.action_id)["state"] == "pending"


def test_allowed_actions_cannot_be_approved(database: Database, superuser: Conn) -> None:
    submitted = scenario(database, "allow").submit()
    with pytest.raises(DecisionRefusedError, match="not_pending"):
        approval.approve_action(
            database, new_operator(database), submitted.action_id, submitted.plan_hash
        )
    assert _row(superuser, submitted.action_id)["state"] == "planned"


def test_duplicate_and_contradictory_decisions_are_refused(
    database: Database, superuser: Conn
) -> None:
    run = scenario(database, "approve")
    submitted = run.submit()
    first, second = new_operator(database), new_operator(database)
    approval.approve_action(database, first, submitted.action_id, submitted.plan_hash)

    with pytest.raises(DecisionRefusedError, match="not_pending"):
        approval.approve_action(database, second, submitted.action_id, submitted.plan_hash)
    with pytest.raises(DecisionRefusedError, match="not_pending"):
        approval.reject_action(database, second, submitted.action_id, submitted.plan_hash)
    count = superuser.execute(
        "SELECT count(*) FROM sentinel.approvals WHERE action_id = %s", (submitted.action_id,)
    ).fetchone()
    assert count == (1,)


def test_rejection_is_terminal_and_prevents_execution(database: Database, superuser: Conn) -> None:
    run = scenario(database, "approve")
    submitted = run.submit()
    approval.reject_action(
        database, new_operator(database), submitted.action_id, submitted.plan_hash
    )

    result = _executor(run).execute(submitted.action_id)

    assert result.outcome == "not_claimable"
    assert run.store.apply_calls == 0
    assert _row(superuser, submitted.action_id)["state"] == "rejected"


def test_revoked_operator_cannot_approve(database: Database, superuser: Conn) -> None:
    run = scenario(database, "approve")
    submitted = run.submit()
    operator = new_operator(database)
    operators.revoke_operator(database, operator.id)

    with pytest.raises(OperatorInactiveError):
        operators.load_trusted_operator(database, operator.name)
    with pytest.raises(DecisionRefusedError, match="operator_inactive"):
        approval.approve_action(database, operator, submitted.action_id, submitted.plan_hash)
    assert _row(superuser, submitted.action_id)["state"] == "pending"


def test_approval_after_expiry_is_refused_and_expires_the_action(
    database: Database, superuser: Conn
) -> None:
    run = scenario(database, "approve")
    plan = _plan(
        run,
        created_at=database_now(database) - timedelta(seconds=298),
        lifetime=timedelta(minutes=5),
    )
    submitted = persist_plan(database=database, catalogue=run.catalogue, plan=plan)
    time.sleep(3)

    with pytest.raises(DecisionRefusedError, match="expired"):
        approval.approve_action(
            database, new_operator(database), submitted.action_id, submitted.plan_hash
        )
    assert _row(superuser, submitted.action_id)["state"] == "expired"


def test_operator_revoked_after_approving_invalidates_the_approval(
    database: Database, superuser: Conn
) -> None:
    run = scenario(database, "approve")
    submitted = run.submit()
    operator = new_operator(database)
    approval.approve_action(database, operator, submitted.action_id, submitted.plan_hash)
    operators.revoke_operator(database, operator.id)

    result = _executor(run).execute(submitted.action_id)

    assert (result.outcome, result.reason) == ("stale", "approver_revoked")
    assert run.store.apply_calls == 0


def test_expired_approval_does_not_authorize(database: Database, superuser: Conn) -> None:
    run = scenario(database, "approve")
    submitted = run.submit()
    approval.approve_action(
        database,
        new_operator(database),
        submitted.action_id,
        submitted.plan_hash,
        valid_for=timedelta(seconds=1),
    )
    time.sleep(2)

    result = _executor(run).execute(submitted.action_id)

    assert (result.outcome, result.reason) == ("expired", "approval_expired")
    assert run.store.apply_calls == 0


def test_agents_cancel_only_their_own_actions(database: Database, superuser: Conn) -> None:
    run = scenario(database, "approve")
    submitted = run.submit()
    stranger = scenario(database, "approve").agent

    with pytest.raises(DecisionRefusedError, match="not_found"):
        approval.cancel_action_as_agent(database, stranger, submitted.action_id)
    approval.cancel_action_as_agent(database, run.agent, submitted.action_id)

    assert _row(superuser, submitted.action_id)["state"] == "cancelled"
    assert _executor(run).execute(submitted.action_id).outcome == "not_claimable"


# --- Execution outcomes -----------------------------------------------------------------------


def test_allowed_action_is_applied_without_an_approval(database: Database, superuser: Conn) -> None:
    run = scenario(database, "allow")
    record_id = run.store.add()
    submitted = run.submit(record_id=record_id)

    result = _executor(run).execute(submitted.action_id)

    assert (result.outcome, result.reason) == ("applied", "applied_by_connector")
    assert run.store.records[record_id].status == "closed"
    assert run.store.apply_calls == 1
    assert repositories_approval(superuser, submitted.action_id) is None
    assert _events(superuser, submitted.action_id) == [
        "action.created",
        "action.claimed",
        "action.applied",
    ]


def repositories_approval(superuser: Conn, action_id: UUID) -> Any:
    return superuser.execute(
        "SELECT id FROM sentinel.approvals WHERE action_id = %s", (action_id,)
    ).fetchone()


def test_pending_action_is_not_executed(database: Database, superuser: Conn) -> None:
    run = scenario(database, "approve")
    submitted = run.submit()
    assert _executor(run).execute(submitted.action_id).outcome == "not_claimable"
    assert run.store.apply_calls == 0
    assert _row(superuser, submitted.action_id)["state"] == "pending"


def test_approved_action_is_applied_once(database: Database, superuser: Conn) -> None:
    run = scenario(database, "approve")
    record_id = run.store.add()
    submitted = run.submit(record_id=record_id)
    _approve(run, submitted)
    executor = _executor(run)

    assert executor.execute(submitted.action_id).outcome == "applied"
    assert executor.execute(submitted.action_id).outcome == "not_claimable"
    assert run.store.apply_calls == 1
    assert run.store.records[record_id].status == "closed"


@pytest.mark.parametrize(
    ("mode", "outcome", "reason", "changed"),
    [
        ("fail", "failed", "apply_failed", False),
        ("concurrent_write", "stale", "precondition_failed", False),
        ("uncertain", "unknown", "apply_outcome_uncertain", True),
    ],
)
def test_apply_outcomes_are_classified(
    database: Database, superuser: Conn, mode: Any, outcome: str, reason: str, changed: bool
) -> None:
    run = scenario(database, "allow")
    record_id = run.store.add()
    submitted = run.submit(record_id=record_id)
    run.store.mode = mode

    result = _executor(run).execute(submitted.action_id)

    assert (result.outcome, result.reason) == (outcome, reason)
    assert (run.store.records[record_id].status == "closed") is changed
    row = _row(superuser, submitted.action_id)
    assert (row["state"], row["state_reason"]) == (outcome, reason)
    # Never retried: a second call cannot claim it again.
    assert _executor(run).execute(submitted.action_id).outcome == "not_claimable"
    assert run.store.apply_calls == 1


def test_the_fake_connector_cannot_apply_and_says_so(database: Database, superuser: Conn) -> None:
    """B4's development connector has no apply; the action fails, nothing pretends to succeed."""
    agent = scenario(database, "allow").agent
    catalogue = ToolCatalogue([FakeConnector(demo_store())])
    policy = parse_policy(
        f"version: 1\nrevision: f\nrules:\n  - id: f\n    agents: [{agent.principal_name}]\n"
        "    tools: [fake.set_status]\n    decision: allow\n".encode()
    )
    submitted = submit_tool_call(
        database=database,
        catalogue=catalogue,
        policy=policy,
        agent=agent,
        tool="fake.set_status",
        arguments={"record_id": "rec-0001", "status": "closed"},
    )

    result = Executor(database=database, catalogue=catalogue, policy=policy).execute(
        submitted.action_id
    )

    assert (result.outcome, result.reason) == ("failed", "apply_unavailable")
    assert _row(superuser, submitted.action_id)["state"] == "failed"


# --- Revalidation before claiming -------------------------------------------------------------


def _assert_not_applied(
    run: Scenario, superuser: Conn, action_id: UUID, state: str, reason: str
) -> None:
    result = _executor(run).execute(action_id)
    assert (result.outcome, result.reason) == (state, reason)
    assert run.store.apply_calls == 0
    row = _row(superuser, action_id)
    assert (row["state"], row["state_reason"], row["claim_id"]) == (state, reason, None)


def test_token_revoked_after_planning(database: Database, superuser: Conn) -> None:
    run = scenario(database, "approve")
    submitted = run.submit()
    _approve(run, submitted)
    service.revoke_token(database, run.agent.token_id)
    _assert_not_applied(run, superuser, submitted.action_id, "stale", "agent_inactive")


def test_principal_revoked_after_planning(database: Database, superuser: Conn) -> None:
    run = scenario(database, "allow")
    submitted = run.submit()
    superuser.execute(
        "UPDATE sentinel.principals SET revoked_at = now() WHERE id = %s", (run.agent.principal_id,)
    )
    _assert_not_applied(run, superuser, submitted.action_id, "stale", "agent_inactive")


@pytest.mark.parametrize(
    ("original", "current"),
    [("approve", "deny"), ("allow", "approve"), ("allow", "deny"), ("allow", "allow")],
)
def test_any_policy_change_makes_the_action_stale(
    database: Database, superuser: Conn, original: str, current: str
) -> None:
    run = scenario(database, original)
    submitted = run.submit()
    if original == "approve":
        _approve(run, submitted)
    # Same decision, different bytes: still a different policy (strict digest equality).
    run.policy = policy_for(run.agent, current, revision="t2")
    _assert_not_applied(run, superuser, submitted.action_id, "stale", "policy_changed")


def test_tool_schema_change_makes_the_action_stale(database: Database, superuser: Conn) -> None:
    run = scenario(database, "allow")
    submitted = run.submit()
    run.catalogue = ledger_catalogue(run.store, schema_version=2)
    _assert_not_applied(run, superuser, submitted.action_id, "stale", "tool_changed")


def test_removed_connector_makes_the_action_stale(database: Database, superuser: Conn) -> None:
    run = scenario(database, "allow")
    submitted = run.submit()
    run.catalogue = ToolCatalogue([])
    _assert_not_applied(run, superuser, submitted.action_id, "stale", "tool_unavailable")


@pytest.mark.parametrize("change", ["record_changed", "record_removed"])
def test_target_drift_makes_the_action_stale(
    database: Database, superuser: Conn, change: str
) -> None:
    run = scenario(database, "allow")
    record_id = run.store.add()
    submitted = run.submit(record_id=record_id)
    if change == "record_changed":
        run.store.records[record_id].version += 1
    else:
        del run.store.records[record_id]
    _assert_not_applied(run, superuser, submitted.action_id, "stale", "target_changed")


def test_expired_plan_is_never_executed(database: Database, superuser: Conn) -> None:
    run = scenario(database, "allow")
    plan = _plan(
        run,
        created_at=database_now(database) - timedelta(seconds=298),
        lifetime=timedelta(minutes=5),
    )
    submitted = persist_plan(database=database, catalogue=run.catalogue, plan=plan)
    time.sleep(3)
    _assert_not_applied(run, superuser, submitted.action_id, "expired", "plan_expired")


def test_expiry_sweep_expires_unclaimed_actions(database: Database, superuser: Conn) -> None:
    run = scenario(database, "approve")
    plan = _plan(
        run,
        created_at=database_now(database) - timedelta(seconds=298),
        lifetime=timedelta(minutes=5),
    )
    submitted = persist_plan(database=database, catalogue=run.catalogue, plan=plan)
    time.sleep(3)

    assert _executor(run).expire_due() >= 1

    assert _row(superuser, submitted.action_id)["state"] == "expired"
    assert "action.expired" in _events(superuser, submitted.action_id)


def test_audit_trail_holds_no_arguments(database: Database, superuser: Conn) -> None:
    run = scenario(database, "approve")
    marker = run.store.add()
    submitted = run.submit(record_id=marker)
    _approve(run, submitted)
    _executor(run).execute(submitted.action_id)

    rows = superuser.execute(
        "SELECT metadata::text FROM sentinel.audit_events WHERE action_id = %s",
        (submitted.action_id,),
    ).fetchall()
    assert rows and all(marker not in r[0] and "closed" not in r[0] for r in rows)
    assert all(submitted.plan_hash in r[0] for r in rows)


def test_reason_codes_are_fixed_words(database: Database) -> None:
    run = scenario(database, "allow")
    submitted = run.submit()
    with database.transaction() as conn, pytest.raises(psycopg.errors.CheckViolation):
        repositories.invalidate_action(
            conn,
            action_id=submitted.action_id,
            state="stale",
            reason="free text: " + secrets.token_hex(4),
        )
