"""B5: the operator CLI for reviewing, approving, rejecting, cancelling and sweeping actions.

The CLI is a trusted component until B8: ``--operator`` names an operator record and is never
taken from agent input.
"""

import secrets
import time
from datetime import timedelta
from typing import Any
from uuid import UUID

import psycopg
import pytest

from sentinel import cli
from sentinel.actions.executor import Executor
from sentinel.actions.store import database_now, persist_plan
from sentinel.db.database import Database
from sentinel.plans.planner import plan_tool_call
from tests.integration.conftest import Server
from tests.integration.lifecycle_support import SimulatedCrash, scenario

pytestmark = pytest.mark.integration

Conn = psycopg.Connection[Any]


@pytest.fixture
def cli_env(monkeypatch: pytest.MonkeyPatch, server: Server, migrated_database: str) -> None:
    for name, value in {
        "SENTINEL_DB_HOST": server.host,
        "SENTINEL_DB_PORT": str(server.port),
        "SENTINEL_DB_NAME": migrated_database,
        "SENTINEL_DB_SSLMODE": "disable",
        "SENTINEL_DB_APP_PASSWORD": server.app.password.get_secret_value(),
    }.items():
        monkeypatch.setenv(name, value)


def _field(out: str, name: str) -> str:
    return next(line.split()[-1] for line in out.splitlines() if line.startswith(f"{name}:"))


def _register(capsys: pytest.CaptureFixture[str]) -> tuple[str, UUID]:
    name = f"op-{secrets.token_hex(4)}"
    assert cli.main(["register-operator", name]) == 0
    out, _ = capsys.readouterr()
    return name, UUID(_field(out, "operator_id"))


def _state(superuser: Conn, action_id: UUID) -> tuple[str, str | None]:
    row = superuser.execute(
        "SELECT state, state_reason FROM sentinel.actions WHERE id = %s", (action_id,)
    ).fetchone()
    assert row is not None
    return row[0], row[1]


def test_review_then_approve_the_exact_hash(
    cli_env: None, capsys: pytest.CaptureFixture[str], database: Database, superuser: Conn
) -> None:
    name, operator_id = _register(capsys)
    run = scenario(database, "approve")
    submitted = run.submit()
    action = str(submitted.action_id)

    assert cli.main(["show-action", action]) == 0
    out, _ = capsys.readouterr()
    assert out.isascii()
    assert _field(out, "state") == "pending"
    assert _field(out, "plan_hash") == submitted.plan_hash
    assert '"tool": "ledger.set_status"' in out

    wrong = "0" * 64
    assert cli.main(["approve-action", action, wrong, "--operator", name]) == 1
    assert "plan_hash_mismatch" in capsys.readouterr().err
    assert _state(superuser, submitted.action_id)[0] == "pending"

    assert cli.main(["approve-action", action, submitted.plan_hash, "--operator", name]) == 0
    assert f"approved by {name}" in capsys.readouterr().out
    assert _state(superuser, submitted.action_id) == ("approved", "approved_by_operator")
    approver = superuser.execute(
        "SELECT approver_id, expires_at - decided_at FROM sentinel.approvals WHERE action_id = %s",
        (submitted.action_id,),
    ).fetchone()
    assert approver is not None
    assert approver[0] == operator_id
    assert approver[1] <= timedelta(minutes=60)

    # A second decision on the same action is refused.
    assert cli.main(["reject-action", action, submitted.plan_hash, "--operator", name]) == 1
    assert "not_pending" in capsys.readouterr().err

    result = Executor(database=database, catalogue=run.catalogue, policy=run.policy).execute(
        submitted.action_id
    )
    assert result.outcome == "applied"


def test_reject_and_cancel(
    cli_env: None, capsys: pytest.CaptureFixture[str], database: Database, superuser: Conn
) -> None:
    name, operator_id = _register(capsys)
    pending = scenario(database, "approve").submit()
    assert (
        cli.main(
            [
                "reject-action",
                str(pending.action_id),
                pending.plan_hash,
                "--operator",
                str(operator_id),
            ]
        )
        == 0
    )
    assert _state(superuser, pending.action_id) == ("rejected", "rejected_by_operator")

    planned = scenario(database, "allow").submit()
    assert cli.main(["cancel-action", str(planned.action_id), "--operator", name]) == 0
    assert _state(superuser, planned.action_id)[0] == "cancelled"
    assert cli.main(["cancel-action", str(planned.action_id), "--operator", name]) == 1
    assert "not_cancellable" in capsys.readouterr().err


def test_revoked_and_unknown_operators_cannot_decide(
    cli_env: None, capsys: pytest.CaptureFixture[str], database: Database, superuser: Conn
) -> None:
    name, operator_id = _register(capsys)
    submitted = scenario(database, "approve").submit()
    action = str(submitted.action_id)

    assert cli.main(["revoke-operator", str(operator_id)]) == 0
    assert cli.main(["revoke-operator", str(operator_id)]) == 0
    out, _ = capsys.readouterr()
    assert "revoked at" in out and "already revoked at" in out

    assert cli.main(["approve-action", action, submitted.plan_hash, "--operator", name]) == 1
    assert "revoked" in capsys.readouterr().err
    assert cli.main(["approve-action", action, submitted.plan_hash, "--operator", "nobody"]) == 1
    assert "No such operator" in capsys.readouterr().err
    assert cli.main(["revoke-operator", "00000000-0000-0000-0000-000000000000"]) == 1
    assert "No such operator" in capsys.readouterr().err
    assert _state(superuser, submitted.action_id)[0] == "pending"


def test_invalid_input_is_refused(
    cli_env: None, capsys: pytest.CaptureFixture[str], database: Database
) -> None:
    name, _ = _register(capsys)
    submitted = scenario(database, "approve").submit()
    action = str(submitted.action_id)

    assert cli.main(["register-operator", name]) == 1
    assert "already exists" in capsys.readouterr().err
    assert cli.main(["register-operator", "Not A Name"]) == 1
    assert "operator names must match" in capsys.readouterr().err
    assert (
        cli.main(["approve-action", action, submitted.plan_hash.upper(), "--operator", name]) == 1
    )
    assert "plan_hash_invalid" in capsys.readouterr().err
    assert cli.main(["show-action", "00000000-0000-0000-0000-000000000000"]) == 1
    assert "No such action" in capsys.readouterr().err

    for argv in (
        ["approve-action", action, submitted.plan_hash],  # no operator
        ["approve-action", action, submitted.plan_hash, "--operator", name, "--valid-minutes", "0"],
        [
            "approve-action",
            action,
            submitted.plan_hash,
            "--operator",
            name,
            "--valid-minutes",
            "1441",
        ],
        ["recover-actions", "--limit", "0"],
        ["expire-actions", "--limit", "1001"],
    ):
        with pytest.raises(SystemExit) as exited:
            cli.main(argv)
        assert exited.value.code == 2


def test_sweeps(
    cli_env: None, capsys: pytest.CaptureFixture[str], database: Database, superuser: Conn
) -> None:
    # An action that will expire unclaimed.
    waiting = scenario(database, "approve")
    plan = plan_tool_call(
        catalogue=waiting.catalogue,
        policy=waiting.policy,
        agent=waiting.agent,
        tool="ledger.set_status",
        arguments={"record_id": waiting.store.add(), "status": "closed"},
        created_at=database_now(database) - timedelta(seconds=298),
        lifetime=timedelta(minutes=5),
    )
    expiring = persist_plan(database=database, catalogue=waiting.catalogue, plan=plan)

    # An action whose worker died after claiming it.
    crashed = scenario(database, "allow")
    crashed.store.mode = "crash"
    abandoned = crashed.submit()
    executor = Executor(
        database=database,
        catalogue=crashed.catalogue,
        policy=crashed.policy,
        lease=timedelta(seconds=1),
    )
    with pytest.raises(SimulatedCrash):
        executor.execute(abandoned.action_id)
    time.sleep(3)

    assert cli.main(["expire-actions"]) == 0
    assert cli.main(["recover-actions", "--limit", "1000"]) == 0
    out, _ = capsys.readouterr()
    assert int(_field(out, "marked expired")) >= 1
    assert int(_field(out, "marked unknown")) >= 1
    assert _state(superuser, expiring.action_id) == ("expired", "plan_expired")
    assert _state(superuser, abandoned.action_id) == ("unknown", "lease_expired")
    assert crashed.store.apply_calls == 1
