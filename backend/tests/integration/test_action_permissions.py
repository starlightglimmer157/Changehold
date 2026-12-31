"""B5: the runtime role can change actions and approvals only through the lifecycle functions,
and the state machine holds even for the owning role."""

from typing import Any

import psycopg
import pytest
from psycopg import errors

from sentinel.db.database import Database
from tests.integration.lifecycle_support import scenario

pytestmark = pytest.mark.integration

Conn = psycopg.Connection[Any]

FUNCTIONS = [
    "revoke_operator(uuid)",
    "create_action(bytea, bytea)",
    "decide_action(uuid, bytea, uuid, text, integer)",
    "invalidate_action(uuid, text, text)",
    "cancel_action(uuid, uuid, uuid)",
    "claim_action(uuid, integer)",
    "finish_action(uuid, uuid, text, text)",
    "recover_abandoned_actions(integer)",
    "expire_due_actions(integer)",
]


def _runtime(database: Database, query: Any, params: Any = None) -> None:
    with database.transaction() as conn:
        conn.execute(query, params)


@pytest.mark.parametrize(
    "query",
    [
        "INSERT INTO sentinel.actions (principal_id, token_id, connector, tool, plan_canonical,"
        " expires_at) VALUES (gen_random_uuid(), gen_random_uuid(), 'x', 'x.y', '{}', now())",
        "INSERT INTO sentinel.approvals (action_id, plan_hash, decision, operator_id,"
        " approver_id, expires_at) VALUES (gen_random_uuid(), '\\x00', 'approved', 'x',"
        " gen_random_uuid(), now())",
        "UPDATE sentinel.actions SET state = 'approved'",
        "UPDATE sentinel.actions SET claim_id = gen_random_uuid()",
        "UPDATE sentinel.approvals SET expires_at = now()",
        "UPDATE sentinel.operators SET revoked_at = NULL",
        "DELETE FROM sentinel.actions",
        "DELETE FROM sentinel.approvals",
        "DELETE FROM sentinel.operators",
        "SELECT sentinel.record_action_event(gen_random_uuid(), 'x', 'system', NULL, NULL,"
        " NULL, '{}')",
        "ALTER TABLE sentinel.actions DISABLE TRIGGER actions_guard",
        "CREATE OR REPLACE FUNCTION sentinel.claim_action(p_action uuid, p_lease_seconds integer)"
        " RETURNS TABLE (outcome text, claim_id uuid, lease_expires_at timestamptz)"
        " LANGUAGE sql AS 'SELECT ''claimed'', NULL::uuid, NULL::timestamptz'",
    ],
)
def test_runtime_role_cannot_bypass_the_lifecycle(database: Database, query: Any) -> None:
    with pytest.raises(errors.InsufficientPrivilege):
        _runtime(database, query)


def test_runtime_role_has_no_direct_write_privileges(superuser: Conn) -> None:
    rows = superuser.execute(
        "SELECT table_name, privilege_type FROM information_schema.role_table_grants"
        " WHERE grantee = 'sentinel_app' AND table_name IN ('actions', 'approvals')"
        " AND privilege_type <> 'SELECT'"
        " UNION SELECT table_name, privilege_type FROM information_schema.column_privileges"
        " WHERE grantee = 'sentinel_app' AND table_name IN ('actions', 'approvals')"
        " AND privilege_type <> 'SELECT'"
    ).fetchall()
    assert rows == []


@pytest.mark.parametrize("signature", FUNCTIONS)
def test_lifecycle_functions_are_narrowly_granted(superuser: Conn, signature: str) -> None:
    row = superuser.execute(
        "SELECT p.prosecdef, p.proowner::regrole::text, p.proconfig,"
        " has_function_privilege('sentinel_app', p.oid, 'EXECUTE'),"
        " has_function_privilege('public', p.oid, 'EXECUTE')"
        " FROM pg_proc p WHERE p.oid = %s::regprocedure",
        (f"sentinel.{signature}",),
    ).fetchone()
    assert row == (True, "sentinel_migrator", ["search_path=pg_catalog, pg_temp"], True, False)


def test_internal_helper_is_not_executable_by_the_runtime_role(superuser: Conn) -> None:
    row = superuser.execute(
        "SELECT has_function_privilege('sentinel_app',"
        " 'sentinel.record_action_event(uuid, text, text, uuid, uuid, uuid, jsonb)', 'EXECUTE')"
    ).fetchone()
    assert row == (False,)


@pytest.mark.parametrize(
    ("start", "target"),
    [
        ("planned", "approved"),  # allow is not a human approval
        ("planned", "applied"),
        ("planned", "pending"),
        ("pending", "applying"),  # approval cannot be skipped
        ("pending", "applied"),
        ("pending", "planned"),
    ],
)
def test_the_owner_cannot_make_forbidden_transitions(
    database: Database, owner: Conn, start: str, target: str
) -> None:
    decision = "allow" if start == "planned" else "approve"
    action_id = scenario(database, decision).submit().action_id
    with pytest.raises(errors.Error):
        owner.execute("UPDATE sentinel.actions SET state = %s WHERE id = %s", (target, action_id))


@pytest.mark.parametrize("terminal", ["cancelled", "expired", "stale"])
def test_terminal_states_never_become_executable_again(
    database: Database, owner: Conn, terminal: str
) -> None:
    action_id = scenario(database, "allow").submit().action_id
    owner.execute(
        "UPDATE sentinel.actions SET state = %s, state_reason = 'test' WHERE id = %s",
        (terminal, action_id),
    )
    for target in ("planned", "approved", "applying", "applied"):
        with pytest.raises(errors.RaiseException, match="not allowed"):
            owner.execute(
                "UPDATE sentinel.actions SET state = %s WHERE id = %s", (target, action_id)
            )


@pytest.mark.parametrize("column", ["tool", "token_id", "expires_at", "requires_approval"])
def test_plan_columns_are_immutable_for_the_owner(
    database: Database, owner: Conn, column: str
) -> None:
    action_id = scenario(database, "allow").submit().action_id
    values = {
        "tool": "ledger.other",
        "token_id": None,
        "expires_at": "2999-01-01T00:00:00Z",
        "requires_approval": True,
    }
    with pytest.raises(errors.Error):
        owner.execute(
            f"UPDATE sentinel.actions SET {column} = %s, state = 'stale' WHERE id = %s",  # noqa: S608
            (values[column], action_id),
        )


def test_the_database_rejects_planned_rows_that_require_approval(owner: Conn) -> None:
    with pytest.raises(errors.CheckViolation, match="actions_approval_matches_state"):
        owner.execute(
            "INSERT INTO sentinel.actions (principal_id, token_id, connector, tool,"
            " plan_canonical, expires_at, state, requires_approval)"
            " SELECT t.principal_id, t.id, 'x', 'x.y', '{}', now() + interval '1 hour',"
            " 'planned', true FROM sentinel.agent_tokens t LIMIT 1"
        )
