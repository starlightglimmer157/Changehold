"""The three identities: what bootstrap creates and what each role may do."""

from collections.abc import Callable
from typing import Any

import psycopg
import pytest
from psycopg import errors

from sentinel.db.database import Database
from tests.integration.conftest import Server

pytestmark = pytest.mark.integration

Conn = psycopg.Connection[Any]


def _scalar(conn: Conn, query: Any, params: Any = None) -> Any:
    row = conn.execute(query, params).fetchone()
    assert row is not None
    return row[0]


def test_bootstrap_creates_unprivileged_login_roles(superuser: Conn) -> None:
    rows = superuser.execute(
        "SELECT rolname, rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolreplication,"
        " rolbypassrls FROM pg_roles WHERE rolname IN ('sentinel_app', 'sentinel_migrator')"
        " ORDER BY rolname"
    ).fetchall()

    assert rows == [
        ("sentinel_app", True, False, False, False, False, False),
        ("sentinel_migrator", True, False, False, False, False, False),
    ]


def test_bootstrap_stores_only_scram_verifiers(superuser: Conn, server: Server) -> None:
    rows = superuser.execute(
        "SELECT rolname, rolpassword FROM pg_authid"
        " WHERE rolname IN ('sentinel_app', 'sentinel_migrator')"
    ).fetchall()

    for _, stored in rows:
        assert stored.startswith("SCRAM-SHA-256$")
        assert server.app.password.get_secret_value() not in stored
        assert server.migrator.password.get_secret_value() not in stored


def test_bootstrap_is_idempotent(server: Server, fresh_database: str) -> None:
    log = server.bootstrap(fresh_database)

    assert "updated role sentinel_app" in log
    assert "updated role sentinel_migrator" in log


def test_bootstrap_repairs_an_over_privileged_role(server: Server, fresh_database: str) -> None:
    with server.connect(fresh_database, server.superuser) as conn:
        conn.execute("ALTER ROLE sentinel_app CREATEDB CREATEROLE")
    server.bootstrap(fresh_database)
    with server.connect(fresh_database, server.superuser) as conn:
        assert (
            _scalar(
                conn,
                "SELECT rolcreatedb OR rolcreaterole FROM pg_roles WHERE rolname = 'sentinel_app'",
            )
            is False
        )


def test_public_cannot_connect_or_create_temp_tables(superuser: Conn) -> None:
    assert (
        _scalar(superuser, "SELECT has_database_privilege('public', current_database(), 'CONNECT')")
        is False
    )
    assert (
        _scalar(superuser, "SELECT has_database_privilege('public', current_database(), 'TEMP')")
        is False
    )


def test_migrator_owns_the_schema(superuser: Conn) -> None:
    assert (
        _scalar(
            superuser, "SELECT nspowner::regrole::text FROM pg_namespace WHERE nspname = 'sentinel'"
        )
        == "sentinel_migrator"
    )


def _runtime(database: Database, query: Any, params: Any = None) -> None:
    with database.transaction() as conn:
        conn.execute(query, params)


@pytest.mark.parametrize(
    "query",
    [
        "UPDATE sentinel.principals SET revoked_at = now()",
        "UPDATE sentinel.agent_tokens SET revoked_at = now()",
        "UPDATE sentinel.actions SET state = 'approved'",
        "UPDATE sentinel.approvals SET decision = 'approved'",
        "UPDATE sentinel.audit_events SET event_type = 'x'",
        "DELETE FROM sentinel.principals",
        "DELETE FROM sentinel.audit_events",
        "TRUNCATE sentinel.audit_events",
        "TRUNCATE sentinel.actions",
        "SELECT * FROM sentinel.alembic_version",
        "CREATE TABLE sentinel.extra (id int)",
        "CREATE TABLE public.extra (id int)",
        "CREATE TEMP TABLE extra (id int)",
        "DROP TABLE sentinel.audit_events",
        "ALTER TABLE sentinel.audit_events DISABLE TRIGGER audit_events_append_only",
    ],
)
def test_runtime_role_is_denied(database: Database, query: Any) -> None:
    with pytest.raises(errors.InsufficientPrivilege):
        _runtime(database, query)


def test_runtime_role_cannot_grant_itself_more(database: Database) -> None:
    # Without grant rights PostgreSQL only warns ("no privileges were granted"), so check the
    # outcome rather than expecting an error.
    with database.transaction() as conn:
        conn.execute("GRANT UPDATE, DELETE ON sentinel.audit_events TO sentinel_app")
        granted = _scalar(
            conn,
            "SELECT has_table_privilege('sentinel_app', 'sentinel.audit_events', 'UPDATE')"
            " OR has_table_privilege('sentinel_app', 'sentinel.audit_events', 'DELETE')",
        )
    assert granted is False


@pytest.mark.parametrize(
    "query",
    [
        # Identifiers, timestamps and initial state are assigned by PostgreSQL only.
        "INSERT INTO sentinel.principals (id, name) VALUES (gen_random_uuid(), 'chosen-id')",
        "INSERT INTO sentinel.principals (name, created_at) VALUES ('backdated', now())",
        "INSERT INTO sentinel.principals (name, revoked_at) VALUES ('pre-revoked', now())",
        "INSERT INTO sentinel.actions (state) VALUES ('approved')",
        "INSERT INTO sentinel.approvals (decided_at) VALUES (now())",
        "INSERT INTO sentinel.audit_events (created_at) VALUES (now())",
    ],
)
def test_runtime_role_cannot_choose_trusted_columns(database: Database, query: Any) -> None:
    with pytest.raises(errors.InsufficientPrivilege):
        _runtime(database, query)


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE sentinel.audit_events SET event_type = 'tampered'",
        "DELETE FROM sentinel.audit_events",
        "TRUNCATE sentinel.audit_events",
    ],
)
def test_audit_events_are_append_only_even_for_the_owner(owner: Conn, statement: Any) -> None:
    owner.execute(
        "INSERT INTO sentinel.audit_events (event_type, actor_type) VALUES ('x', 'system')"
    )
    count: Callable[[], Any] = lambda: _scalar(owner, "SELECT count(*) FROM sentinel.audit_events")  # noqa: E731
    before = count()

    with pytest.raises(errors.RaiseException, match="append-only"):
        owner.execute(statement)

    assert count() == before
