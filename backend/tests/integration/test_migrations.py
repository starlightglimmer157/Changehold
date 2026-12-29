from typing import Any

import psycopg
import pytest

from tests.integration.conftest import Server

pytestmark = pytest.mark.integration

TABLES = {"principals", "agent_tokens", "actions", "approvals", "audit_events"}
HEAD = "0002"


def _tables(conn: psycopg.Connection[Any]) -> set[str]:
    rows = conn.execute("SELECT tablename FROM pg_tables WHERE schemaname = 'sentinel'").fetchall()
    return {row[0] for row in rows}


def _version(conn: psycopg.Connection[Any]) -> list[str]:
    return [row[0] for row in conn.execute("SELECT version_num FROM sentinel.alembic_version")]


def test_upgrade_creates_schema_on_empty_database(server: Server, fresh_database: str) -> None:
    with server.connect(fresh_database, server.superuser) as conn:
        assert _tables(conn) == set()

    server.alembic(fresh_database, "upgrade", "head")

    with server.connect(fresh_database, server.superuser) as conn:
        assert _tables(conn) == TABLES | {"alembic_version"}
        assert _version(conn) == [HEAD]
        owners = conn.execute(
            "SELECT DISTINCT tableowner FROM pg_tables WHERE schemaname = 'sentinel'"
        ).fetchall()
        assert owners == [("sentinel_migrator",)]


def test_upgrade_is_idempotent_at_head(server: Server, fresh_database: str) -> None:
    server.alembic(fresh_database, "upgrade", "head")
    server.alembic(fresh_database, "upgrade", "head")

    with server.connect(fresh_database, server.superuser) as conn:
        assert _version(conn) == [HEAD]


def test_downgrade_then_reupgrade(server: Server, fresh_database: str) -> None:
    server.alembic(fresh_database, "upgrade", "head")
    server.alembic(fresh_database, "downgrade", "base")

    with server.connect(fresh_database, server.superuser) as conn:
        assert _tables(conn) == {"alembic_version"}
        assert _version(conn) == []
        functions = conn.execute(
            "SELECT proname FROM pg_proc WHERE pronamespace = 'sentinel'::regnamespace"
        ).fetchall()
        assert functions == []
        assert not conn.execute(
            "SELECT has_schema_privilege('sentinel_app', 'sentinel', 'USAGE')"
        ).fetchone()[0]  # type: ignore[index]

    server.alembic(fresh_database, "upgrade", "head")

    with server.connect(fresh_database, server.superuser) as conn:
        assert _tables(conn) == TABLES | {"alembic_version"}


def test_downgrade_refuses_to_destroy_rows(server: Server, fresh_database: str) -> None:
    server.alembic(fresh_database, "upgrade", "head")
    with server.connect(fresh_database, server.migrator) as conn:
        conn.execute("INSERT INTO sentinel.principals (name) VALUES ('keep-me')")

    with pytest.raises(RuntimeError, match="contains rows"):
        server.alembic(fresh_database, "downgrade", "base")

    # The whole command rolled back: not even the later revisions were undone.
    with server.connect(fresh_database, server.superuser) as conn:
        assert _tables(conn) == TABLES | {"alembic_version"}
        assert _version(conn) == [HEAD]
        assert _revoke_function_exists(conn)


def _revoke_function_exists(conn: psycopg.Connection[Any]) -> bool:
    row = conn.execute(
        "SELECT to_regprocedure('sentinel.revoke_agent_token(uuid)') IS NOT NULL"
    ).fetchone()
    return bool(row and row[0])


def test_0002_steps_up_and_down_independently(server: Server, fresh_database: str) -> None:
    server.alembic(fresh_database, "upgrade", "0001")
    with server.connect(fresh_database, server.superuser) as conn:
        assert not _revoke_function_exists(conn)

    server.alembic(fresh_database, "upgrade", "0002")
    with server.connect(fresh_database, server.superuser) as conn:
        assert _revoke_function_exists(conn)

    server.alembic(fresh_database, "downgrade", "0001")
    with server.connect(fresh_database, server.superuser) as conn:
        assert not _revoke_function_exists(conn)
        assert _version(conn) == ["0001"]
        assert _tables(conn) == TABLES | {"alembic_version"}

    server.alembic(fresh_database, "upgrade", "head")
    with server.connect(fresh_database, server.superuser) as conn:
        assert _revoke_function_exists(conn)


def test_migrations_require_migrator_credentials(server: Server, fresh_database: str) -> None:
    wrong = Server(
        host=server.host,
        port=server.port,
        superuser=server.superuser,
        app=server.app,
        migrator=server.app,  # runtime password, so authentication as the migrator fails
    )
    with pytest.raises(Exception, match="password authentication failed"):
        wrong.alembic(fresh_database, "upgrade", "head")
