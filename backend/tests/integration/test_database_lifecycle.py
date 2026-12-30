"""Pool lifecycle, transaction boundaries and application startup against real PostgreSQL."""

import secrets
import time
from typing import Any

import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg_pool import PoolTimeout
from pydantic import SecretStr

from sentinel.db import repositories
from sentinel.db.config import APP_ROLE, Credentials
from sentinel.db.database import Database, UnsafeDatabaseRoleError
from sentinel.main import create_app
from tests.integration.conftest import SAMPLE_POLICY, Server

pytestmark = pytest.mark.integration

Conn = psycopg.Connection[Any]


def _name() -> str:
    return f"agent-{secrets.token_hex(4)}"


def _principal_exists(conn: Conn, name: str) -> bool:
    row = conn.execute("SELECT 1 FROM sentinel.principals WHERE name = %s", (name,)).fetchone()
    return row is not None


def _backend_connections(conn: Conn) -> int:
    row = conn.execute(
        "SELECT count(*) FROM pg_stat_activity WHERE application_name = 'sentinel-gate'"
        " AND datname = current_database()"
    ).fetchone()
    assert row is not None
    return int(row[0])


def test_commit_makes_writes_visible_only_after_the_block(
    database: Database, superuser: Conn
) -> None:
    name = _name()
    with database.transaction() as conn:
        repositories.add_principal(conn, name=name)
        assert not _principal_exists(superuser, name)

    assert _principal_exists(superuser, name)


def test_exception_rolls_back_the_whole_transaction(database: Database, superuser: Conn) -> None:
    first, second = _name(), _name()

    with pytest.raises(RuntimeError, match="boom"), database.transaction() as conn:
        repositories.add_principal(conn, name=first)
        repositories.add_principal(conn, name=second)
        raise RuntimeError("boom")

    assert not _principal_exists(superuser, first)
    assert not _principal_exists(superuser, second)


def test_failed_statement_does_not_poison_the_returned_connection(
    server: Server, migrated_database: str
) -> None:
    # A single connection makes reuse certain.
    db = Database(server.settings(migrated_database, pool_max_size=1), server.app)
    db.open()
    try:
        with pytest.raises(psycopg.errors.CheckViolation), db.transaction() as conn:
            repositories.add_principal(conn, name="Invalid Name")
        with db.transaction() as conn:
            assert repositories.add_principal(conn, name=_name()).name
    finally:
        db.close()


def test_close_releases_every_connection(
    server: Server, migrated_database: str, superuser: Conn
) -> None:
    # The shared session pool also connects as sentinel-gate, so compare against a baseline.
    baseline = _backend_connections(superuser)
    db = Database(server.settings(migrated_database), server.app)
    db.open()
    assert _backend_connections(superuser) > baseline

    db.close()

    assert db.closed
    deadline = time.monotonic() + 5
    while _backend_connections(superuser) > baseline and time.monotonic() < deadline:
        time.sleep(0.1)
    assert _backend_connections(superuser) == baseline


def test_open_fails_closed_on_wrong_password(server: Server, migrated_database: str) -> None:
    wrong = Credentials(user=APP_ROLE, password=SecretStr(secrets.token_hex(16)))
    db = Database(server.settings(migrated_database), wrong)

    with pytest.raises(PoolTimeout):
        db.open(timeout=2)
    assert db.closed


def test_open_refuses_a_superuser_role(server: Server, migrated_database: str) -> None:
    with server.connect(migrated_database, server.superuser) as admin:
        admin.execute("ALTER ROLE sentinel_app SUPERUSER")
        try:
            db = Database(server.settings(migrated_database), server.app)
            with pytest.raises(UnsafeDatabaseRoleError):
                db.open()
            assert db.closed
        finally:
            admin.execute("ALTER ROLE sentinel_app NOSUPERUSER")


def _point_app_at(monkeypatch: pytest.MonkeyPatch, server: Server, database: str) -> None:
    monkeypatch.setenv("SENTINEL_DB_HOST", server.host)
    monkeypatch.setenv("SENTINEL_DB_PORT", str(server.port))
    monkeypatch.setenv("SENTINEL_DB_NAME", database)
    monkeypatch.setenv("SENTINEL_DB_SSLMODE", "disable")
    monkeypatch.setenv("SENTINEL_DB_APP_PASSWORD", server.app.password.get_secret_value())
    # The sample policy names the fake connector's tools, offered only in development.
    monkeypatch.setenv("SENTINEL_ENVIRONMENT", "development")
    monkeypatch.setenv("SENTINEL_POLICY_FILE", str(SAMPLE_POLICY))


def test_app_startup_opens_and_shutdown_closes_the_pool(
    monkeypatch: pytest.MonkeyPatch, server: Server, migrated_database: str
) -> None:
    _point_app_at(monkeypatch, server, migrated_database)
    app = create_app()

    with TestClient(app) as client:
        assert client.get("/health").status_code == 200
        database: Database = app.state.database
        assert not database.closed
        with database.transaction() as conn:
            row = conn.execute("SELECT current_user").fetchone()
        assert row == (APP_ROLE,)

    assert database.closed


def test_app_startup_does_not_run_migrations(
    monkeypatch: pytest.MonkeyPatch, server: Server, fresh_database: str
) -> None:
    _point_app_at(monkeypatch, server, fresh_database)

    with TestClient(create_app()) as client:
        assert client.get("/health").status_code == 200

    with server.connect(fresh_database, server.superuser) as conn:
        row = conn.execute(
            "SELECT count(*) FROM pg_tables WHERE schemaname = 'sentinel'"
        ).fetchone()
    assert row == (0,)


def test_app_startup_fails_without_database_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    # A valid policy, so the failure comes from the missing database settings.
    monkeypatch.setenv("SENTINEL_ENVIRONMENT", "development")
    monkeypatch.setenv("SENTINEL_POLICY_FILE", str(SAMPLE_POLICY))
    with pytest.raises(ValueError, match="validation error"), TestClient(create_app()):
        pass
