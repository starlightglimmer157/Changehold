"""Disposable PostgreSQL for integration tests.

One container per test session, created by Testcontainers with its data on tmpfs. It never uses
the development database, its volume or any SENTINEL_* variable from the shell. Each test that
needs an empty database gets a freshly created one.
"""

import secrets
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psycopg
import pytest
from alembic import command
from alembic.config import Config
from psycopg import sql
from testcontainers.community.postgres import PostgresContainer

from sentinel.db.bootstrap import provision
from sentinel.db.config import (
    APP_ROLE,
    MIGRATOR_ROLE,
    Credentials,
    DatabaseSettings,
    connect_kwargs,
)
from sentinel.db.database import Database

# Keep in sync with docker-compose.yml.
POSTGRES_IMAGE = "postgres:18.7-alpine"
BACKEND_DIR = Path(__file__).resolve().parents[2]
# Read-only use: tests that start the backend need some valid policy.
SAMPLE_POLICY = BACKEND_DIR.parent / "examples" / "policies" / "sample.yaml"


@dataclass(frozen=True)
class Server:
    host: str
    port: int
    superuser: Credentials
    app: Credentials
    migrator: Credentials

    def settings(self, database: str, *, pool_max_size: int = 5) -> DatabaseSettings:
        return DatabaseSettings(
            host=self.host,
            port=self.port,
            name=database,
            sslmode="disable",
            pool_max_size=pool_max_size,
        )

    def connect(self, database: str, credentials: Credentials) -> psycopg.Connection[Any]:
        kwargs = connect_kwargs(
            self.settings(database), credentials, application_name="sentinel-tests"
        )
        return psycopg.connect(**kwargs, autocommit=True)

    def env(self, database: str) -> dict[str, str]:
        """Variables that point the migration environment at ``database``."""
        return {
            "SENTINEL_DB_HOST": self.host,
            "SENTINEL_DB_PORT": str(self.port),
            "SENTINEL_DB_NAME": database,
            "SENTINEL_DB_SSLMODE": "disable",
            "SENTINEL_DB_MIGRATOR_PASSWORD": self.migrator.password.get_secret_value(),
        }

    def create_database(self) -> str:
        name = f"sentinel_test_{secrets.token_hex(4)}"
        with self.connect("postgres", self.superuser) as conn:
            conn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
        return name

    def bootstrap(self, database: str) -> list[str]:
        with self.connect(database, self.superuser) as conn:
            return provision(
                conn, app_password=self.app.password, migrator_password=self.migrator.password
            )

    def alembic(self, database: str, direction: str, revision: str) -> None:
        config = Config(toml_file=str(BACKEND_DIR / "pyproject.toml"))
        with pytest.MonkeyPatch.context() as patch:
            for name, value in self.env(database).items():
                patch.setenv(name, value)
            if direction == "upgrade":
                command.upgrade(config, revision)
            else:
                command.downgrade(config, revision)


def _password() -> str:
    return secrets.token_urlsafe(24)


@pytest.fixture(scope="session")
def server() -> Iterator[Server]:
    container = PostgresContainer(
        POSTGRES_IMAGE,
        username="postgres",
        password=_password(),
        dbname="postgres",
        driver=None,
    ).with_tmpfs_mount("/var/lib/postgresql")
    with container:
        yield Server(
            host=container.get_container_host_ip(),
            port=int(container.get_exposed_port(5432)),
            superuser=Credentials(user="postgres", password=container.password),
            app=Credentials(user=APP_ROLE, password=_password()),
            migrator=Credentials(user=MIGRATOR_ROLE, password=_password()),
        )


@pytest.fixture
def fresh_database(server: Server) -> str:
    """A new, bootstrapped database with no migrations applied."""
    name = server.create_database()
    server.bootstrap(name)
    return name


@pytest.fixture(scope="session")
def migrated_database(server: Server) -> str:
    """One bootstrapped database at the latest migration, shared by the session."""
    name = server.create_database()
    server.bootstrap(name)
    server.alembic(name, "upgrade", "head")
    return name


@pytest.fixture(scope="session")
def database(server: Server, migrated_database: str) -> Iterator[Database]:
    """The runtime-role pool, as the backend uses it."""
    db = Database(server.settings(migrated_database), server.app)
    db.open()
    yield db
    db.close()


@pytest.fixture
def owner(server: Server, migrated_database: str) -> Iterator[psycopg.Connection[Any]]:
    """A migrator-role connection: owns the tables, bypasses the runtime grants."""
    with server.connect(migrated_database, server.migrator) as conn:
        yield conn


@pytest.fixture
def superuser(server: Server, migrated_database: str) -> Iterator[psycopg.Connection[Any]]:
    with server.connect(migrated_database, server.superuser) as conn:
        yield conn
