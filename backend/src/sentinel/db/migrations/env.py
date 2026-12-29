"""Alembic environment.

Migrations run only when invoked explicitly (``alembic upgrade head``), never at application
startup. They connect as the migrator role, which owns the ``sentinel`` schema.
"""

import logging

from alembic import context
from sqlalchemy import URL, create_engine
from sqlalchemy.pool import NullPool

from sentinel.db.config import (
    CONNECT_TIMEOUT_SECONDS,
    SCHEMA,
    DatabaseSettings,
    migrator_credentials,
)

logging.basicConfig(level=logging.WARNING, format="%(levelname)s [%(name)s] %(message)s")
logging.getLogger("alembic").setLevel(logging.INFO)


def _migrator_url() -> URL:
    settings = DatabaseSettings()
    credentials = migrator_credentials()
    return URL.create(
        "postgresql+psycopg",
        username=credentials.user,
        password=credentials.password.get_secret_value(),
        host=settings.host,
        port=settings.port,
        database=settings.name,
        query={
            "sslmode": settings.sslmode,
            "connect_timeout": str(CONNECT_TIMEOUT_SECONDS),
            "application_name": "sentinel-gate-migrate",
        },
    )


def _run_offline() -> None:
    """Print the SQL (``alembic upgrade head --sql``) without connecting."""
    context.configure(
        dialect_name="postgresql",
        literal_binds=True,
        version_table_schema=SCHEMA,
        transaction_per_migration=False,
    )
    with context.begin_transaction():
        context.run_migrations()


def _run_online() -> None:
    engine = create_engine(_migrator_url(), poolclass=NullPool)
    try:
        with engine.connect() as connection:
            context.configure(
                connection=connection,
                version_table_schema=SCHEMA,
                # One transaction for the whole command: a multi-revision upgrade or
                # downgrade applies completely or not at all (PostgreSQL DDL is transactional).
                transaction_per_migration=False,
            )
            with context.begin_transaction():
                context.run_migrations()
    finally:
        engine.dispose()


if context.is_offline_mode():
    _run_offline()
else:
    _run_online()
