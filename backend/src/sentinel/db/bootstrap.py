"""Provision the migrator and runtime roles. Run as the bootstrap superuser.

    python -m sentinel.db.bootstrap

Safe to re-run: it creates missing roles, resets role attributes and passwords (which also
rotates them), and re-applies database and schema privileges. It creates no tables; migrations
do that.
"""

import sys
from typing import Any

import psycopg
from psycopg import sql
from pydantic import SecretStr, ValidationError

from sentinel.db.config import (
    APP_ROLE,
    MIGRATOR_ROLE,
    SCHEMA,
    DatabaseSettings,
    bootstrap_credentials,
    connect_kwargs,
    migrator_credentials,
    runtime_credentials,
)

# Both roles: can log in, nothing more. Privileges come only from explicit grants.
_ROLE_ATTRIBUTES = sql.SQL(
    "LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS"
)


def provision(
    conn: psycopg.Connection[Any], *, app_password: SecretStr, migrator_password: SecretStr
) -> list[str]:
    """Create or update both roles and their privileges in one transaction. Returns a log."""
    log: list[str] = []
    with conn.transaction():
        row = conn.execute("SELECT current_database()").fetchone()
        if row is None:
            raise RuntimeError("Could not determine the current database")
        database = sql.Identifier(row[0])

        for role, password in ((MIGRATOR_ROLE, migrator_password), (APP_ROLE, app_password)):
            exists = conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)).fetchone()
            # Hash on the client so the plaintext never reaches the server or its logs.
            verifier = conn.pgconn.encrypt_password(
                password.get_secret_value().encode(), role.encode(), b"scram-sha-256"
            ).decode()
            verb = sql.SQL("ALTER ROLE" if exists else "CREATE ROLE")
            conn.execute(
                sql.SQL("{} {} WITH {} PASSWORD {}").format(
                    verb, sql.Identifier(role), _ROLE_ATTRIBUTES, sql.Literal(verifier)
                )
            )
            conn.execute(
                sql.SQL("ALTER ROLE {} IN DATABASE {} SET search_path = {}").format(
                    sql.Identifier(role), database, sql.Identifier(SCHEMA)
                )
            )
            log.append(f"{'updated' if exists else 'created'} role {role}")

        conn.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(database))
        conn.execute(
            sql.SQL("GRANT CONNECT ON DATABASE {} TO {}, {}").format(
                database, sql.Identifier(MIGRATOR_ROLE), sql.Identifier(APP_ROLE)
            )
        )
        log.append("granted CONNECT to both roles; revoked database access from PUBLIC")

        conn.execute(
            sql.SQL("CREATE SCHEMA IF NOT EXISTS {} AUTHORIZATION {}").format(
                sql.Identifier(SCHEMA), sql.Identifier(MIGRATOR_ROLE)
            )
        )
        conn.execute(
            sql.SQL("ALTER SCHEMA {} OWNER TO {}").format(
                sql.Identifier(SCHEMA), sql.Identifier(MIGRATOR_ROLE)
            )
        )
        conn.execute(sql.SQL("REVOKE ALL ON SCHEMA {} FROM PUBLIC").format(sql.Identifier(SCHEMA)))
        log.append(f"schema {SCHEMA} is owned by {MIGRATOR_ROLE}")
    return log


def main() -> int:
    try:
        settings = DatabaseSettings()
        admin = bootstrap_credentials()
        app_password = runtime_credentials().password
        migrator_password = migrator_credentials().password
    except (ValidationError, ValueError) as error:
        print(f"Invalid configuration:\n{error}", file=sys.stderr)
        return 2

    kwargs = connect_kwargs(settings, admin, application_name="sentinel-gate-bootstrap")
    try:
        with psycopg.connect(**kwargs, autocommit=True) as conn:
            for line in provision(
                conn, app_password=app_password, migrator_password=migrator_password
            ):
                print(line)
    except psycopg.Error as error:
        # psycopg messages name the host and user but never include the password.
        print(f"Bootstrap failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
