"""Connection pool lifecycle and transaction boundaries for the runtime role."""

from collections.abc import Iterator
from contextlib import contextmanager

from psycopg import Connection
from psycopg.rows import TupleRow
from psycopg_pool import ConnectionPool

from sentinel.db.config import Credentials, DatabaseSettings, connect_kwargs

APPLICATION_NAME = "sentinel-gate"
OPEN_TIMEOUT_SECONDS = 10.0
CHECKOUT_TIMEOUT_SECONDS = 5.0


class UnsafeDatabaseRoleError(RuntimeError):
    """The configured role has privileges the backend must never run with."""


class Database:
    """A pool of connections for the runtime role.

    Constructing a ``Database`` does not connect. ``open()`` connects and fails closed if the
    database is unreachable or the role is privileged. ``close()`` releases every connection.
    Queries run only inside ``transaction()``.
    """

    def __init__(self, settings: DatabaseSettings, credentials: Credentials) -> None:
        kwargs = connect_kwargs(settings, credentials, application_name=APPLICATION_NAME)
        # autocommit=True means no implicit transactions: every transaction is an explicit
        # conn.transaction() block, opened by transaction() below.
        kwargs["autocommit"] = True
        self._pool: ConnectionPool[Connection[TupleRow]] = ConnectionPool(
            kwargs=kwargs,
            min_size=1,
            max_size=settings.pool_max_size,
            open=False,
            check=ConnectionPool.check_connection,
            timeout=CHECKOUT_TIMEOUT_SECONDS,
            name="sentinel-runtime",
        )

    @property
    def closed(self) -> bool:
        return self._pool.closed

    def open(self, timeout: float = OPEN_TIMEOUT_SECONDS) -> None:
        try:
            self._pool.open(wait=True, timeout=timeout)
            self._refuse_privileged_role()
        except BaseException:
            self._pool.close()
            raise

    def close(self) -> None:
        self._pool.close()

    @contextmanager
    def transaction(self) -> Iterator[Connection[TupleRow]]:
        """Run a block in one transaction: commit on success, roll back on any exception.

        The connection returns to the pool afterwards, so callers must not keep it.
        """
        with self._pool.connection() as conn, conn.transaction():
            yield conn

    def _refuse_privileged_role(self) -> None:
        with self.transaction() as conn:
            row = conn.execute(
                "SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user"
            ).fetchone()
        if row is None or row[0]:
            raise UnsafeDatabaseRoleError(
                "The backend's database role is a superuser or bypasses row security"
            )
