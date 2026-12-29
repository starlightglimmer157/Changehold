"""Bearer token authentication. Every failure raises the same ``AuthenticationError``.

Steps: exact format check, SHA-256 digest, one indexed lookup of the digest joined with the
principal, then revocation, principal status and expiry, judged by PostgreSQL's clock.

The raw token never leaves this function: it is not logged, stored or put in an exception.
"""

import logging
import threading
import time
from uuid import UUID

from sentinel.db import repositories
from sentinel.db.database import Database
from sentinel.db.models import TokenAuthRecord
from sentinel.identity.schemas import AuthenticatedAgent
from sentinel.identity.tokens import is_well_formed, token_digest

logger = logging.getLogger(__name__)


class AuthenticationError(Exception):
    """Deliberately uninformative. The reason is logged, never returned to the caller."""

    def __init__(self) -> None:
        super().__init__("Authentication failed")


class RejectionAuditLimiter:
    """At most one audited rejection per token per window, per process.

    Without a limit, a client replaying a revoked token could make every request cost a
    database write. Rejections over the limit are still logged.
    """

    def __init__(self, window_seconds: float = 60.0, max_tracked: int = 10_000) -> None:
        self._window = window_seconds
        self._max_tracked = max_tracked
        self._last: dict[UUID, float] = {}
        self._lock = threading.Lock()

    def allow(self, token_id: UUID) -> bool:
        now = time.monotonic()
        with self._lock:
            last = self._last.get(token_id)
            if last is not None and now - last < self._window:
                return False
            if last is None and len(self._last) >= self._max_tracked:
                self._last = {k: t for k, t in self._last.items() if now - t < self._window}
                if len(self._last) >= self._max_tracked:
                    return False  # Fail towards fewer writes, not unbounded memory.
            self._last[token_id] = now
            return True


def _rejection_reason(record: TokenAuthRecord) -> str | None:
    if record.token_revoked_at is not None:
        return "token_revoked"
    if record.principal_revoked_at is not None:
        return "principal_revoked"
    if record.expires_at <= record.checked_at:
        return "token_expired"
    return None


class TokenAuthenticator:
    def __init__(self, database: Database, limiter: RejectionAuditLimiter | None = None) -> None:
        self._database = database
        self._limiter = limiter or RejectionAuditLimiter()

    def authenticate(self, token: str) -> AuthenticatedAgent:
        if not is_well_formed(token):
            logger.info("agent authentication rejected: malformed token")
            raise AuthenticationError

        digest = token_digest(token)
        with self._database.transaction() as conn:
            record = repositories.find_token_for_authentication(conn, digest)
        if record is None:
            logger.info("agent authentication rejected: unknown token")
            raise AuthenticationError

        reason = _rejection_reason(record)
        if reason is not None:
            logger.info(
                "agent authentication rejected: %s (token %s, principal %s)",
                reason,
                record.token_id,
                record.principal_id,
            )
            self._audit_rejection(record, reason)
            raise AuthenticationError

        return AuthenticatedAgent(
            principal_id=record.principal_id,
            principal_name=record.principal_name,
            token_id=record.token_id,
        )

    def _audit_rejection(self, record: TokenAuthRecord, reason: str) -> None:
        if not self._limiter.allow(record.token_id):
            return
        # The caller is not authenticated, so the actor is anonymous; the token it presented
        # is the subject. A failed write is logged and the request is still rejected.
        try:
            with self._database.transaction() as conn:
                repositories.append_audit_event(
                    conn,
                    event_type="auth.rejected",
                    actor_type="anonymous",
                    metadata={
                        "reason": reason,
                        "token_id": str(record.token_id),
                        "principal_id": str(record.principal_id),
                    },
                )
        except Exception:
            logger.exception("could not record auth.rejected for token %s", record.token_id)
