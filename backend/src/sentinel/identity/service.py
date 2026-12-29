"""Principal registration, token issuance and revocation.

Each function is one explicit transaction. The audit event commits together with the change it
describes, or neither does.
"""

import logging
from uuid import UUID

import psycopg
from psycopg import errors

from sentinel.db import repositories
from sentinel.db.database import Database
from sentinel.identity.schemas import (
    IssuedToken,
    IssueToken,
    PrincipalInfo,
    RegisterPrincipal,
    RevocationResult,
)
from sentinel.identity.tokens import generate_token, token_digest

logger = logging.getLogger(__name__)

_INTERFACE = "cli"  # The only caller until the admin API exists (B8).


class IdentityError(Exception):
    """Base class. Messages are safe to show to an operator; they never contain secrets."""


class PrincipalAlreadyExistsError(IdentityError):
    pass


class PrincipalNotFoundError(IdentityError):
    pass


class PrincipalInactiveError(IdentityError):
    pass


class TokenNotFoundError(IdentityError):
    pass


class TokenIssuanceError(IdentityError):
    pass


def _info(principal_id: UUID, name: str, revoked: bool) -> PrincipalInfo:
    return PrincipalInfo(id=principal_id, name=name, active=not revoked)


def register_principal(database: Database, request: RegisterPrincipal) -> PrincipalInfo:
    try:
        with database.transaction() as conn:
            principal = repositories.add_principal(conn, name=request.name)
            repositories.append_audit_event(
                conn,
                event_type="principal.registered",
                actor_type="system",
                metadata={"interface": _INTERFACE, "principal_id": str(principal.id)},
            )
    except errors.UniqueViolation as error:
        if error.diag.constraint_name == "principals_name_key":
            raise PrincipalAlreadyExistsError(
                f"A principal named {request.name!r} already exists"
            ) from None
        raise
    logger.info("registered principal %s (%s)", principal.name, principal.id)
    return _info(principal.id, principal.name, principal.revoked_at is not None)


def get_principal(database: Database, principal_id: UUID) -> PrincipalInfo | None:
    with database.transaction() as conn:
        principal = repositories.get_principal(conn, principal_id)
    if principal is None:
        return None
    return _info(principal.id, principal.name, principal.revoked_at is not None)


def find_principal(database: Database, name: str) -> PrincipalInfo | None:
    with database.transaction() as conn:
        principal = repositories.get_principal_by_name(conn, name)
    if principal is None:
        return None
    return _info(principal.id, principal.name, principal.revoked_at is not None)


def issue_token(database: Database, request: IssueToken) -> IssuedToken:
    """Create a token for an active principal. The raw token is returned once and never stored.

    Principal revocation racing with issuance is harmless: authentication re-checks the
    principal on every request.
    """
    token = generate_token()
    try:
        with database.transaction() as conn:
            principal = repositories.get_principal(conn, request.principal_id)
            if principal is None:
                raise PrincipalNotFoundError("No such principal")
            if principal.revoked_at is not None:
                raise PrincipalInactiveError("The principal is revoked and cannot receive tokens")
            # PostgreSQL's clock, the same one that sets created_at and judges expiry.
            expires_at = repositories.transaction_now(conn) + request.lifetime
            stored = repositories.add_agent_token(
                conn,
                principal_id=principal.id,
                token_hash=token_digest(token),
                expires_at=expires_at,
            )
            repositories.append_audit_event(
                conn,
                event_type="token.issued",
                actor_type="system",
                metadata={
                    "interface": _INTERFACE,
                    "principal_id": str(principal.id),
                    "token_id": str(stored.id),
                    "expires_at": stored.expires_at.isoformat(),
                },
            )
    except IdentityError:
        raise
    except psycopg.Error:
        # Do not chain the driver error: its DETAIL can quote the stored row, digest included.
        logger.error("token issuance failed for principal %s", request.principal_id)
        raise TokenIssuanceError("The token could not be stored; no token was issued") from None
    logger.info("issued token %s for principal %s", stored.id, principal.id)
    return IssuedToken.model_validate(
        {
            "token_id": stored.id,
            "principal_id": principal.id,
            "expires_at": stored.expires_at,
            "token": token,
        }
    )


def revoke_token(database: Database, token_id: UUID) -> RevocationResult:
    """Revoke a token. Repeating it succeeds, keeps the first ``revoked_at`` and reports
    ``newly_revoked=False``; only a new revocation is audited."""
    with database.transaction() as conn:
        revocation = repositories.revoke_agent_token(conn, token_id)
        if revocation is None:
            raise TokenNotFoundError("No such token")
        if revocation.newly_revoked:
            repositories.append_audit_event(
                conn,
                event_type="token.revoked",
                actor_type="system",
                metadata={"interface": _INTERFACE, "token_id": str(token_id)},
            )
    logger.info("revoked token %s (new revocation: %s)", token_id, revocation.newly_revoked)
    return RevocationResult(
        token_id=token_id,
        revoked_at=revocation.revoked_at,
        newly_revoked=revocation.newly_revoked,
    )
