"""The operator registry: identity records for human approvers.

This establishes *who* an approver is, not *that* they are present. There are no passwords or
sessions until B8. Until then the CLI and internal service code are trusted to say which
operator is acting. An identifier an agent supplies is never accepted as an operator.
"""

from uuid import UUID

from psycopg import errors

from sentinel.actions.errors import (
    OperatorAlreadyExistsError,
    OperatorInactiveError,
    OperatorNotFoundError,
)
from sentinel.actions.models import TrustedOperator
from sentinel.db import repositories
from sentinel.db.database import Database
from sentinel.db.models import Operator, OperatorRevocation


def register_operator(database: Database, name: str) -> Operator:
    try:
        with database.transaction() as conn:
            operator = repositories.add_operator(conn, name=name)
            repositories.append_audit_event(
                conn,
                event_type="operator.registered",
                actor_type="system",
                metadata={"interface": "cli", "operator_id": str(operator.id)},
            )
    except errors.UniqueViolation:
        raise OperatorAlreadyExistsError(f"An operator named {name!r} already exists") from None
    except errors.CheckViolation:
        raise ValueError("operator names must match ^[a-z0-9][a-z0-9_.@-]{0,63}$") from None
    return operator


def revoke_operator(database: Database, operator_id: UUID) -> OperatorRevocation:
    with database.transaction() as conn:
        revocation = repositories.revoke_operator(conn, operator_id)
        if revocation is None:
            raise OperatorNotFoundError("No such operator")
        if revocation.newly_revoked:
            repositories.append_audit_event(
                conn,
                event_type="operator.revoked",
                actor_type="system",
                metadata={"interface": "cli", "operator_id": str(operator_id)},
            )
    return revocation


def load_trusted_operator(database: Database, identifier: str) -> TrustedOperator:
    """Resolve an operator by name or id, for a trusted caller. Fails if unknown or revoked.

    The lifecycle functions check revocation again in the same transaction as the decision.
    """
    with database.transaction() as conn:
        try:
            operator = repositories.get_operator(conn, UUID(identifier))
        except ValueError:
            operator = repositories.get_operator_by_name(conn, identifier)
    if operator is None:
        raise OperatorNotFoundError("No such operator")
    if operator.revoked_at is not None:
        raise OperatorInactiveError("The operator is revoked")
    return TrustedOperator(id=operator.id, name=operator.name)
