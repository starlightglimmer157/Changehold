"""Validated inputs and results of the identity services.

These are the interface types. Persistence models (``sentinel.db.models``) stay internal.
"""

from datetime import timedelta
from typing import Annotated
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, SecretStr

MIN_TOKEN_LIFETIME = timedelta(minutes=5)
MAX_TOKEN_LIFETIME = timedelta(days=7)
DEFAULT_TOKEN_LIFETIME = timedelta(hours=24)

# Same rule as the principals_name_format constraint in migration 0001.
PrincipalName = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$")]


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class RegisterPrincipal(_Model):
    name: PrincipalName


class IssueToken(_Model):
    principal_id: UUID
    lifetime: timedelta = Field(
        default=DEFAULT_TOKEN_LIFETIME, ge=MIN_TOKEN_LIFETIME, le=MAX_TOKEN_LIFETIME
    )


class PrincipalInfo(_Model):
    id: UUID
    name: str
    active: bool


class IssuedToken(_Model):
    """The only place a raw token exists. ``SecretStr`` keeps it out of repr and logs."""

    token_id: UUID
    principal_id: UUID
    expires_at: AwareDatetime
    token: SecretStr


class RevocationResult(_Model):
    token_id: UUID
    revoked_at: AwareDatetime
    newly_revoked: bool


class AuthenticatedAgent(_Model):
    """Who is calling. Derived only from a validated token, never from request arguments."""

    principal_id: UUID
    principal_name: str
    token_id: UUID
