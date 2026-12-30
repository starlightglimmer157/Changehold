"""Plan models: resources, effects, preconditions, and the sealed plan.

A plan describes the exact proposed change. ``PlanBody`` holds everything security-relevant,
and ``plan_hash`` is the SHA-256 of its RFC 8785 canonical form. Constructing a ``Plan``
recomputes the hash, so an instance with a wrong hash cannot exist.

Every model is frozen, every sequence a tuple, and every JSON object a ``FrozenJsonObject``.
Nothing inside a plan can be changed after construction.
"""

from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    PlainSerializer,
    ValidationError,
    field_validator,
    model_validator,
)

from sentinel.identity.schemas import AuthenticatedAgent
from sentinel.plans.canonical import FrozenJsonObject, JsonValue, canonical_json, sha256_hex
from sentinel.plans.errors import PlanIntegrityError, PlanTooLargeError
from sentinel.policy.models import PolicyDecision

PlanFormat = Literal["sentinel.plan/1"]
PLAN_FORMAT: PlanFormat = "sentinel.plan/1"
MAX_PLAN_BYTES = 65536  # B1: actions_plan_size
MIN_PLAN_LIFETIME = timedelta(minutes=1)
MAX_PLAN_LIFETIME = timedelta(hours=24)

EffectClass = Literal["read", "write", "destructive", "external"]  # SPEC §7.2
GuaranteeLevel = Literal["transactional", "conditional", "best_effort"]  # SPEC §8.3

ConnectorId = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")]
OperationName = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,62}$")]
ToolName = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,63}\.[a-z][a-z0-9_]{0,62}$")]
ResourceKind = Annotated[
    str, Field(pattern=r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$", max_length=64)
]
FieldName = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,62}$")]
Sha256Hex = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


def _utc(value: datetime) -> datetime:
    return value.astimezone(UTC)


def _format_utc(value: datetime) -> str:
    # Fixed width: always six fractional digits and "Z". Pydantic's default omits zeros.
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _require_aware(value: datetime) -> datetime:
    if value.utcoffset() is None:
        raise ValueError("timestamps must be timezone-aware")
    return value


UtcTimestamp = Annotated[
    datetime,
    Field(strict=False),  # JSON input is an ISO string; tz-awareness is checked below
    AfterValidator(_require_aware),
    AfterValidator(_utc),
    PlainSerializer(_format_utc, return_type=str),
]


class _Frozen(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True, hide_input_in_errors=True)


# --- Resources --------------------------------------------------------------------------------


class TargetRef(_Frozen):
    """The system a connector acts on, e.g. ``postgres:crm`` (never a credential)."""

    connector: ConnectorId
    system: Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_.:/-]{0,127}$")]


class ResourceRef(_Frozen):
    """A resolved resource, in the connector's canonical form (not the agent's spelling)."""

    kind: ResourceKind
    id: Annotated[str, Field(min_length=1, max_length=512)]


# --- Effects ----------------------------------------------------------------------------------


class FieldChange(_Frozen):
    """One field's proposed value. ``redacted`` hides both values from previews.

    Redaction hides a value from reviewers; it does not unbind it. The new value is still bound
    through the plan's canonical arguments.
    """

    field: FieldName
    before: JsonValue = None
    after: JsonValue = None
    redacted: bool = False

    @model_validator(mode="after")
    def _redaction(self) -> Self:
        if self.redacted and (self.before is not None or self.after is not None):
            raise ValueError("redacted changes must not carry values")
        return self


class Effect(_Frozen):
    resource: ResourceRef
    operation: Literal["create", "update", "delete"]
    changes: Annotated[tuple[FieldChange, ...], Field(max_length=100)] = ()

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        fields = [c.field for c in self.changes]
        if len(set(fields)) != len(fields):
            raise ValueError("each field may change at most once per effect")
        if self.operation == "update" and not self.changes:
            raise ValueError("an update must change at least one field")
        for change in self.changes:
            if change.redacted:
                continue
            if self.operation == "create" and change.before is not None:
                raise ValueError("a create has no previous values")
            if self.operation == "delete" and change.after is not None:
                raise ValueError("a delete has no new values")
        return self


# --- Preconditions ----------------------------------------------------------------------------
# Captured now, re-checked by the connector at apply time. Capturing one guarantees nothing;
# only the connector's apply step can enforce it, with the guarantee level the tool declares.


class ResourceExists(_Frozen):
    type: Literal["resource_exists"]
    resource: ResourceRef


class ResourceAbsent(_Frozen):
    type: Literal["resource_absent"]
    resource: ResourceRef


class VersionEquals(_Frozen):
    """A row version, ETag or similar opaque token observed at planning time."""

    type: Literal["version_equals"]
    resource: ResourceRef
    version: Annotated[str, Field(min_length=1, max_length=128)]


class FieldEquals(_Frozen):
    type: Literal["field_equals"]
    resource: ResourceRef
    field: FieldName
    expected: JsonValue


class ContentSha256(_Frozen):
    """A content hash, e.g. of a file. Comparing hashes is not a conditional write."""

    type: Literal["content_sha256"]
    resource: ResourceRef
    sha256: Sha256Hex


Precondition = Annotated[
    ResourceExists | ResourceAbsent | VersionEquals | FieldEquals | ContentSha256,
    Field(discriminator="type"),
]


# --- What a connector returns -----------------------------------------------------------------


class Resolution(_Frozen):
    """Output of ``Connector.resolve``: where the change would happen. Read-only to produce."""

    target: TargetRef
    resources: Annotated[tuple[ResourceRef, ...], Field(min_length=1, max_length=100)]

    @field_validator("resources")
    @classmethod
    def _unique(cls, value: tuple[ResourceRef, ...]) -> tuple[ResourceRef, ...]:
        if len(set(value)) != len(value):
            raise ValueError("resources must be unique")
        return value


class ProposedChange(_Frozen):
    """Output of ``Connector.plan``: what would change, and what must still hold."""

    effects: Annotated[tuple[Effect, ...], Field(min_length=1, max_length=100)]
    preconditions: Annotated[tuple[Precondition, ...], Field(max_length=100)]


# --- The plan ---------------------------------------------------------------------------------


class PlanBody(_Frozen):
    """Every field here is covered by ``plan_hash``. Nothing security-relevant lives outside."""

    format: PlanFormat
    agent: AuthenticatedAgent  # from B2 authentication; never from request arguments
    connector: ConnectorId
    tool: ToolName
    effect_class: EffectClass
    guarantee: GuaranteeLevel
    schema_version: Annotated[int, Field(ge=1, le=1_000_000)]
    schema_fingerprint: Sha256Hex
    arguments: FrozenJsonObject  # canonical, validated
    target: TargetRef
    resources: Annotated[tuple[ResourceRef, ...], Field(min_length=1, max_length=100)]
    effects: Annotated[tuple[Effect, ...], Field(min_length=1, max_length=100)]
    preconditions: Annotated[tuple[Precondition, ...], Field(max_length=100)]
    policy: PolicyDecision  # from B3 evaluation of this agent and tool
    created_at: UtcTimestamp
    expires_at: UtcTimestamp

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.tool.split(".", 1)[0] != self.connector:
            raise ValueError("the tool must belong to the connector")
        if self.target.connector != self.connector:
            raise ValueError("the target must belong to the connector")
        if self.effect_class == "read":
            raise ValueError("read tools are executed directly and never planned")
        if self.policy.decision == "deny":
            raise ValueError("a denied request cannot have a plan")
        if len(set(self.resources)) != len(self.resources):
            raise ValueError("resources must be unique")
        known = set(self.resources)
        for item in (*self.effects, *self.preconditions):
            if item.resource not in known:
                raise ValueError("effects and preconditions may refer only to resolved resources")
        lifetime = self.expires_at - self.created_at
        if not MIN_PLAN_LIFETIME <= lifetime <= MAX_PLAN_LIFETIME:
            raise ValueError("plans must expire between 1 minute and 24 hours after creation")
        return self

    def canonical_bytes(self) -> bytes:
        """RFC 8785 canonical UTF-8 bytes. This is what B5 stores in ``actions.plan_canonical``."""
        return canonical_json(self.model_dump(mode="json"))


class Plan(_Frozen):
    """A plan body bound to its hash. Construction verifies the hash; it is never trusted."""

    body: PlanBody
    plan_hash: Sha256Hex

    @model_validator(mode="after")
    def _hash_matches(self) -> Self:
        canonical = self.body.canonical_bytes()
        if len(canonical) > MAX_PLAN_BYTES:
            raise PlanTooLargeError(f"the canonical plan exceeds {MAX_PLAN_BYTES} bytes")
        if sha256_hex(canonical) != self.plan_hash:
            raise PlanIntegrityError("plan_hash does not match the plan body")
        return self


# --- Construction, verification ---------------------------------------------------------------


def seal_plan(body: PlanBody) -> Plan:
    """Hash a body: SHA-256 over its canonical bytes, as lowercase hex."""
    return Plan(body=body, plan_hash=sha256_hex(body.canonical_bytes()))


def verify_plan(plan: Plan) -> None:
    """Recompute the hash of an in-memory plan. Raises ``PlanIntegrityError`` on mismatch."""
    if sha256_hex(plan.body.canonical_bytes()) != plan.plan_hash:
        raise PlanIntegrityError("plan_hash does not match the plan body")


def load_plan(canonical: bytes, expected_hash: str) -> Plan:
    """Rebuild a plan from stored bytes and the hash recorded with them.

    Fails unless the bytes hash to ``expected_hash`` *and* are exactly the canonical form of the
    plan they decode to, so no alternative encoding of the same plan is accepted.
    """
    if sha256_hex(canonical) != expected_hash:
        raise PlanIntegrityError("stored plan bytes do not match the recorded hash")
    try:
        body = PlanBody.model_validate_json(canonical)
    except ValidationError:
        raise PlanIntegrityError("stored plan bytes are not a valid plan") from None
    if body.canonical_bytes() != canonical:
        raise PlanIntegrityError("stored plan bytes are not in canonical form")
    return Plan(body=body, plan_hash=expected_hash)
