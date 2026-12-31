"""The connector contract.

A connector exposes typed tools and, for each call, answers three questions without changing
anything:

- ``describe()``: which tools exist and what their arguments look like.
- ``resolve()``: which target and resources the call refers to, in canonical form.
- ``plan()``: what exactly would change, and what must still hold when it is applied.

``apply()`` performs the planned change. It is called only by the action executor, with a plan
loaded from storage and revalidated, after the action has been claimed. The base implementation
raises ``ApplyUnavailableError``; real connectors (B6, B7) override it.

``apply()`` reports its outcome precisely:

- return ``ApplyResult``: the change was made;
- raise ``PreconditionFailedError``: a precondition no longer holds and nothing changed;
- raise ``ApplyFailedError`` or ``ApplyUnavailableError``: it failed and nothing changed;
- raise anything else: the outcome is uncertain, and the action becomes ``unknown``.
"""

from abc import ABC, abstractmethod
from typing import Annotated, Any, ClassVar

from pydantic import BaseModel, ConfigDict, Field, StrictBool

from sentinel.connectors.errors import ApplyUnavailableError
from sentinel.plans.canonical import canonical_json, sha256_hex
from sentinel.plans.models import (
    ConnectorId,
    EffectClass,
    GuaranteeLevel,
    OperationName,
    Plan,
    ProposedChange,
    Resolution,
    ResourceRef,
)


class ApplyResult(BaseModel):
    """Evidence that a change was made: which resources it touched. No values."""

    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)

    affected: Annotated[tuple[ResourceRef, ...], Field(max_length=100)]


class ToolArguments(BaseModel):
    """Base class for argument schemas.

    Strict and closed: unknown fields are rejected and nothing is coerced (``"5"`` is not ``5``,
    ``1`` is not ``true``). Use JSON-native field types (str, int, bool, Literal, nested models),
    never floats, and never fields that carry secrets: arguments are stored in the plan.
    """

    model_config = ConfigDict(strict=True, extra="forbid", frozen=True, hide_input_in_errors=True)


class ToolDefinition(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", arbitrary_types_allowed=True)

    connector: ConnectorId
    operation: OperationName
    description: str
    effect_class: EffectClass
    guarantee: GuaranteeLevel
    arguments: type[ToolArguments]
    schema_version: int = 1
    # The tool author's assertion that everything this tool's plans can contain (arguments,
    # before/after values, precondition values) is safe to store in clear text in the database
    # and audit trail. It is not secret detection. Sentinel refuses to store plans for a tool
    # unless this is explicitly True (decision 0006). Absent means "not declared". Only a real
    # bool or None is accepted: "yes", "true", 1 and "on" are rejected, not coerced to True.
    plan_data_safe_to_store: StrictBool | None = None

    @property
    def name(self) -> str:
        return f"{self.connector}.{self.operation}"

    def argument_schema(self) -> dict[str, Any]:
        return self.arguments.model_json_schema()

    def fingerprint(self) -> str:
        """SHA-256 over the tool's identity, guarantees and argument JSON Schema.

        Any change to the schema, the declared effect class or the guarantee level changes
        it, so a plan made under an older tool definition can be detected (B5 re-checks it).
        """
        described = {
            "tool": self.name,
            "schema_version": self.schema_version,
            "effect_class": self.effect_class,
            "guarantee": self.guarantee,
            "arguments": self.argument_schema(),
        }
        return sha256_hex(canonical_json(described))


class Connector(ABC):
    """Subclass this, set ``id``, and implement ``describe``, ``resolve`` and ``plan``.

    ``resolve`` and ``plan`` may read the target but must never change it. They receive
    arguments already validated against the tool's schema.
    """

    id: ClassVar[str]

    @abstractmethod
    def describe(self) -> tuple[ToolDefinition, ...]: ...

    @abstractmethod
    def resolve(self, tool: ToolDefinition, arguments: ToolArguments) -> Resolution: ...

    @abstractmethod
    def plan(
        self, tool: ToolDefinition, arguments: ToolArguments, resolution: Resolution
    ) -> ProposedChange: ...

    def apply(self, plan: Plan) -> ApplyResult:
        """Unavailable unless a connector overrides it. Raising, rather than pretending,
        keeps every caller honest."""
        raise ApplyUnavailableError("this connector cannot apply plans; nothing was changed")
