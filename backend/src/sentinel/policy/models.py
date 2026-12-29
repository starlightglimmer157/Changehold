"""Policy schema (format version 1) and evaluation results.

Validation is strict: no unknown fields, no type coercion (``"1"`` is not ``1``; ``yes`` is not a
string), no empty or duplicate entries.
"""

from typing import Annotated, Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from sentinel.identity.schemas import PrincipalName

FORMAT_VERSION = 1
WILDCARD = "*"

Decision = Literal["allow", "deny", "approve"]
ReasonCode = Literal[
    "matched_allow",
    "matched_approve",
    "matched_deny",
    "no_matching_rule",
    "invalid_tool_name",
]

# connector.tool, e.g. postgres.read_customer. A subset of B1's actions_tool_format.
TOOL_NAME_PATTERN = r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$"
ToolName = Annotated[str, Field(pattern=TOOL_NAME_PATTERN, max_length=128)]
RuleId = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_.-]{0,63}$")]
Revision = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")]

AgentPattern = PrincipalName | Literal["*"]
ToolPattern = ToolName | Literal["*"]


class _Strict(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True, hide_input_in_errors=True)


def _yaml_list_to_tuple(value: Any) -> Any:
    # YAML sequences arrive as lists. Store them as tuples so a loaded policy cannot be
    # changed in memory. Anything that is not a list is left for strict validation to reject.
    return tuple(value) if isinstance(value, list) else value


class Rule(_Strict):
    id: RuleId
    description: Annotated[str, Field(min_length=1, max_length=500)] | None = None
    agents: Annotated[tuple[AgentPattern, ...], Field(min_length=1, max_length=1000)]
    tools: Annotated[tuple[ToolPattern, ...], Field(min_length=1, max_length=1000)]
    decision: Decision

    _sequences = field_validator("agents", "tools", mode="before")(_yaml_list_to_tuple)

    @field_validator("agents", "tools")
    @classmethod
    def _no_duplicates(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if len(set(values)) != len(values):
            raise ValueError("entries must be unique")
        if WILDCARD in values and len(values) > 1:
            raise ValueError('"*" must be the only entry when used')
        return values

    @model_validator(mode="after")
    def _wildcards_only_restrict(self) -> Self:
        # A wildcard in an allow or approve rule would grant more than its author listed.
        # Restricting wildcards to deny rules means they can only take permissions away.
        if self.decision != "deny" and WILDCARD in (*self.agents, *self.tools):
            raise ValueError('"*" is allowed only in deny rules')
        return self

    def matches(self, principal_name: str, tool: str) -> bool:
        return _matches(self.agents, principal_name) and _matches(self.tools, tool)


def _matches(patterns: tuple[str, ...], value: str) -> bool:
    # Exact, case-sensitive comparison. "*" is the only pattern and was validated above.
    return patterns == (WILDCARD,) or value in patterns


class PolicyDocument(_Strict):
    version: Literal[1]
    revision: Revision
    rules: Annotated[tuple[Rule, ...], Field(max_length=1000)]

    _sequences = field_validator("rules", mode="before")(_yaml_list_to_tuple)

    @field_validator("version", mode="before")
    @classmethod
    def _version_is_an_int(cls, value: Any) -> Any:
        # Literal[1] alone would accept true and 1.0, because both equal 1 in Python.
        if type(value) is not int:
            raise ValueError("must be the integer 1")
        return value

    @model_validator(mode="after")
    def _unique_rule_ids(self) -> Self:
        seen: set[str] = set()
        for rule in self.rules:
            if rule.id in seen:
                raise ValueError(f"duplicate rule id {rule.id!r}")
            seen.add(rule.id)
        return self


class Policy(_Strict):
    """A validated policy and the identity of the exact bytes it was loaded from."""

    document: PolicyDocument
    digest: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]  # SHA-256 of the file bytes
    source: str

    @property
    def revision(self) -> str:
        return self.document.revision


class PolicyDecision(_Strict):
    """Everything a caller needs to act on, and later audit, one evaluation.

    ``explanation`` is fixed text per reason code: safe for an agent. ``rule_id`` names the
    operator's rule and is for operators and audit events, not necessarily for agents.
    """

    decision: Decision
    reason: ReasonCode
    rule_id: str | None
    policy_revision: str
    policy_digest: str
    explanation: str
