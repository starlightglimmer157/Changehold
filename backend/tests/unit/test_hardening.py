"""B4.1: nested argument strictness, read approval, policy CLI, argument freezing, safe errors."""

import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any
from uuid import UUID

import pytest
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PlainSerializer,
    RootModel,
    Strict,
    StringConstraints,
    computed_field,
    field_validator,
    model_validator,
)

from sentinel import cli
from sentinel.connectors.base import Connector, ToolArguments, ToolDefinition
from sentinel.connectors.catalogue import MAX_REPORTED_PROBLEMS, ToolCatalogue
from sentinel.connectors.errors import CatalogueError, InvalidArgumentsError
from sentinel.connectors.fake import FakeConnector, demo_store
from sentinel.identity.schemas import AuthenticatedAgent
from sentinel.plans.errors import ApprovalUnsupportedError, NotPlannableError, PolicyDeniedError
from sentinel.plans.models import (
    Effect,
    Plan,
    ProposedChange,
    Resolution,
    ResourceRef,
    TargetRef,
)
from sentinel.plans.planner import plan_tool_call
from sentinel.policy.errors import PolicyValidationError
from sentinel.policy.loader import parse_policy
from sentinel.policy.models import Policy

NOW = datetime(2027, 1, 1, 12, 0, tzinfo=UTC)
AGENT = AuthenticatedAgent(
    principal_id=UUID(int=1), principal_name="data-agent", token_id=UUID(int=2)
)
SAMPLE = Path(__file__).resolve().parents[3] / "examples" / "policies" / "sample.yaml"
STRICT = ConfigDict(strict=True, extra="forbid")


# --- A connector that records whether any of its code ran -------------------------------------


class SpyConnector(Connector):
    id = "spy"

    def __init__(self, arguments: type[ToolArguments], effect_class: Any = "write") -> None:
        self._tool = ToolDefinition(
            connector="spy",
            operation="act",
            description="x",
            effect_class=effect_class,
            guarantee="best_effort",
            arguments=arguments,
        )
        self.calls: list[str] = []

    def describe(self) -> tuple[ToolDefinition, ...]:
        return (self._tool,)

    def resolve(self, tool: ToolDefinition, arguments: ToolArguments) -> Resolution:
        self.calls.append("resolve")
        return Resolution(
            target=TargetRef(connector="spy", system="spy:test"),
            resources=(ResourceRef(kind="spy.thing", id="1"),),
        )

    def plan(
        self, tool: ToolDefinition, arguments: ToolArguments, resolution: Resolution
    ) -> ProposedChange:
        self.calls.append("plan")
        return ProposedChange(
            effects=(Effect(resource=resolution.resources[0], operation="delete"),),
            preconditions=(),
        )


def _policy(decision: str = "allow", tool: str = "spy.act", **kwargs: Any) -> Policy:
    return parse_policy(
        f"version: 1\nrevision: t\nrules:\n  - id: r\n    agents: [data-agent]\n"
        f"    tools: [{tool}]\n    decision: {decision}\n".encode(),
        **kwargs,
    )


def _plan(connector: Connector, arguments: Any, *, policy: Policy | None = None) -> Plan:
    return plan_tool_call(
        catalogue=ToolCatalogue([connector]),
        policy=policy or _policy(),
        agent=AGENT,
        tool="spy.act",
        arguments=arguments,
        created_at=NOW,
    )


# --- A. Nested argument strictness -------------------------------------------------------------


class PlainNested(BaseModel):
    limit: int


class AllowsExtra(BaseModel):
    model_config = ConfigDict(strict=True, extra="allow")
    limit: int


class IgnoresExtra(BaseModel):
    model_config = ConfigDict(strict=True)
    limit: int


class Lax(BaseModel):
    model_config = ConfigDict(extra="forbid")
    limit: int


class Closed(BaseModel):
    model_config = STRICT
    limit: int


class Args_PlainNested(ToolArguments):
    filter: PlainNested


class Args_AllowsExtra(ToolArguments):
    filter: AllowsExtra


class Args_IgnoresExtra(ToolArguments):
    filter: IgnoresExtra


class Args_Lax(ToolArguments):
    filter: Lax


class Args_InList(ToolArguments):
    filters: list[PlainNested]


class Args_InDict(ToolArguments):
    filters: dict[str, PlainNested]


class Args_InUnion(ToolArguments):
    filter: Closed | PlainNested | None


class Args_RelaxedTop(ToolArguments):
    model_config = ConfigDict(extra="allow", strict=False)
    limit: int


class Args_FieldLax(ToolArguments):
    limit: int = Field(strict=False)


class Args_AnnotatedLax(ToolArguments):
    limits: list[Annotated[int, Strict(False)]]


class Args_Lowercases(ToolArguments):
    model_config = ConfigDict(str_to_lower=True)
    name: str


class Args_Strips(ToolArguments):
    name: Annotated[str, StringConstraints(strip_whitespace=True)]


class Args_Any(ToolArguments):
    value: Any


class Args_AnyValues(ToolArguments):
    values: dict[str, Any]


class Args_BareList(ToolArguments):
    values: list  # type: ignore[type-arg]


class Args_Before(ToolArguments):
    limit: int

    @field_validator("limit", mode="before")
    @classmethod
    def coerce(cls, value: Any) -> Any:
        return int(value)


class Args_ModelBefore(ToolArguments):
    limit: int

    @model_validator(mode="before")
    @classmethod
    def anything(cls, value: Any) -> Any:
        return value


class Args_Computed(ToolArguments):
    limit: int

    @computed_field  # type: ignore[prop-decorator]
    @property
    def doubled(self) -> int:
        return self.limit * 2


class Args_Alias(ToolArguments):
    limit: int = Field(alias="max")


class Args_Excluded(ToolArguments):
    limit: int
    hidden: str = Field(default="", exclude=True)


class Args_Serializer(ToolArguments):
    limit: Annotated[int, PlainSerializer(lambda value: 0)]


class Root(RootModel[int]):
    pass


class Args_Root(ToolArguments):
    value: Root


@dataclass
class Data:
    limit: int


class Args_Dataclass(ToolArguments):
    value: Data


@pytest.mark.parametrize(
    ("model", "reason"),
    [
        (Args_PlainNested, "must set strict=True"),
        (Args_AllowsExtra, 'must set extra="forbid"'),
        (Args_IgnoresExtra, 'must set extra="forbid"'),
        (Args_Lax, "must set strict=True"),
        (Args_InList, "must set strict=True"),
        (Args_InDict, "must set strict=True"),
        (Args_InUnion, "must set strict=True"),
        (Args_RelaxedTop, "must set strict=True"),
        (Args_FieldLax, "strict validation is switched off"),
        (Args_AnnotatedLax, "strict validation is switched off"),
        (Args_Lowercases, "str_to_lower, which would change values"),
        (Args_Strips, "strip_whitespace would change the value"),
        (Args_Any, "'any' is not supported"),
        (Args_AnyValues, "'any' is not supported"),
        (Args_BareList, "'any' is not supported"),
        (Args_Before, "can bypass strict validation"),
        (Args_ModelBefore, "model validator"),
        (Args_Computed, "computed fields"),
        (Args_Alias, "alias is not allowed"),
        (Args_Excluded, "serialization exclude is not allowed"),
        (Args_Serializer, "custom serialization"),
        (Args_Root, "root models"),
        (Args_Dataclass, "is not supported"),
    ],
)
def test_unsupported_argument_models_cannot_be_registered(
    model: type[ToolArguments], reason: str
) -> None:
    with pytest.raises(CatalogueError, match=reason):
        ToolCatalogue([SpyConnector(model)])


class Leaf(BaseModel):
    model_config = STRICT
    name: str = Field(pattern="^[a-z]+$")


class Tree(BaseModel):
    model_config = STRICT
    children: list["Tree"] = []


class Args_Supported(ToolArguments):
    leaf: Leaf
    leaves: list[Leaf] = []
    labels: dict[str, str | int | bool | None] = {}
    note: str | None = None
    tree: Tree = Tree()

    @field_validator("note")
    @classmethod
    def after_validators_are_fine(cls, value: str | None) -> str | None:
        return value


def test_strict_nested_models_register_and_validate() -> None:
    plan = _plan(
        SpyConnector(Args_Supported),
        {"leaf": {"name": "a"}, "leaves": [{"name": "b"}], "labels": {"x": 1}, "tree": {}},
    )
    assert plan.body.arguments["leaf"]["name"] == "a"


@pytest.mark.parametrize(
    ("arguments", "problem"),
    [
        ({"leaf": {"name": 1}}, "leaf.name: string_type"),
        ({"leaf": {"name": "a", "where": "1=1"}}, "leaf.(unknown): extra_forbidden"),
        ({"leaf": {"name": "a"}, "leaves": [{"name": "b", "x": 1}]}, "leaves.0.(unknown)"),
        ({"leaf": {"name": "a"}, "tree": {"children": [{"children": 5}]}}, "list_type"),
        ({"leaf": {"name": "a"}, "labels": {"k": [1]}}, "labels."),
    ],
)
def test_nested_values_are_not_coerced_or_ignored(arguments: dict[str, Any], problem: str) -> None:
    spy = SpyConnector(Args_Supported)
    with pytest.raises(InvalidArgumentsError) as caught:
        _plan(spy, arguments)
    assert any(problem in p for p in caught.value.problems), caught.value.problems
    assert spy.calls == []


# --- B. approve and read-only tools ------------------------------------------------------------


class Args_Id(ToolArguments):
    id: str


def test_policy_rejects_approve_on_a_read_tool() -> None:
    with pytest.raises(PolicyValidationError, match="approval for read-only tools: spy.act"):
        _policy("approve", read_only_tools={"spy.act"})


def test_policy_rejects_approve_when_a_read_is_mixed_with_writes() -> None:
    with pytest.raises(PolicyValidationError, match="fake.read_record"):
        _policy(
            "approve",
            tool="fake.set_status, fake.read_record",
            read_only_tools={"fake.read_record"},
        )


@pytest.mark.parametrize("decision", ["allow", "deny"])
def test_reads_may_still_be_allowed_or_denied(decision: str) -> None:
    assert _policy(decision, read_only_tools={"spy.act"})


def test_planner_refuses_an_approve_read_from_an_unchecked_policy() -> None:
    """Defence in depth: a policy parsed without the read-only list still cannot be misread."""
    spy = SpyConnector(Args_Id, effect_class="read")

    with pytest.raises(ApprovalUnsupportedError) as caught:
        _plan(spy, {"id": "1"}, policy=_policy("approve"))

    assert isinstance(caught.value, PolicyDeniedError)
    assert not isinstance(caught.value, NotPlannableError)
    assert caught.value.decision.decision == "approve"
    assert spy.calls == []


def test_allowed_read_is_not_planned_and_no_connector_code_runs() -> None:
    spy = SpyConnector(Args_Id, effect_class="read")
    with pytest.raises(NotPlannableError):
        _plan(spy, {"id": "1"}, policy=_policy("allow"))
    assert spy.calls == []


def test_catalogue_lists_its_read_only_tools() -> None:
    assert ToolCatalogue([FakeConnector(demo_store())]).read_only_tool_names() == (
        "fake.read_record",
    )


# --- C. check-policy matches startup -----------------------------------------------------------


def _write_policy(tmp_path: Path, tool: str, decision: str = "allow") -> Path:
    path = tmp_path / "policy.yaml"
    path.write_bytes(
        f"version: 1\nrevision: r\nrules:\n  - id: a\n    agents: [data-agent]\n"
        f"    tools: [{tool}]\n    decision: {decision}\n".encode()
    )
    return path


@pytest.mark.parametrize(
    ("tool", "decision", "environment", "exit_code", "message"),
    [
        ("fake.set_status", "approve", "development", 0, "development catalogue"),
        ("postgres.nope", "allow", "development", 1, "unknown tools: postgres.nope"),
        ("fake.set_status", "approve", "production", 1, "unknown tools: fake.set_status"),
        ("fake.read_record", "approve", "development", 1, "approval for read-only tools"),
        ("fake.read_record", "allow", "development", 0, "development catalogue"),
    ],
)
def test_check_policy_uses_the_environment_catalogue(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    tool: str,
    decision: str,
    environment: str,
    exit_code: int,
    message: str,
) -> None:
    path = _write_policy(tmp_path, tool, decision)

    assert cli.main(["check-policy", str(path), "--environment", environment]) == exit_code

    out, err = capsys.readouterr()
    assert message in out + err


def test_check_policy_defaults_to_the_backend_environment(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Unset means production, exactly as the backend would start.
    assert cli.main(["check-policy", str(SAMPLE)]) == 1
    assert "invalid for production" in capsys.readouterr().err

    monkeypatch.setenv("SENTINEL_ENVIRONMENT", "development")
    assert cli.main(["check-policy", str(SAMPLE)]) == 0


def test_check_policy_rejects_a_bad_environment_variable(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("SENTINEL_ENVIRONMENT", "staging")
    assert cli.main(["check-policy", str(SAMPLE)]) == 2
    assert "SENTINEL_ENVIRONMENT" in capsys.readouterr().err


# --- D. Arguments are checked and frozen before any connector code -----------------------------


class Args_Values(ToolArguments):
    note: str = ""
    count: int = 0
    labels: dict[str, str] = {}
    tags: list[str] = []


@pytest.mark.parametrize(
    "arguments",
    [
        {"note": "\ud800"},
        {"labels": {"\udfff": "x"}},
        {"labels": {"k": "a\ud800"}},
        {"tags": ["ok", "\ud800"]},
        {"count": 2**53},
        {"count": -(2**53)},
        {"count": 1.0},
        {"count": float("nan")},
        {"note": b"bytes"},
        {"note": object()},
    ],
    ids=repr,
)
def test_non_canonical_arguments_never_reach_the_connector(arguments: dict[str, Any]) -> None:
    spy = SpyConnector(Args_Values)
    with pytest.raises(InvalidArgumentsError):
        _plan(spy, arguments)
    assert spy.calls == []


class Args_AfterFloat(ToolArguments):
    count: int = 0

    @field_validator("count")
    @classmethod
    def halve(cls, value: int) -> Any:
        return value / 2


def test_values_produced_by_validators_are_checked_too() -> None:
    spy = SpyConnector(Args_AfterFloat)
    with pytest.raises(InvalidArgumentsError, match="do not match the declared types"):
        _plan(spy, {"count": 3})
    assert spy.calls == []


class Args_Tree(ToolArguments):
    tree: Tree


def test_absurdly_deep_arguments_are_rejected_cleanly() -> None:
    nested: dict[str, Any] = {}
    for _ in range(5000):
        nested = {"children": [nested]}
    spy = SpyConnector(Args_Tree)
    with pytest.raises(InvalidArgumentsError):
        _plan(spy, {"tree": nested})
    assert spy.calls == []


def test_the_plan_binds_the_arguments_as_they_were_before_the_connector_ran() -> None:
    class Mutating(SpyConnector):
        def resolve(self, tool: ToolDefinition, arguments: ToolArguments) -> Resolution:
            assert isinstance(arguments, Args_Values)
            arguments.tags.append("injected")
            arguments.labels["injected"] = "yes"
            return super().resolve(tool, arguments)

    plan = _plan(Mutating(Args_Values), {"tags": ["a"], "labels": {}})

    assert plan.body.arguments["tags"] == ("a",)
    assert dict(plan.body.arguments["labels"]) == {}


# --- E. Safe validation errors -----------------------------------------------------------------

PLANTED = "sk-live-planted0123456789"


class Args_Many(ToolArguments):
    values: list[int] = []
    labels: dict[str, int] = {}


@pytest.mark.parametrize(
    "arguments",
    [
        {f"{PLANTED}\nFORGED LOG LINE": 1},
        {"values": [], PLANTED: PLANTED},
        {"labels": {f"{PLANTED}\r\n": "not an int"}},
    ],
    ids=["newline-key", "secret-key-and-value", "secret-dict-key"],
)
def test_errors_never_repeat_caller_chosen_keys_or_values(
    arguments: dict[str, Any], caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)

    with pytest.raises(InvalidArgumentsError) as caught:
        _plan(SpyConnector(Args_Many), arguments)

    surfaced = f"{caught.value} {caught.value!r} {caught.value.problems} {caplog.text}"
    assert PLANTED not in surfaced
    assert "FORGED" not in surfaced
    assert "\n" not in str(caught.value) and "\r" not in str(caught.value)
    assert "(unknown)" in str(caught.value)
    assert caught.value.__suppress_context__


def test_many_unknown_keys_produce_one_short_line() -> None:
    with pytest.raises(InvalidArgumentsError) as caught:
        _plan(SpyConnector(Args_Many), {f"key-{i}": i for i in range(20_000)})

    assert caught.value.problems == ("(unknown): extra_forbidden",)


def test_the_number_of_reported_problems_is_capped() -> None:
    with pytest.raises(InvalidArgumentsError) as caught:
        _plan(SpyConnector(Args_Many), {"values": ["x"] * 500})

    assert len(caught.value.problems) == MAX_REPORTED_PROBLEMS + 1
    assert caught.value.problems[0] == "values.0: int_type"
    assert caught.value.problems[-1] == "(and 490 more)"
    assert len(str(caught.value)) < 500


def test_rejected_unsafe_values_are_not_repeated() -> None:
    with pytest.raises(InvalidArgumentsError) as caught:
        _plan(SpyConnector(Args_Many), {"values": [2**60]})
    assert str(2**60) not in str(caught.value)
