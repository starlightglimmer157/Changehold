"""Connector contract, catalogue, fake connector, plan models, sealing and integrity."""

import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta, timezone
from typing import Any, ClassVar
from uuid import UUID

import pytest
from pydantic import ValidationError

from sentinel.connectors.base import Connector, ToolArguments, ToolDefinition
from sentinel.connectors.catalogue import ToolCatalogue
from sentinel.connectors.errors import (
    ApplyUnavailableError,
    CatalogueError,
    InvalidArgumentsError,
    PlanningError,
    ResolutionError,
    UnknownConnectorError,
    UnknownToolError,
)
from sentinel.connectors.fake import FakeConnector, FakeRecord, FakeStore, SetStatusArgs
from sentinel.connectors.registry import build_catalogue
from sentinel.identity.schemas import AuthenticatedAgent
from sentinel.plans.canonical import FrozenJsonObject
from sentinel.plans.errors import (
    InvalidPlanError,
    NotPlannableError,
    PlanIntegrityError,
    PolicyDeniedError,
)
from sentinel.plans.models import (
    Effect,
    FieldChange,
    Plan,
    PlanBody,
    ProposedChange,
    Resolution,
    ResourceRef,
    TargetRef,
    load_plan,
    seal_plan,
    verify_plan,
)
from sentinel.plans.planner import plan_tool_call
from sentinel.policy.errors import PolicyValidationError
from sentinel.policy.loader import parse_policy
from sentinel.policy.models import Policy

NOW = datetime(2027, 1, 1, 12, 0, tzinfo=UTC)
AGENT = AuthenticatedAgent(
    principal_id=UUID("01000000-0000-7000-8000-000000000001"),
    principal_name="data-agent",
    token_id=UUID("01000000-0000-7000-8000-000000000002"),
)


_DEFAULT: Any = object()


def _store() -> FakeStore:
    return FakeStore(
        records={
            "rec-0001": FakeRecord("rec-0001", "open", "alice", 3, "secret-api-key-1"),
            "rec-0002": FakeRecord("rec-0002", "closed", "bob", 7, "secret-api-key-2"),
        }
    )


def _catalogue(store: FakeStore | None = None) -> ToolCatalogue:
    return ToolCatalogue([FakeConnector(store or _store())])


def _policy(
    decision: str = "approve", tools: str = "[fake.set_status, fake.delete_record]"
) -> Policy:
    return parse_policy(
        f"version: 1\nrevision: test\nrules:\n  - id: r\n    agents: [data-agent]\n"
        f"    tools: {tools}\n    decision: {decision}\n".encode()
    )


def _plan(
    arguments: Any = _DEFAULT,
    *,
    tool: str = "fake.set_status",
    policy: Policy | None = None,
    store: FakeStore | None = None,
    agent: AuthenticatedAgent = AGENT,
) -> Plan:
    return plan_tool_call(
        catalogue=_catalogue(store),
        policy=policy or _policy(),
        agent=agent,
        tool=tool,
        arguments={"record_id": "rec-0001", "status": "closed"}
        if arguments is _DEFAULT
        else arguments,
        created_at=NOW,
    )


# --- Catalogue --------------------------------------------------------------------------------


def test_catalogue_is_sorted_and_deterministic() -> None:
    names = _catalogue().tool_names()
    assert names == ("fake.delete_record", "fake.read_record", "fake.set_status")
    assert [t.name for t in _catalogue().describe()] == list(names)


def test_duplicate_connectors_are_rejected() -> None:
    with pytest.raises(CatalogueError, match="duplicate connector 'fake'"):
        ToolCatalogue([FakeConnector(_store()), FakeConnector(_store())])


class _Args(ToolArguments):
    value: int


def _tool(connector: str = "other", operation: str = "op", **extra: Any) -> ToolDefinition:
    fields: dict[str, Any] = {
        "description": "x",
        "effect_class": "write",
        "guarantee": "best_effort",
        "arguments": _Args,
        **extra,
    }
    return ToolDefinition(connector=connector, operation=operation, **fields)


def _connector(tools: tuple[ToolDefinition, ...], connector_id: str = "other") -> Connector:
    class Custom(Connector):
        id: ClassVar[str] = connector_id

        def describe(self) -> tuple[ToolDefinition, ...]:
            return tools

        def resolve(self, tool: ToolDefinition, arguments: ToolArguments) -> Resolution:
            raise NotImplementedError

        def plan(
            self, tool: ToolDefinition, arguments: ToolArguments, resolution: Resolution
        ) -> ProposedChange:
            raise NotImplementedError

    return Custom()


def test_duplicate_tools_are_rejected() -> None:
    with pytest.raises(CatalogueError, match="duplicate tool 'other.op'"):
        ToolCatalogue([_connector((_tool(), _tool()))])


def test_tools_must_belong_to_their_connector() -> None:
    with pytest.raises(CatalogueError, match="belongs to 'fake'"):
        ToolCatalogue([_connector((_tool(connector="fake"),))])


@pytest.mark.parametrize("connector_id", ["", "Fake", "1fake", "fa-ke", "x" * 65])
def test_connector_ids_are_validated(connector_id: str) -> None:
    with pytest.raises(CatalogueError, match="connector id"):
        ToolCatalogue([_connector((), connector_id=connector_id)])


def test_only_connector_instances_are_accepted() -> None:
    with pytest.raises(CatalogueError, match="not a Connector"):
        ToolCatalogue(["sentinel.connectors.fake.FakeConnector"])  # type: ignore[list-item]


@pytest.mark.parametrize("operation", ["", "Op", "op.name", "op-name", "1op"])
def test_tool_names_are_validated(operation: str) -> None:
    with pytest.raises(ValidationError):
        _tool(operation=operation)


def test_float_arguments_are_rejected_at_registration() -> None:
    class FloatArgs(ToolArguments):
        amount: float

    with pytest.raises(CatalogueError, match="floating-point"):
        ToolCatalogue([_connector((_tool(arguments=FloatArgs),))])


def test_unknown_tool_and_connector() -> None:
    catalogue = _catalogue()
    for name in ["fake.drop_table", "Fake.set_status", "", "fake", "postgres.update_customer"]:
        with pytest.raises(UnknownToolError, match="^unknown tool$"):
            catalogue.tool(name)
    with pytest.raises(UnknownConnectorError):
        catalogue.connector("postgres")


def test_production_offers_no_fake_connector() -> None:
    assert build_catalogue("production").tool_names() == ()
    assert "fake.set_status" in build_catalogue("development").tool_names()


def test_fingerprint_changes_with_the_schema() -> None:
    class V2(ToolArguments):
        value: int
        reason: str

    assert _tool().fingerprint() == _tool().fingerprint()
    assert _tool().fingerprint() != _tool(arguments=V2).fingerprint()
    assert _tool().fingerprint() != _tool(schema_version=2).fingerprint()
    assert _tool().fingerprint() != _tool(guarantee="conditional").fingerprint()


# --- B3 integration: unknown tools in policy --------------------------------------------------


def test_policy_naming_an_unknown_tool_is_rejected() -> None:
    document = (
        b"version: 1\nrevision: r\nrules:\n  - id: a\n    agents: [data-agent]\n"
        b"    tools: [fake.set_status, fake.drop_table]\n    decision: allow\n"
    )
    with pytest.raises(PolicyValidationError, match="unknown tools: fake.drop_table"):
        parse_policy(document, known_tools=_catalogue().tool_names())


def test_sample_policy_matches_the_development_catalogue() -> None:
    from tests.unit.test_policy_loader import REPO_ROOT  # noqa: PLC0415

    sample = (REPO_ROOT / "examples" / "policies" / "sample.yaml").read_bytes()
    parse_policy(sample, known_tools=build_catalogue("development").tool_names())
    with pytest.raises(PolicyValidationError, match="unknown tools"):
        parse_policy(sample, known_tools=build_catalogue("production").tool_names())


# --- Argument validation ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("arguments", "problem"),
    [
        ({}, "record_id: missing"),
        ({"record_id": "rec-0001"}, "status: missing"),
        ({"record_id": "rec-0001", "status": "closed", "extra": 1}, "(unknown): extra_forbidden"),
        ({"record_id": 1, "status": "closed"}, "record_id: string_type"),
        ({"record_id": "rec-0001", "status": "Closed"}, "status: literal_error"),
        ({"record_id": "rec-1", "status": "closed"}, "record_id: string_pattern_mismatch"),
        ({"record_id": "rec-0001", "status": True}, "status: literal_error"),
        ({"record_id": "rec-0001", "status": None}, "status: literal_error"),
        ({"record_id": ["rec-0001"], "status": "closed"}, "record_id: string_type"),
        ({"record_id": "rec-0001 ", "status": "closed"}, "record_id: string_pattern_mismatch"),
    ],
)
def test_invalid_arguments(arguments: dict[str, Any], problem: str) -> None:
    with pytest.raises(InvalidArgumentsError) as caught:
        _plan(arguments)
    assert problem in caught.value.problems


@pytest.mark.parametrize("arguments", [None, [], "record_id=rec-0001", 5])
def test_arguments_must_be_an_object(arguments: Any) -> None:
    with pytest.raises(InvalidArgumentsError, match="must be a JSON object"):
        _plan(arguments)


def test_argument_errors_do_not_echo_values() -> None:
    secret = "sk-live-" + "9" * 30
    with pytest.raises(InvalidArgumentsError) as caught:
        _plan({"record_id": secret, "status": "closed", "token": secret})
    assert secret not in str(caught.value)


def test_validation_runs_before_policy_and_connector() -> None:
    store = _store()
    with pytest.raises(InvalidArgumentsError):
        _plan({"record_id": "rec-0001"}, store=store, policy=_policy("deny"))
    assert store.reads == []


# --- Connector behaviour ----------------------------------------------------------------------


def test_resolve_and_plan_only_read() -> None:
    store = _store()
    before = dict(store.records)

    plan = _plan(store=store)

    assert dict(store.records) == before
    assert store.reads == ["rec-0001", "rec-0001"]  # resolve, then plan
    assert plan.body.resources == (ResourceRef(kind="fake.record", id="rec-0001"),)


def test_store_cannot_be_mutated() -> None:
    store = _store()
    with pytest.raises(TypeError):
        store.records["rec-0009"] = store.records["rec-0001"]  # type: ignore[index]


def test_unknown_record_fails_resolution() -> None:
    with pytest.raises(ResolutionError, match="no such record"):
        _plan({"record_id": "rec-0099", "status": "closed"})


def test_no_op_change_is_refused() -> None:
    with pytest.raises(PlanningError, match="already has that status"):
        _plan({"record_id": "rec-0001", "status": "open"})


def test_apply_is_unavailable_and_changes_nothing() -> None:
    store = _store()
    plan = _plan(store=store)
    with pytest.raises(ApplyUnavailableError, match="nothing was changed"):
        FakeConnector(store).apply(plan)
    assert store.records["rec-0001"].status == "open"


def test_update_plan_describes_the_exact_change() -> None:
    body = _plan().body
    (effect,) = body.effects

    assert effect.operation == "update"
    assert effect.changes == (FieldChange(field="status", before="open", after="closed"),)
    assert {p.type for p in body.preconditions} == {
        "resource_exists",
        "version_equals",
        "field_equals",
    }
    version = next(p for p in body.preconditions if p.type == "version_equals")
    assert version.version == "3"


def test_delete_plan_redacts_sensitive_fields() -> None:
    plan = _plan({"record_id": "rec-0001"}, tool="fake.delete_record")

    (effect,) = plan.body.effects
    api_key = next(c for c in effect.changes if c.field == "api_key")
    assert api_key.redacted and api_key.before is None
    assert b"secret-api-key" not in plan.body.canonical_bytes()


# --- Policy integration -----------------------------------------------------------------------


def test_allow_and_approve_both_produce_plans_recording_the_decision() -> None:
    allowed = _plan(policy=_policy("allow"))
    approved = _plan(policy=_policy("approve"))

    assert allowed.body.policy.decision == "allow"
    assert approved.body.policy.decision == "approve"
    assert allowed.plan_hash != approved.plan_hash


def test_deny_produces_no_plan_and_reads_nothing() -> None:
    store = _store()
    with pytest.raises(PolicyDeniedError) as caught:
        _plan(store=store, policy=_policy("deny"))
    assert caught.value.decision.reason == "matched_deny"
    assert store.reads == []


def test_unlisted_tool_is_denied_by_default() -> None:
    with pytest.raises(PolicyDeniedError) as caught:
        _plan(policy=_policy("allow", tools="[fake.delete_record]"))
    assert caught.value.decision.reason == "no_matching_rule"


def test_reads_are_not_planned() -> None:
    with pytest.raises(NotPlannableError):
        _plan(
            {"record_id": "rec-0001"},
            tool="fake.read_record",
            policy=_policy("allow", "[fake.read_record]"),
        )


def test_plan_binds_the_authenticated_agent_not_arguments() -> None:
    other = AuthenticatedAgent(
        principal_id=AGENT.principal_id, principal_name="intruder", token_id=AGENT.token_id
    )
    with pytest.raises(PolicyDeniedError):
        _plan(agent=other)
    # Rejected as an unknown field, and the caller's key name is not repeated back.
    with pytest.raises(InvalidArgumentsError, match=r"\(unknown\): extra_forbidden"):
        _plan(
            {"record_id": "rec-0001", "status": "closed", "principal_name": "data-agent"},
            agent=other,
        )
    assert _plan().body.agent == AGENT


@pytest.mark.parametrize("agent", [{"principal_name": "data-agent"}, "data-agent", None])
def test_agent_must_be_authenticated(agent: Any) -> None:
    with pytest.raises(TypeError, match="AuthenticatedAgent"):
        _plan(agent=agent)


class _BadConnector(FakeConnector):
    """Returns an effect on a resource it never resolved."""

    def plan(
        self, tool: ToolDefinition, arguments: ToolArguments, resolution: Resolution
    ) -> ProposedChange:
        stray = ResourceRef(kind="fake.record", id="rec-0002")
        return ProposedChange(
            effects=(Effect(resource=stray, operation="delete"),), preconditions=()
        )


def test_connector_output_is_validated_not_trusted() -> None:
    with pytest.raises(InvalidPlanError, match="resolved resources"):
        plan_tool_call(
            catalogue=ToolCatalogue([_BadConnector(_store())]),
            policy=_policy(),
            agent=AGENT,
            tool="fake.set_status",
            arguments={"record_id": "rec-0001", "status": "closed"},
            created_at=NOW,
        )


def test_unexpected_connector_errors_propagate() -> None:
    class Broken(FakeConnector):
        def resolve(self, tool: ToolDefinition, arguments: ToolArguments) -> Resolution:
            raise RuntimeError("connector bug")

    with pytest.raises(RuntimeError, match="connector bug"):
        plan_tool_call(
            catalogue=ToolCatalogue([Broken(_store())]),
            policy=_policy(),
            agent=AGENT,
            tool="fake.set_status",
            arguments={"record_id": "rec-0001", "status": "closed"},
            created_at=NOW,
        )


# --- Plan models ------------------------------------------------------------------------------


def _body(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = dict(_plan().body)
    data.update(overrides)
    return data


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"tool": "other.set_status"}, "belong to the connector"),
        ({"target": TargetRef(connector="other", system="x")}, "target must belong"),
        ({"effect_class": "read"}, "never planned"),
        ({"expires_at": NOW}, "between 1 minute and 24 hours"),
        ({"expires_at": NOW + timedelta(hours=25)}, "between 1 minute and 24 hours"),
        ({"expires_at": NOW - timedelta(hours=1)}, "between 1 minute and 24 hours"),
        ({"format": "sentinel.plan/2"}, "format"),
        ({"schema_fingerprint": "ABC"}, "schema_fingerprint"),
        ({"created_at": datetime(2027, 1, 1)}, "timezone-aware"),  # noqa: DTZ001
        ({"resources": ()}, "resources"),
        ({"effects": ()}, "effects"),
    ],
)
def test_invalid_plan_bodies(overrides: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        PlanBody(**_body(**overrides))


def test_denied_decision_cannot_be_planned() -> None:
    denied = _plan().body.policy.model_copy(update={"decision": "deny"})
    with pytest.raises(ValidationError, match="denied request"):
        PlanBody(**_body(policy=denied))


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"operation": "update"}, "at least one field"),
        (
            {"operation": "create", "changes": (FieldChange(field="a", before=1, after=2),)},
            "no previous",
        ),
        (
            {"operation": "delete", "changes": (FieldChange(field="a", before=1, after=2),)},
            "no new",
        ),
        (
            {
                "operation": "update",
                "changes": (FieldChange(field="a", after=1), FieldChange(field="a", after=2)),
            },
            "at most once",
        ),
    ],
)
def test_invalid_effects(kwargs: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        Effect(resource=ResourceRef(kind="fake.record", id="x"), **kwargs)


def test_redacted_changes_carry_no_values() -> None:
    with pytest.raises(ValidationError, match="must not carry values"):
        FieldChange(field="api_key", before="secret", redacted=True)


@pytest.mark.parametrize(
    "precondition",
    [
        {"type": "version_equals", "resource": {"kind": "fake.record", "id": "x"}},
        {"type": "content_sha256", "resource": {"kind": "fake.record", "id": "x"}, "sha256": "zz"},
        {"type": "callable", "resource": {"kind": "fake.record", "id": "x"}},
        {
            "type": "field_equals",
            "resource": {"kind": "fake.record", "id": "x"},
            "field": "a",
            "expected": 1.5,
        },
    ],
)
def test_invalid_preconditions(precondition: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        ProposedChange.model_validate(
            {
                "effects": [
                    {"resource": {"kind": "fake.record", "id": "x"}, "operation": "delete"}
                ],
                "preconditions": [precondition],
            },
            strict=False,
        )


def test_timestamps_are_normalised_to_utc() -> None:
    plus_five = timezone(timedelta(hours=5, minutes=30))
    body = PlanBody(
        **_body(
            created_at=NOW.astimezone(plus_five),
            expires_at=(NOW + timedelta(hours=1)).astimezone(plus_five),
        )
    )
    assert body.created_at.tzinfo == UTC
    assert body.canonical_bytes() == _plan().body.canonical_bytes()
    assert b'"created_at":"2027-01-01T12:00:00.000000Z"' in body.canonical_bytes()


def test_plans_are_deeply_immutable() -> None:
    plan = _plan()
    with pytest.raises(ValidationError):
        plan.plan_hash = "0" * 64  # type: ignore[misc]
    with pytest.raises(ValidationError):
        plan.body.tool = "fake.delete_record"  # type: ignore[misc]
    with pytest.raises(TypeError):
        plan.body.arguments["status"] = "archived"  # type: ignore[index]
    with pytest.raises(AttributeError):
        plan.body.effects.append(plan.body.effects[0])  # type: ignore[attr-defined]
    with pytest.raises(ValidationError):
        plan.body.effects[0].changes[0].after = "archived"  # type: ignore[misc]
    assert isinstance(plan.body.arguments, FrozenJsonObject)


# --- Sealing and integrity --------------------------------------------------------------------


def test_planning_is_deterministic() -> None:
    assert _plan().plan_hash == _plan().plan_hash
    assert _plan().body.canonical_bytes() == _plan().body.canonical_bytes()


def test_hash_covers_the_body_and_excludes_itself() -> None:
    plan = _plan()
    canonical = json.loads(plan.body.canonical_bytes())
    assert "plan_hash" not in canonical
    assert set(canonical) == set(PlanBody.model_fields)


TAMPERING: dict[str, Callable[[PlanBody], dict[str, Any]]] = {
    "agent identity": lambda b: {"agent": AGENT.model_copy(update={"principal_name": "ops-agent"})},
    "token": lambda b: {"agent": AGENT.model_copy(update={"token_id": UUID(int=9)})},
    "tool": lambda b: {"tool": "fake.delete_record"},
    "arguments": lambda b: {
        "arguments": FrozenJsonObject({"record_id": "rec-0001", "status": "archived"})
    },
    "resource": lambda b: {
        "resources": (ResourceRef(kind="fake.record", id="rec-0002"),),
        "effects": tuple(
            e.model_copy(update={"resource": ResourceRef(kind="fake.record", id="rec-0002")})
            for e in b.effects
        ),
        "preconditions": tuple(
            p.model_copy(update={"resource": ResourceRef(kind="fake.record", id="rec-0002")})
            for p in b.preconditions
        ),
    },
    "effect": lambda b: {
        "effects": (
            b.effects[0].model_copy(
                update={"changes": (FieldChange(field="status", before="open", after="archived"),)}
            ),
        )
    },
    "precondition": lambda b: {
        "preconditions": tuple(
            p.model_copy(update={"version": "4"}) if p.type == "version_equals" else p
            for p in b.preconditions
        )
    },
    "policy revision": lambda b: {
        "policy": b.policy.model_copy(update={"policy_revision": "other"})
    },
    "policy digest": lambda b: {"policy": b.policy.model_copy(update={"policy_digest": "0" * 64})},
    "policy decision": lambda b: {"policy": b.policy.model_copy(update={"decision": "allow"})},
    "schema fingerprint": lambda b: {"schema_fingerprint": "0" * 64},
    "guarantee": lambda b: {"guarantee": "transactional"},
    "expiry": lambda b: {"expires_at": b.expires_at + timedelta(seconds=1)},
    "created": lambda b: {"created_at": b.created_at - timedelta(microseconds=1)},
    "target": lambda b: {"target": TargetRef(connector="fake", system="fake:other")},
}


@pytest.mark.parametrize("field", list(TAMPERING))
def test_any_change_breaks_the_hash(field: str) -> None:
    original = _plan()
    tampered = PlanBody(**_body(**TAMPERING[field](original.body)))

    assert tampered.canonical_bytes() != original.body.canonical_bytes()
    with pytest.raises(PlanIntegrityError):
        Plan(body=tampered, plan_hash=original.plan_hash)
    assert seal_plan(tampered).plan_hash != original.plan_hash


def test_a_supplied_hash_is_never_trusted() -> None:
    with pytest.raises(PlanIntegrityError):
        Plan(body=_plan().body, plan_hash="0" * 64)


def test_model_copy_cannot_smuggle_a_stale_hash() -> None:
    plan = _plan()
    forged = plan.model_copy(update={"body": PlanBody(**_body(tool="fake.delete_record"))})
    with pytest.raises(PlanIntegrityError):
        verify_plan(forged)


def test_stored_round_trip() -> None:
    plan = _plan()
    assert load_plan(plan.body.canonical_bytes(), plan.plan_hash) == plan


def test_stored_bytes_must_match_the_hash() -> None:
    plan = _plan()
    with pytest.raises(PlanIntegrityError, match="recorded hash"):
        load_plan(plan.body.canonical_bytes().replace(b"closed", b"archiv"), plan.plan_hash)


def test_stored_bytes_must_be_canonical() -> None:
    plan = _plan()
    pretty = json.dumps(json.loads(plan.body.canonical_bytes()), indent=2).encode()
    from sentinel.plans.canonical import sha256_hex  # noqa: PLC0415

    with pytest.raises(PlanIntegrityError, match="canonical form"):
        load_plan(pretty, sha256_hex(pretty))


def test_garbage_bytes_are_rejected() -> None:
    from sentinel.plans.canonical import sha256_hex  # noqa: PLC0415

    for data in [b"", b"{}", b"not json", b'{"format":"sentinel.plan/1"}']:
        with pytest.raises(PlanIntegrityError):
            load_plan(data, sha256_hex(data))


def test_hash_matches_what_postgres_will_compute() -> None:
    """B1's actions.plan_hash is sha256(plan_canonical); the Python hash must agree."""
    import hashlib  # noqa: PLC0415

    plan = _plan()
    assert hashlib.sha256(plan.body.canonical_bytes()).hexdigest() == plan.plan_hash


def test_plan_fits_the_database_limit() -> None:
    assert len(_plan().body.canonical_bytes()) < 65536


def test_set_status_args_are_frozen() -> None:
    args = SetStatusArgs(record_id="rec-0001", status="closed")
    with pytest.raises(ValidationError):
        args.status = "open"  # type: ignore[misc]
