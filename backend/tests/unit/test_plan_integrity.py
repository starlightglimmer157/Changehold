"""B4.1: golden vector for the plan format, field-by-field tampering and the size limit."""

import hashlib
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

import pytest

from sentinel.connectors.catalogue import ToolCatalogue
from sentinel.connectors.fake import FakeConnector, demo_store
from sentinel.identity.schemas import AuthenticatedAgent
from sentinel.plans.errors import PlanIntegrityError, PlanTooLargeError
from sentinel.plans.models import (
    MAX_PLAN_BYTES,
    PLAN_FORMAT,
    Effect,
    FieldChange,
    FieldEquals,
    Plan,
    PlanBody,
    ProposedChange,
    Resolution,
    ResourceExists,
    ResourceRef,
    TargetRef,
    VersionEquals,
    load_plan,
    seal_plan,
    verify_plan,
)
from sentinel.plans.planner import plan_tool_call
from sentinel.policy.loader import parse_policy
from sentinel.policy.models import PolicyDecision

RECORD = ResourceRef(kind="fake.record", id="rec-0001")


def representative_body() -> PlanBody:
    """Built only from literals, so the vector depends on the plan format and nothing else."""
    return PlanBody(
        format="sentinel.plan/1",
        agent=AuthenticatedAgent(
            principal_id=UUID("01000000-0000-7000-8000-000000000001"),
            principal_name="data-agent",
            token_id=UUID("01000000-0000-7000-8000-000000000002"),
        ),
        connector="fake",
        tool="fake.set_status",
        effect_class="write",
        guarantee="best_effort",
        schema_version=1,
        schema_fingerprint="a" * 64,
        arguments={"status": "closed", "record_id": "rec-0001"},  # type: ignore[arg-type]
        target=TargetRef(connector="fake", system="fake:demo"),
        resources=(RECORD,),
        effects=(
            Effect(
                resource=RECORD,
                operation="update",
                changes=(
                    FieldChange(field="status", before="open", after="closed"),
                    FieldChange(field="api_key", redacted=True),
                ),
            ),
        ),
        preconditions=(
            ResourceExists(type="resource_exists", resource=RECORD),
            VersionEquals(type="version_equals", resource=RECORD, version="3"),
            FieldEquals(type="field_equals", resource=RECORD, field="owner", expected="Zoë"),
        ),
        policy=PolicyDecision(
            decision="approve",
            reason="matched_approve",
            rule_id="status-changes",
            policy_revision="golden-1",
            policy_digest="b" * 64,
            explanation="Requires human approval before it can run.",
        ),
        created_at=datetime(2027, 1, 1, 12, 0, tzinfo=UTC),
        expires_at=datetime(2027, 1, 1, 13, 0, tzinfo=UTC),
    )


# Written by hand from RFC 8785 (keys sorted, no whitespace, UTF-8), not copied from the output.
# If this test fails, stored plans from earlier releases may no longer load: change the plan
# format identifier rather than editing these bytes.
_RESOURCE = b'"resource":{"id":"rec-0001","kind":"fake.record"}'
GOLDEN_BYTES = (
    b'{"agent":{"principal_id":"01000000-0000-7000-8000-000000000001",'
    b'"principal_name":"data-agent","token_id":"01000000-0000-7000-8000-000000000002"},'
    b'"arguments":{"record_id":"rec-0001","status":"closed"},'
    b'"connector":"fake",'
    b'"created_at":"2027-01-01T12:00:00.000000Z",'
    b'"effect_class":"write",'
    b'"effects":[{"changes":['
    b'{"after":"closed","before":"open","field":"status","redacted":false},'
    b'{"after":null,"before":null,"field":"api_key","redacted":true}],'
    b'"operation":"update",' + _RESOURCE + b"}],"
    b'"expires_at":"2027-01-01T13:00:00.000000Z",'
    b'"format":"sentinel.plan/1",'
    b'"guarantee":"best_effort",'
    b'"policy":{"decision":"approve",'
    b'"explanation":"Requires human approval before it can run.",'
    b'"policy_digest":"' + b"b" * 64 + b'",'
    b'"policy_revision":"golden-1","reason":"matched_approve","rule_id":"status-changes"},'
    b'"preconditions":[{' + _RESOURCE + b',"type":"resource_exists"},'
    b"{" + _RESOURCE + b',"type":"version_equals","version":"3"},'
    b'{"expected":"Zo\xc3\xab","field":"owner",' + _RESOURCE + b',"type":"field_equals"}],'
    b'"resources":[{"id":"rec-0001","kind":"fake.record"}],'
    b'"schema_fingerprint":"' + b"a" * 64 + b'",'
    b'"schema_version":1,'
    b'"target":{"connector":"fake","system":"fake:demo"},'
    b'"tool":"fake.set_status"}'
)
GOLDEN_HASH = "f86298d9edf2df9b6ce2ae4af0d3dc502e61eb8fd22b14fecd123ed8913efe49"


def test_golden_vector() -> None:
    plan = seal_plan(representative_body())

    assert PLAN_FORMAT == "sentinel.plan/1"
    assert plan.body.format == "sentinel.plan/1"
    assert plan.body.canonical_bytes() == GOLDEN_BYTES
    assert plan.plan_hash == GOLDEN_HASH
    assert hashlib.sha256(GOLDEN_BYTES).hexdigest() == GOLDEN_HASH


def test_a_stored_golden_plan_still_loads() -> None:
    loaded = load_plan(GOLDEN_BYTES, GOLDEN_HASH)
    assert loaded == seal_plan(representative_body())


# --- Tampering, one field at a time ------------------------------------------------------------


@pytest.mark.parametrize(
    ("field", "value"),
    [("connector", "other"), ("effect_class", "destructive"), ("schema_version", 2)],
)
def test_changing_only_this_field_breaks_the_hash(field: str, value: Any) -> None:
    original = seal_plan(representative_body())
    # model_copy skips validation, so exactly one field differs, even where the validators
    # would require others to change with it (connector).
    body = original.body.model_copy(update={field: value})
    forged = original.model_copy(update={"body": body})

    assert body.canonical_bytes() != original.body.canonical_bytes()
    with pytest.raises(PlanIntegrityError):
        verify_plan(forged)
    stored = body.canonical_bytes()
    with pytest.raises(PlanIntegrityError):
        load_plan(stored, original.plan_hash)


def test_a_consistent_connector_swap_is_still_detected() -> None:
    original = seal_plan(representative_body())
    swapped = PlanBody(
        **{
            **dict(original.body),
            "connector": "other",
            "tool": "other.set_status",
            "target": TargetRef(connector="other", system="fake:demo"),
        }
    )
    with pytest.raises(PlanIntegrityError):
        Plan(body=swapped, plan_hash=original.plan_hash)


# --- The size limit ----------------------------------------------------------------------------


def body_of_size(size: int, base: PlanBody | None = None) -> PlanBody:
    """A plan (by default the representative one) padded to exactly ``size`` canonical bytes."""
    base = base or representative_body()

    def padded(length: int) -> PlanBody:
        return PlanBody(**{**dict(base), "arguments": {"record_id": "x" * length}})

    return padded(size - len(padded(0).canonical_bytes()))


def test_a_plan_at_the_limit_is_accepted() -> None:
    plan = seal_plan(body_of_size(MAX_PLAN_BYTES))
    assert len(plan.body.canonical_bytes()) == MAX_PLAN_BYTES == 65536


def test_one_byte_over_the_limit_is_refused() -> None:
    body = body_of_size(MAX_PLAN_BYTES + 1)
    with pytest.raises(PlanTooLargeError):
        seal_plan(body)
    data = body.canonical_bytes()
    with pytest.raises(PlanTooLargeError):
        load_plan(data, hashlib.sha256(data).hexdigest())


def test_planning_an_oversized_change_raises_plan_too_large() -> None:
    class Huge(FakeConnector):
        def plan(self, tool: Any, arguments: Any, resolution: Resolution) -> ProposedChange:
            change = FieldChange(field="notes", before="", after="x" * MAX_PLAN_BYTES)
            return ProposedChange(
                effects=(
                    Effect(resource=resolution.resources[0], operation="update", changes=(change,)),
                ),
                preconditions=(),
            )

    policy = parse_policy(
        b"version: 1\nrevision: t\nrules:\n  - id: r\n    agents: [data-agent]\n"
        b"    tools: [fake.set_status]\n    decision: approve\n"
    )
    with pytest.raises(PlanTooLargeError):
        plan_tool_call(
            catalogue=ToolCatalogue([Huge(demo_store())]),
            policy=policy,
            agent=representative_body().agent,
            tool="fake.set_status",
            arguments={"record_id": "rec-0001", "status": "closed"},
            created_at=datetime.now(UTC),
            lifetime=timedelta(hours=1),
        )
