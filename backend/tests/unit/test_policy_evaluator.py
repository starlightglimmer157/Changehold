import itertools
import random
import socket
from typing import Any
from uuid import uuid4

import pytest

from sentinel.identity.schemas import AuthenticatedAgent
from sentinel.policy.evaluator import evaluate
from sentinel.policy.loader import parse_policy
from sentinel.policy.models import Policy, PolicyDecision


def _agent(name: str = "data-agent") -> AuthenticatedAgent:
    return AuthenticatedAgent(principal_id=uuid4(), principal_name=name, token_id=uuid4())


def _policy(rules: list[tuple[str, list[str], list[str], str]], revision: str = "r1") -> Policy:
    lines = [f"version: 1\nrevision: {revision}\nrules:"]
    if not rules:
        lines = [f"version: 1\nrevision: {revision}\nrules: []"]
    for rule_id, agents, tools, decision in rules:
        quoted_agents = ", ".join(f'"{a}"' for a in agents)
        quoted_tools = ", ".join(f'"{t}"' for t in tools)
        lines.append(
            f"  - id: {rule_id}\n    agents: [{quoted_agents}]\n"
            f"    tools: [{quoted_tools}]\n    decision: {decision}"
        )
    return parse_policy(("\n".join(lines) + "\n").encode())


SAMPLE = _policy(
    [
        ("reads", ["data-agent"], ["postgres.read_customer"], "allow"),
        ("writes", ["data-agent"], ["postgres.update_customer"], "approve"),
        ("no-deletes", ["*"], ["filesystem.delete"], "deny"),
    ]
)


def _check(result: PolicyDecision, decision: str, reason: str, rule_id: str | None) -> None:
    assert (result.decision, result.reason, result.rule_id) == (decision, reason, rule_id)


# --- Single rules -----------------------------------------------------------------------------


def test_explicit_allow() -> None:
    _check(evaluate(SAMPLE, _agent(), "postgres.read_customer"), "allow", "matched_allow", "reads")


def test_explicit_approve_is_not_allow() -> None:
    result = evaluate(SAMPLE, _agent(), "postgres.update_customer")
    _check(result, "approve", "matched_approve", "writes")
    assert result.decision != "allow"


def test_explicit_deny() -> None:
    _check(evaluate(SAMPLE, _agent(), "filesystem.delete"), "deny", "matched_deny", "no-deletes")


def test_unknown_tool_is_denied() -> None:
    _check(evaluate(SAMPLE, _agent(), "postgres.drop_table"), "deny", "no_matching_rule", None)


def test_unknown_agent_is_denied() -> None:
    _check(
        evaluate(SAMPLE, _agent("stranger"), "postgres.read_customer"),
        "deny",
        "no_matching_rule",
        None,
    )


def test_empty_policy_denies_everything() -> None:
    _check(
        evaluate(_policy([]), _agent(), "postgres.read_customer"), "deny", "no_matching_rule", None
    )


def test_decision_reports_the_policy_revision_and_digest() -> None:
    policy = _policy([("reads", ["data-agent"], ["postgres.read"], "allow")], revision="2027-01")
    result = evaluate(policy, _agent(), "postgres.read")
    assert result.policy_revision == "2027-01"
    assert result.policy_digest == policy.digest


# --- Precedence -------------------------------------------------------------------------------

OVERLAP = [
    ("a-allow", ["data-agent"], ["postgres.update"], "allow"),
    ("b-approve", ["data-agent"], ["postgres.update"], "approve"),
    ("c-deny", ["data-agent"], ["postgres.update"], "deny"),
]


@pytest.mark.parametrize(
    ("subset", "expected"),
    [
        ((0, 1, 2), ("deny", "c-deny")),
        ((0, 2), ("deny", "c-deny")),
        ((1, 2), ("deny", "c-deny")),
        ((0, 1), ("approve", "b-approve")),
    ],
)
def test_deny_beats_approve_beats_allow(subset: tuple[int, ...], expected: tuple[str, str]) -> None:
    result = evaluate(_policy([OVERLAP[i] for i in subset]), _agent(), "postgres.update")
    assert (result.decision, result.rule_id) == expected


def test_wildcard_deny_overrides_specific_allow() -> None:
    policy = _policy(
        [
            ("let-it", ["data-agent"], ["filesystem.delete"], "allow"),
            ("never", ["*"], ["*"], "deny"),
        ]
    )
    _check(evaluate(policy, _agent(), "filesystem.delete"), "deny", "matched_deny", "never")


def test_yaml_order_never_matters() -> None:
    # Compare the outcome, not the digest: reordered files are different bytes.
    agent = _agent()
    results = set()
    for order in itertools.permutations(OVERLAP):
        result = evaluate(_policy(list(order)), agent, "postgres.update")
        results.add((result.decision, result.reason, result.rule_id))
    assert results == {("deny", "matched_deny", "c-deny")}


def test_ties_report_the_smallest_rule_id() -> None:
    rules = [
        ("zeta", ["data-agent"], ["postgres.read"], "allow"),
        ("alpha", ["data-agent"], ["postgres.read"], "allow"),
        ("mid", ["data-agent"], ["postgres.read"], "allow"),
    ]
    for order in itertools.permutations(rules):
        assert evaluate(_policy(list(order)), _agent(), "postgres.read").rule_id == "alpha"


def test_rule_id_tie_break_uses_code_point_order() -> None:
    rules = [
        ("b", ["data-agent"], ["postgres.read"], "deny"),
        ("a-2", ["data-agent"], ["postgres.read"], "deny"),
        ("a.1", ["data-agent"], ["postgres.read"], "deny"),
    ]
    # "-" (0x2d) < "." (0x2e) < "b"
    assert evaluate(_policy(rules), _agent(), "postgres.read").rule_id == "a-2"


def test_randomised_policies_follow_the_precedence_rule() -> None:
    rng = random.Random(1234)  # noqa: S311 - deterministic test data, not security
    agents = ["data-agent", "ops-agent"]
    tools = ["postgres.read", "postgres.write", "filesystem.read"]
    for trial in range(200):
        rules = []
        for i in range(rng.randint(0, 6)):
            decision = rng.choice(["allow", "approve", "deny"])
            wildcard = decision == "deny" and rng.random() < 0.3
            rules.append(
                (
                    f"r{trial}-{i}",
                    ["*"] if wildcard else rng.sample(agents, rng.randint(1, 2)),
                    rng.sample(tools, rng.randint(1, 3)),
                    decision,
                )
            )
        policy = _policy(rules)
        for agent_name, tool in itertools.product(agents + ["nobody"], tools):
            matched = {d for _, a, t, d in rules if (a == ["*"] or agent_name in a) and tool in t}
            expected = next((d for d in ("deny", "approve", "allow") if d in matched), "deny")
            assert evaluate(policy, _agent(agent_name), tool).decision == expected


# --- Matching ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("agent", "tool"),
    [
        ("Data-Agent", "postgres.read_customer"),
        ("data-agent", "Postgres.read_customer"),
        ("data-agent", "postgres.READ_CUSTOMER"),
        ("data-agent ", "postgres.read_customer"),
        ("data-agen", "postgres.read_customer"),
        ("data-agent", "postgres.read_customer_extra"),
        ("data-agent", "postgres.read"),
    ],
)
def test_matching_is_exact_and_case_sensitive(agent: str, tool: str) -> None:
    policy = _policy([("reads", ["data-agent"], ["postgres.read_customer"], "allow")])
    assert evaluate(policy, _agent(agent), tool).decision == "deny"


@pytest.mark.parametrize(
    "tool",
    ["", " ", "*", "postgres", "postgres.", ".read", "postgres.read customer", "x" * 200, "p.r\n"],
)
def test_invalid_tool_names_are_denied_even_by_a_wildcard_rule(tool: str) -> None:
    policy = _policy([("all", ["*"], ["*"], "deny")])
    _check(evaluate(policy, _agent(), tool), "deny", "invalid_tool_name", None)


def test_a_tool_literally_named_star_cannot_exist() -> None:
    policy = _policy([("deny-star", ["data-agent"], ["*"], "deny")])
    assert evaluate(policy, _agent(), "*").reason == "invalid_tool_name"


def test_wildcard_deny_matches_every_agent_and_tool() -> None:
    policy = _policy([("lockdown", ["*"], ["*"], "deny")])
    for name, tool in [("data-agent", "postgres.read"), ("ops-agent", "filesystem.write")]:
        _check(evaluate(policy, _agent(name), tool), "deny", "matched_deny", "lockdown")


# --- Safety of the interface ------------------------------------------------------------------


@pytest.mark.parametrize("agent", [{"principal_name": "data-agent"}, "data-agent", None])
def test_identity_must_be_an_authenticated_agent(agent: Any) -> None:
    with pytest.raises(TypeError, match="AuthenticatedAgent"):
        evaluate(SAMPLE, agent, "postgres.read_customer")


def test_evaluate_accepts_no_identity_override() -> None:
    with pytest.raises(TypeError):
        evaluate(  # type: ignore[call-arg]
            SAMPLE, _agent("stranger"), "postgres.read_customer", principal_name="data-agent"
        )


def test_policy_must_be_loaded() -> None:
    with pytest.raises(TypeError, match="loaded Policy"):
        evaluate(SAMPLE.document, _agent(), "postgres.read_customer")  # type: ignore[arg-type]


def test_explanations_reveal_no_policy_internals() -> None:
    for tool in ["postgres.read_customer", "postgres.update_customer", "filesystem.delete", "x.y"]:
        explanation = evaluate(SAMPLE, _agent(), tool).explanation
        for internal in ["reads", "writes", "no-deletes", "data-agent", "r1", SAMPLE.digest]:
            assert internal not in explanation


def test_evaluation_performs_no_io(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("evaluate() must not perform I/O")

    monkeypatch.setattr("builtins.open", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr("time.time", forbidden)
    for tool in ["postgres.read_customer", "postgres.update_customer", "postgres.nothing"]:
        evaluate(SAMPLE, _agent(), tool)


def test_evaluation_is_repeatable() -> None:
    agent = _agent()
    first = evaluate(SAMPLE, agent, "postgres.update_customer")
    assert all(evaluate(SAMPLE, agent, "postgres.update_customer") == first for _ in range(100))
