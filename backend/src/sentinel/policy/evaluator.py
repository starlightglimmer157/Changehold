"""Pure policy evaluation: no I/O, no clock, no randomness, no state.

The same policy, agent and tool always produce the same decision.

Precedence: deny > approve > allow. Among matching rules of the winning decision, the rule
with the smallest ``id`` (Unicode code point order) is reported. YAML order never matters.
No matching rule means deny.
"""

import re
from typing import Final

from sentinel.identity.schemas import AuthenticatedAgent
from sentinel.policy.models import (
    TOOL_NAME_PATTERN,
    Decision,
    Policy,
    PolicyDecision,
    ReasonCode,
    Rule,
)

_PRECEDENCE: Final[dict[Decision, int]] = {"deny": 0, "approve": 1, "allow": 2}
_MATCHED_REASON: Final[dict[Decision, ReasonCode]] = {
    "allow": "matched_allow",
    "approve": "matched_approve",
    "deny": "matched_deny",
}
_TOOL_NAME = re.compile(TOOL_NAME_PATTERN)
_MAX_TOOL_NAME_LENGTH = 128

_EXPLANATIONS: Final[dict[ReasonCode, str]] = {
    "matched_allow": "Allowed by policy.",
    "matched_approve": "Requires human approval before it can run.",
    "matched_deny": "Denied by policy.",
    "no_matching_rule": "Denied: no policy rule permits this tool for this agent.",
    "invalid_tool_name": "Denied: the tool name is not valid.",
}


def _result(
    policy: Policy, decision: Decision, reason: ReasonCode, rule: Rule | None
) -> PolicyDecision:
    return PolicyDecision(
        decision=decision,
        reason=reason,
        rule_id=rule.id if rule is not None else None,
        policy_revision=policy.revision,
        policy_digest=policy.digest,
        explanation=_EXPLANATIONS[reason],
    )


def evaluate(policy: Policy, agent: AuthenticatedAgent, tool: str) -> PolicyDecision:
    """Decide whether ``agent`` may call ``tool``.

    ``agent`` must be the context produced by B2 authentication. There is deliberately no way
    to pass an identity any other way.
    """
    if not isinstance(policy, Policy):
        raise TypeError("policy must be a loaded Policy")
    if not isinstance(agent, AuthenticatedAgent):
        raise TypeError("agent must be an AuthenticatedAgent from token authentication")

    if (
        not isinstance(tool, str)
        or len(tool) > _MAX_TOOL_NAME_LENGTH
        or _TOOL_NAME.fullmatch(tool) is None
    ):
        return _result(policy, "deny", "invalid_tool_name", None)

    matching = [r for r in policy.document.rules if r.matches(agent.principal_name, tool)]
    if not matching:
        return _result(policy, "deny", "no_matching_rule", None)

    winner = min(matching, key=lambda r: (_PRECEDENCE[r.decision], r.id))
    return _result(policy, winner.decision, _MATCHED_REASON[winner.decision], winner)
