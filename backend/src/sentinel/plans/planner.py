"""Turn an authenticated tool call into a sealed plan, or refuse.

1. The agent comes from B2 authentication, never from the request.
2. Look up the tool in the catalogue.
3. Validate the arguments against the tool's schema.
4. Evaluate B3 policy. On ``deny``, stop: no plan exists.
5. Reads are not planned (SPEC §10.2).
6. The connector resolves the target and describes the change. Neither changes anything.
7. Seal: canonical bytes, SHA-256, then verification.

``approve`` and ``allow`` both produce a plan; the decision is recorded inside it, and nothing
is executed here. The function is synchronous and deterministic for a given connector state and
``created_at``.
"""

from collections.abc import Mapping
from datetime import datetime, timedelta
from typing import Any

from pydantic import ValidationError

from sentinel.connectors.catalogue import ToolCatalogue
from sentinel.identity.schemas import AuthenticatedAgent
from sentinel.plans.canonical import FrozenJsonObject
from sentinel.plans.errors import InvalidPlanError, NotPlannableError, PolicyDeniedError
from sentinel.plans.models import PLAN_FORMAT, Plan, PlanBody, seal_plan, verify_plan
from sentinel.policy.evaluator import evaluate
from sentinel.policy.models import Policy

DEFAULT_PLAN_LIFETIME = timedelta(hours=1)


def plan_tool_call(
    *,
    catalogue: ToolCatalogue,
    policy: Policy,
    agent: AuthenticatedAgent,
    tool: str,
    arguments: Mapping[str, Any],
    created_at: datetime,
    lifetime: timedelta = DEFAULT_PLAN_LIFETIME,
) -> Plan:
    if not isinstance(agent, AuthenticatedAgent):
        raise TypeError("agent must be an AuthenticatedAgent from token authentication")

    connector, definition = catalogue.tool(tool)
    validated = catalogue.validate_arguments(definition, arguments)

    decision = evaluate(policy, agent, definition.name)
    if decision.decision == "deny":
        raise PolicyDeniedError(decision)
    if definition.effect_class == "read":
        raise NotPlannableError("read tools are executed directly, not planned")

    resolution = connector.resolve(definition, validated)
    change = connector.plan(definition, validated, resolution)

    try:
        body = PlanBody(
            format=PLAN_FORMAT,
            agent=agent,
            connector=definition.connector,
            tool=definition.name,
            effect_class=definition.effect_class,
            guarantee=definition.guarantee,
            schema_version=definition.schema_version,
            schema_fingerprint=definition.fingerprint(),
            arguments=FrozenJsonObject(validated.model_dump(mode="json")),
            target=resolution.target,
            resources=resolution.resources,
            effects=change.effects,
            preconditions=change.preconditions,
            policy=decision,
            created_at=created_at,
            expires_at=created_at + lifetime,
        )
    except ValidationError as error:
        # Locations and messages only: inputs are hidden (hide_input_in_errors).
        problems = sorted(
            {
                f"{'.'.join(str(p) for p in item['loc']) or '(plan)'}: {item['msg']}"
                for item in error.errors(include_input=False, include_url=False)
            }
        )
        raise InvalidPlanError(
            f"the connector produced an invalid plan: {'; '.join(problems)}"
        ) from None

    plan = seal_plan(body)
    verify_plan(plan)
    return plan
