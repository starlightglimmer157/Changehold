"""B5: ``plan_data_safe_to_store`` is a real boolean or absent, and only ``True`` permits storage.

The declaration is the tool author's assertion that the tool's plans are safe to keep in clear
text. It is not secret detection, so the one thing the model can do is refuse to guess what an
author meant: ``"yes"`` and ``1`` are not ``True``.
"""

from datetime import UTC, datetime
from typing import Any, NoReturn, cast
from uuid import uuid4

import pytest
from pydantic import ValidationError

from sentinel.actions.errors import SensitiveDataGateError
from sentinel.actions.store import persist_plan
from sentinel.connectors.base import ToolArguments, ToolDefinition
from sentinel.connectors.catalogue import ToolCatalogue
from sentinel.db.database import Database
from sentinel.identity.schemas import AuthenticatedAgent
from sentinel.plans.models import Plan
from sentinel.plans.planner import plan_tool_call
from tests.integration.lifecycle_support import LedgerStore, ledger_catalogue, policy_for


class _Arguments(ToolArguments):
    record_id: str


def _definition(**declaration: Any) -> ToolDefinition:
    return ToolDefinition(
        connector="ledger",
        operation="set_status",
        description="A test tool.",
        effect_class="write",
        guarantee="conditional",
        arguments=_Arguments,
        **declaration,
    )


# --- The model --------------------------------------------------------------------------------


def test_an_absent_declaration_means_not_declared() -> None:
    assert _definition().plan_data_safe_to_store is None


@pytest.mark.parametrize("value", [True, False, None])
def test_a_real_boolean_or_none_is_accepted(value: bool | None) -> None:
    assert _definition(plan_data_safe_to_store=value).plan_data_safe_to_store is value


@pytest.mark.parametrize(
    "value", ["yes", "true", 1, "on", "True", "1", "false", "no", "off", "", 0, 1.0]
)
def test_other_values_are_rejected_instead_of_coerced(value: object) -> None:
    with pytest.raises(ValidationError) as caught:
        _definition(plan_data_safe_to_store=value)

    assert [error["loc"] for error in caught.value.errors()] == [("plan_data_safe_to_store",)]


def test_the_declaration_does_not_change_the_tool_fingerprint() -> None:
    """The flag is not part of the fingerprint, so the plan format and stored hashes stand."""
    assert (
        _definition(plan_data_safe_to_store=True).fingerprint()
        == _definition(plan_data_safe_to_store=None).fingerprint()
    )


# --- The persistence gate ---------------------------------------------------------------------


class _Reached(Exception):
    """Raised by the stand-in database: the gate let the plan through to storage."""


class _StandInDatabase:
    def transaction(self) -> NoReturn:
        raise _Reached


def _plan(catalogue: ToolCatalogue, store: LedgerStore) -> Plan:
    agent = AuthenticatedAgent(principal_id=uuid4(), principal_name="agent-a", token_id=uuid4())
    return plan_tool_call(
        catalogue=catalogue,
        policy=policy_for(agent, "allow"),
        agent=agent,
        tool="ledger.set_status",
        arguments={"record_id": store.add(), "status": "closed"},
        created_at=datetime.now(UTC),
    )


@pytest.mark.parametrize("declaration", [None, False])
def test_the_gate_refuses_anything_but_an_explicit_true(declaration: bool | None) -> None:
    store = LedgerStore()
    catalogue = ledger_catalogue(store, safe_to_store=declaration)

    # No database is reachable here: the refusal must come before any storage is attempted.
    with pytest.raises(SensitiveDataGateError, match="not declared"):
        persist_plan(
            database=cast(Database, None), catalogue=catalogue, plan=_plan(catalogue, store)
        )


def test_an_explicit_true_passes_the_gate() -> None:
    store = LedgerStore()
    catalogue = ledger_catalogue(store, safe_to_store=True)

    with pytest.raises(_Reached):
        persist_plan(
            database=cast(Database, _StandInDatabase()),
            catalogue=catalogue,
            plan=_plan(catalogue, store),
        )


@pytest.mark.parametrize("value", ["yes", "true", 1, "on"])
def test_a_connector_cannot_be_built_with_a_coerced_declaration(value: object) -> None:
    with pytest.raises(ValidationError):
        ledger_catalogue(LedgerStore(), safe_to_store=value)
