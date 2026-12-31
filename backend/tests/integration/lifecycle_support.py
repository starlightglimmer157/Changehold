"""Test-only connector and helpers for the action lifecycle.

``LedgerConnector`` is never registered by the application. It keeps records in memory and
implements ``apply`` with a conditional write under a lock, plus switches that make it fail,
report an uncertain outcome, block or simulate a crash, so tests can observe real target state.
"""

import secrets
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Annotated, Literal

from pydantic import Field

from sentinel.actions import operators
from sentinel.actions.models import SubmittedAction, TrustedOperator
from sentinel.actions.store import submit_tool_call
from sentinel.connectors.base import ApplyResult, Connector, ToolArguments, ToolDefinition
from sentinel.connectors.catalogue import ToolCatalogue
from sentinel.connectors.errors import (
    ApplyFailedError,
    PlanningError,
    PreconditionFailedError,
    ResolutionError,
)
from sentinel.db.database import Database
from sentinel.identity import service
from sentinel.identity.authentication import TokenAuthenticator
from sentinel.identity.schemas import AuthenticatedAgent, IssueToken, RegisterPrincipal
from sentinel.plans.models import (
    Effect,
    FieldChange,
    Plan,
    ProposedChange,
    Resolution,
    ResourceExists,
    ResourceRef,
    TargetRef,
    VersionEquals,
)
from sentinel.policy.loader import parse_policy
from sentinel.policy.models import Policy

RecordId = Annotated[str, Field(pattern=r"^r-[0-9a-f]{8}$")]
Status = Literal["open", "closed", "archived"]
Mode = Literal["normal", "fail", "uncertain", "block", "crash", "concurrent_write"]


class SimulatedCrash(BaseException):  # noqa: N818 - models a process dying, not an error
    """Escapes ``except Exception``, like the process dying mid-apply."""


class SetStatusArgs(ToolArguments):
    record_id: RecordId
    status: Status


@dataclass
class Record:
    status: Status
    version: int


@dataclass
class LedgerStore:
    records: dict[str, Record] = field(default_factory=dict)
    mode: Mode = "normal"
    apply_calls: int = 0
    entered_apply: threading.Event = field(default_factory=threading.Event)
    release: threading.Event = field(default_factory=threading.Event)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def add(self, status: Status = "open") -> str:
        record_id = f"r-{secrets.token_hex(4)}"
        self.records[record_id] = Record(status=status, version=1)
        return record_id


class LedgerConnector(Connector):
    id = "ledger"

    def __init__(
        self,
        store: LedgerStore,
        *,
        schema_version: int = 1,
        safe_to_store: bool | None = True,
    ) -> None:
        self.store = store
        self._tools = (
            ToolDefinition(
                connector="ledger",
                operation="set_status",
                description="Change a ledger record's status (test only).",
                effect_class="write",
                guarantee="conditional",
                arguments=SetStatusArgs,
                schema_version=schema_version,
                plan_data_safe_to_store=safe_to_store,
            ),
        )

    def describe(self) -> tuple[ToolDefinition, ...]:
        return self._tools

    @staticmethod
    def _ref(record_id: str) -> ResourceRef:
        return ResourceRef(kind="ledger.record", id=record_id)

    def resolve(self, tool: ToolDefinition, arguments: ToolArguments) -> Resolution:
        assert isinstance(arguments, SetStatusArgs)
        if arguments.record_id not in self.store.records:
            raise ResolutionError("no such record")
        return Resolution(
            target=TargetRef(connector="ledger", system="ledger:test"),
            resources=(self._ref(arguments.record_id),),
        )

    def plan(
        self, tool: ToolDefinition, arguments: ToolArguments, resolution: Resolution
    ) -> ProposedChange:
        assert isinstance(arguments, SetStatusArgs)
        record = self.store.records.get(arguments.record_id)
        if record is None:
            raise ResolutionError("no such record")
        if record.status == arguments.status:
            raise PlanningError("no change")
        ref = self._ref(arguments.record_id)
        return ProposedChange(
            effects=(
                Effect(
                    resource=ref,
                    operation="update",
                    changes=(
                        FieldChange(field="status", before=record.status, after=arguments.status),
                    ),
                ),
            ),
            preconditions=(
                ResourceExists(type="resource_exists", resource=ref),
                VersionEquals(type="version_equals", resource=ref, version=str(record.version)),
            ),
        )

    def apply(self, plan: Plan) -> ApplyResult:
        store = self.store
        store.apply_calls += 1
        store.entered_apply.set()
        if store.mode == "crash":
            raise SimulatedCrash
        if store.mode == "block":
            store.release.wait(timeout=30)
        if store.mode == "fail":
            raise ApplyFailedError("refused by the target")

        ref = plan.body.resources[0]
        expected = next(p for p in plan.body.preconditions if p.type == "version_equals")
        after = plan.body.effects[0].changes[0].after
        with store.lock:
            record = store.records.get(ref.id)
            if store.mode == "concurrent_write" and record is not None:
                record.version += 1  # someone else wrote between revalidation and apply
            if record is None or str(record.version) != expected.version:
                raise PreconditionFailedError("version changed")
            record.status = after
            record.version += 1
        if store.mode == "uncertain":
            raise TimeoutError("the target did not confirm")
        return ApplyResult(affected=(ref,))


def ledger_catalogue(store: LedgerStore, **kwargs: object) -> ToolCatalogue:
    return ToolCatalogue([LedgerConnector(store, **kwargs)])  # type: ignore[arg-type]


def policy_for(agent: AuthenticatedAgent, decision: str, *, revision: str = "t1") -> Policy:
    return parse_policy(
        f"version: 1\nrevision: {revision}\nrules:\n  - id: ledger\n"
        f"    agents: [{agent.principal_name}]\n    tools: [ledger.set_status]\n"
        f"    decision: {decision}\n".encode()
    )


def new_agent(database: Database) -> AuthenticatedAgent:
    """A real principal and token, authenticated through B2."""
    principal = service.register_principal(
        database, RegisterPrincipal(name=f"agent-{secrets.token_hex(4)}")
    )
    issued = service.issue_token(database, IssueToken(principal_id=principal.id))
    return TokenAuthenticator(database).authenticate(issued.token.get_secret_value())


def new_operator(database: Database) -> TrustedOperator:
    operator = operators.register_operator(database, f"op-{secrets.token_hex(4)}")
    return operators.load_trusted_operator(database, operator.name)


@dataclass
class Scenario:
    database: Database
    store: LedgerStore
    agent: AuthenticatedAgent
    catalogue: ToolCatalogue
    policy: Policy

    def submit(
        self, status: Status = "closed", record_id: str | None = None, **kwargs: object
    ) -> SubmittedAction:
        return submit_tool_call(
            database=self.database,
            catalogue=self.catalogue,
            policy=self.policy,
            agent=self.agent,
            tool="ledger.set_status",
            arguments={"record_id": record_id or self.store.add(), "status": status},
            **kwargs,  # type: ignore[arg-type]
        )


def scenario(database: Database, decision: str) -> Scenario:
    store = LedgerStore()
    agent = new_agent(database)
    return Scenario(database, store, agent, ledger_catalogue(store), policy_for(agent, decision))


def wait_until(predicate: Callable[[], bool], timeout: timedelta = timedelta(seconds=10)) -> None:
    event = threading.Event()
    deadline = timeout.total_seconds()
    waited = 0.0
    while not predicate():
        if waited >= deadline:
            raise AssertionError("condition not reached in time")
        event.wait(0.05)
        waited += 0.05
