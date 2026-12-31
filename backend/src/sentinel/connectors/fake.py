"""A fake connector over in-memory records. For development and tests only.

It never changes its store, offers no concurrency or atomicity guarantees, and declares
``best_effort``. Its purpose is to exercise the contract: argument validation, resolution,
effects with before/after values, redaction and preconditions.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Annotated, Literal

from pydantic import Field

from sentinel.connectors.base import Connector, ToolArguments, ToolDefinition
from sentinel.connectors.errors import PlanningError, ResolutionError
from sentinel.plans.models import (
    Effect,
    FieldChange,
    FieldEquals,
    ProposedChange,
    Resolution,
    ResourceExists,
    ResourceRef,
    TargetRef,
    VersionEquals,
)

RecordId = Annotated[str, Field(pattern=r"^rec-[0-9]{4}$")]
Status = Literal["open", "closed", "archived"]


@dataclass(frozen=True)
class FakeRecord:
    id: str
    status: Status
    owner: str
    version: int
    api_key: str  # sensitive: must never appear in a plan


@dataclass
class FakeStore:
    """Read-only to the connector. ``reads`` records every lookup so tests can see them."""

    records: Mapping[str, FakeRecord]
    system: str = "fake:demo"
    reads: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.records = MappingProxyType(dict(self.records))

    def get(self, record_id: str) -> FakeRecord | None:
        self.reads.append(record_id)
        return self.records.get(record_id)


class ReadRecordArgs(ToolArguments):
    record_id: RecordId


class SetStatusArgs(ToolArguments):
    record_id: RecordId
    status: Status


class DeleteRecordArgs(ToolArguments):
    record_id: RecordId


_TOOLS = (
    ToolDefinition(
        connector="fake",
        operation="read_record",
        description="Read one fake record.",
        effect_class="read",
        guarantee="best_effort",
        arguments=ReadRecordArgs,
    ),
    ToolDefinition(
        connector="fake",
        operation="set_status",
        description="Change a fake record's status.",
        effect_class="write",
        guarantee="best_effort",
        arguments=SetStatusArgs,
        # Record ids and statuses only; demo data, nothing secret.
        plan_data_safe_to_store=True,
    ),
    ToolDefinition(
        connector="fake",
        operation="delete_record",
        description="Delete a fake record.",
        effect_class="destructive",
        guarantee="best_effort",
        arguments=DeleteRecordArgs,
        # api_key is redacted in the effect and never enters the plan.
        plan_data_safe_to_store=True,
    ),
)


def _record_args(arguments: ToolArguments) -> ReadRecordArgs | SetStatusArgs | DeleteRecordArgs:
    if not isinstance(arguments, ReadRecordArgs | SetStatusArgs | DeleteRecordArgs):
        raise PlanningError("arguments do not belong to this connector")
    return arguments


class FakeConnector(Connector):
    id = "fake"

    def __init__(self, store: FakeStore) -> None:
        self._store = store

    def describe(self) -> tuple[ToolDefinition, ...]:
        return _TOOLS

    def _record(self, record_id: str) -> FakeRecord:
        record = self._store.get(record_id)
        if record is None:
            raise ResolutionError("no such record")
        return record

    @staticmethod
    def _ref(record: FakeRecord) -> ResourceRef:
        return ResourceRef(kind="fake.record", id=record.id)

    def resolve(self, tool: ToolDefinition, arguments: ToolArguments) -> Resolution:
        record = self._record(_record_args(arguments).record_id)
        return Resolution(
            target=TargetRef(connector=self.id, system=self._store.system),
            resources=(self._ref(record),),
        )

    def plan(
        self, tool: ToolDefinition, arguments: ToolArguments, resolution: Resolution
    ) -> ProposedChange:
        record = self._record(_record_args(arguments).record_id)
        ref = self._ref(record)
        if ref not in resolution.resources:
            raise PlanningError("the record changed identity since resolution")
        observed = (
            ResourceExists(type="resource_exists", resource=ref),
            VersionEquals(type="version_equals", resource=ref, version=str(record.version)),
        )

        if isinstance(arguments, SetStatusArgs):
            if arguments.status == record.status:
                raise PlanningError("the record already has that status")
            return ProposedChange(
                effects=(
                    Effect(
                        resource=ref,
                        operation="update",
                        changes=(
                            FieldChange(
                                field="status", before=record.status, after=arguments.status
                            ),
                        ),
                    ),
                ),
                preconditions=(
                    *observed,
                    FieldEquals(
                        type="field_equals", resource=ref, field="status", expected=record.status
                    ),
                ),
            )

        if isinstance(arguments, DeleteRecordArgs):
            return ProposedChange(
                effects=(
                    Effect(
                        resource=ref,
                        operation="delete",
                        changes=(
                            FieldChange(field="status", before=record.status),
                            FieldChange(field="owner", before=record.owner),
                            FieldChange(field="api_key", redacted=True),
                        ),
                    ),
                ),
                preconditions=observed,
            )

        raise PlanningError("this tool is not planned")


def demo_store() -> FakeStore:
    """Deterministic records for local development. The api_key values are placeholders."""
    return FakeStore(
        records={
            "rec-0001": FakeRecord("rec-0001", "open", "alice", 3, "placeholder-key-1"),
            "rec-0002": FakeRecord("rec-0002", "closed", "bob", 7, "placeholder-key-2"),
        }
    )
