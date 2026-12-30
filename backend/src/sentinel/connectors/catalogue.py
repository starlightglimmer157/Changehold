"""The tool catalogue: every tool the application offers, fixed at construction.

The application builds it from an explicit list of connector instances (``registry.py``).
Nothing an agent sends can add a connector or name a Python import path.
"""

import re
from collections.abc import Iterable, Iterator, Mapping
from types import MappingProxyType
from typing import Any, get_args

from pydantic import BaseModel, ValidationError

from sentinel.connectors.argument_schema import argument_schema_problems
from sentinel.connectors.base import Connector, ToolArguments, ToolDefinition
from sentinel.connectors.errors import (
    CatalogueError,
    InvalidArgumentsError,
    UnknownConnectorError,
    UnknownToolError,
)
from sentinel.plans.canonical import FrozenJsonObject
from sentinel.plans.errors import CanonicalizationError

_CONNECTOR_ID = re.compile(r"[a-z][a-z0-9_]{0,63}")
MAX_REPORTED_PROBLEMS = 10
_UNKNOWN_KEY = "(unknown)"


def _declares_float(schema: Any) -> bool:
    if isinstance(schema, Mapping):
        if schema.get("type") == "number" or (
            isinstance(schema.get("type"), list) and "number" in schema["type"]
        ):
            return True
        return any(_declares_float(value) for value in schema.values())
    if isinstance(schema, list):
        return any(_declares_float(item) for item in schema)
    return False


def _declared_field_names(annotation: Any, seen: set[type]) -> Iterator[str]:
    """Every field name declared by the models reachable from ``annotation``."""
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        if annotation in seen:
            return
        seen.add(annotation)
        for name, field in annotation.model_fields.items():
            yield name
            yield from _declared_field_names(field.annotation, seen)
    for part in get_args(annotation):
        yield from _declared_field_names(part, seen)


def _describe_problems(tool: ToolDefinition, error: ValidationError) -> tuple[str, ...]:
    """Locations and error types only, safe to log or return.

    A location can contain keys the caller invented (an unknown field, or a key of an object
    argument). Only declared field names and list indexes are repeated; anything else is
    replaced. The result is deduplicated and capped.
    """
    declared = set(_declared_field_names(tool.arguments, set()))

    def part(value: int | str) -> str:
        if isinstance(value, int):
            return str(value)
        return value if value in declared else _UNKNOWN_KEY

    problems = list(
        dict.fromkeys(
            f"{'.'.join(part(p) for p in item['loc']) or '(arguments)'}: {item['type']}"
            for item in error.errors(include_input=False, include_url=False, include_context=False)
        )
    )
    if len(problems) > MAX_REPORTED_PROBLEMS:
        omitted = len(problems) - MAX_REPORTED_PROBLEMS
        problems = [*problems[:MAX_REPORTED_PROBLEMS], f"(and {omitted} more)"]
    return tuple(problems)


class ToolCatalogue:
    def __init__(self, connectors: Iterable[Connector]) -> None:
        by_id: dict[str, Connector] = {}
        tools: dict[str, tuple[Connector, ToolDefinition]] = {}
        for connector in connectors:
            if not isinstance(connector, Connector):
                raise CatalogueError(f"{type(connector).__name__} is not a Connector")
            connector_id = getattr(type(connector), "id", None)
            if not isinstance(connector_id, str) or not _CONNECTOR_ID.fullmatch(connector_id):
                raise CatalogueError(f"{type(connector).__name__} has no valid connector id")
            if connector_id in by_id:
                raise CatalogueError(f"duplicate connector {connector_id!r}")
            by_id[connector_id] = connector
            for tool in connector.describe():
                self._check_tool(connector_id, tool)
                if tool.name in tools:
                    raise CatalogueError(f"duplicate tool {tool.name!r}")
                tools[tool.name] = (connector, tool)
        self._connectors: Mapping[str, Connector] = MappingProxyType(dict(sorted(by_id.items())))
        self._tools: Mapping[str, tuple[Connector, ToolDefinition]] = MappingProxyType(
            dict(sorted(tools.items()))
        )

    @staticmethod
    def _check_tool(connector_id: str, tool: ToolDefinition) -> None:
        if not isinstance(tool, ToolDefinition):
            raise CatalogueError(f"{connector_id}: describe() must return ToolDefinitions")
        if tool.connector != connector_id:
            raise CatalogueError(
                f"{tool.name}: belongs to {tool.connector!r}, not {connector_id!r}"
            )
        if not issubclass(tool.arguments, ToolArguments):
            raise CatalogueError(f"{tool.name}: arguments must subclass ToolArguments")
        if _declares_float(tool.argument_schema()):
            raise CatalogueError(f"{tool.name}: arguments must not use floating-point numbers")
        problems = argument_schema_problems(tool.arguments)
        if problems:
            raise CatalogueError(f"{tool.name}: unsupported arguments: {'; '.join(problems)}")

    def tool_names(self) -> tuple[str, ...]:
        """Sorted. Pass to B3's ``parse_policy(known_tools=...)``."""
        return tuple(self._tools)

    def read_only_tool_names(self) -> tuple[str, ...]:
        """Sorted. Pass to ``parse_policy(read_only_tools=...)``: reads cannot need approval."""
        return tuple(n for n, (_, t) in self._tools.items() if t.effect_class == "read")

    def describe(self) -> tuple[ToolDefinition, ...]:
        return tuple(tool for _, tool in self._tools.values())

    def connector(self, connector_id: str) -> Connector:
        try:
            return self._connectors[connector_id]
        except KeyError:
            raise UnknownConnectorError("unknown connector") from None

    def tool(self, name: str) -> tuple[Connector, ToolDefinition]:
        try:
            return self._tools[name]
        except (KeyError, TypeError):
            raise UnknownToolError("unknown tool") from None

    @staticmethod
    def validate_arguments(tool: ToolDefinition, arguments: Any) -> ToolArguments:
        """Check the schema, then that the input is within the plan's JSON subset."""
        if not isinstance(arguments, Mapping):
            raise InvalidArgumentsError(tool.name, ("(arguments): must be a JSON object",))
        try:
            validated = tool.arguments.model_validate(dict(arguments))
        except ValidationError as error:
            raise InvalidArgumentsError(tool.name, _describe_problems(tool, error)) from None
        _freeze(tool, arguments)
        return validated

    @staticmethod
    def freeze_arguments(tool: ToolDefinition, validated: ToolArguments) -> FrozenJsonObject:
        """An immutable snapshot of the validated arguments: what the plan will bind.

        Take it before any connector code runs, so that nothing a connector does to the model
        (a nested list is still mutable) can change what is hashed.
        """
        try:
            # Python mode: JSON mode would silently turn NaN and infinity into null.
            dumped = validated.model_dump(warnings="error")
        except ValueError:
            raise InvalidArgumentsError(
                tool.name, ("(arguments): do not match the declared types",)
            ) from None
        return _freeze(tool, dumped)


def _freeze(tool: ToolDefinition, value: Mapping[str, Any]) -> FrozenJsonObject:
    try:
        return FrozenJsonObject(value)
    except CanonicalizationError as error:
        # The message names the rule that was broken, never a key or value.
        raise InvalidArgumentsError(tool.name, (f"(arguments): {error}",)) from None
    except RecursionError:
        raise InvalidArgumentsError(tool.name, ("(arguments): nested too deeply",)) from None
