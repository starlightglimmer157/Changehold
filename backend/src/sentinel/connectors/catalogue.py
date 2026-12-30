"""The tool catalogue: every tool the application offers, fixed at construction.

The application builds it from an explicit list of connector instances (``registry.py``).
Nothing an agent sends can add a connector or name a Python import path.
"""

import re
from collections.abc import Iterable, Mapping
from types import MappingProxyType
from typing import Any

from pydantic import ValidationError

from sentinel.connectors.base import Connector, ToolArguments, ToolDefinition
from sentinel.connectors.errors import (
    CatalogueError,
    InvalidArgumentsError,
    UnknownConnectorError,
    UnknownToolError,
)

_CONNECTOR_ID = re.compile(r"[a-z][a-z0-9_]{0,63}")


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

    def tool_names(self) -> tuple[str, ...]:
        """Sorted. Pass to B3's ``parse_policy(known_tools=...)``."""
        return tuple(self._tools)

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
        if not isinstance(arguments, Mapping):
            raise InvalidArgumentsError(tool.name, ("(arguments): must be a JSON object",))
        try:
            return tool.arguments.model_validate(dict(arguments))
        except ValidationError as error:
            problems = tuple(
                f"{'.'.join(str(p) for p in item['loc']) or '(arguments)'}: {item['type']}"
                for item in error.errors(include_input=False, include_url=False)
            )
            raise InvalidArgumentsError(tool.name, problems) from None
