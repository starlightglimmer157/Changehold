"""Connector errors. Messages name the problem, never argument values or resource contents."""


class ConnectorError(Exception):
    pass


class CatalogueError(ConnectorError):
    """The application configured an invalid catalogue (duplicate or malformed tools)."""


class UnknownConnectorError(ConnectorError):
    pass


class UnknownToolError(ConnectorError):
    pass


class InvalidArgumentsError(ConnectorError):
    """Arguments failed the tool's schema. ``problems`` lists locations and error types only."""

    def __init__(self, tool: str, problems: tuple[str, ...]) -> None:
        super().__init__(f"invalid arguments for {tool}: " + "; ".join(problems))
        self.problems = problems


class ResolutionError(ConnectorError):
    """The target or resource could not be resolved (for example, it does not exist)."""


class PlanningError(ConnectorError):
    """The connector could not describe the change (for example, it would change nothing)."""


class ApplyUnavailableError(ConnectorError):
    """Execution does not exist yet. Nothing was changed."""
