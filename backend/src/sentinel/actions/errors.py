"""Lifecycle errors. Messages carry stable code words, never plan contents or secrets."""


class ActionError(Exception):
    pass


class SensitiveDataGateError(ActionError):
    """The tool has not declared that its plan data is safe to store, so nothing was stored."""


class ActionRejectedError(ActionError):
    """PostgreSQL refused to create the action. ``code`` names the reason."""

    def __init__(self, code: str) -> None:
        super().__init__(f"action not created: {code}")
        self.code = code


class ActionNotFoundError(ActionError):
    pass


class ActionIntegrityError(ActionError):
    """The stored action does not agree with its own plan, or with its creation record."""


class OperatorError(ActionError):
    pass


class OperatorNotFoundError(OperatorError):
    pass


class OperatorInactiveError(OperatorError):
    pass


class OperatorAlreadyExistsError(OperatorError):
    pass


class DecisionRefusedError(ActionError):
    """An approval, rejection or cancellation was not recorded. ``code`` names the reason."""

    def __init__(self, code: str) -> None:
        super().__init__(f"decision not recorded: {code}")
        self.code = code
