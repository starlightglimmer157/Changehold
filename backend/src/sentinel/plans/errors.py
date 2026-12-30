"""Plan errors. Messages describe the problem, never secret or sensitive resource values."""

from sentinel.policy.models import PolicyDecision


class PlanError(Exception):
    """No plan was produced, or a plan cannot be trusted."""


class CanonicalizationError(PlanError):
    """A value is outside the JSON subset plans may contain."""


class PlanIntegrityError(PlanError):
    """A plan's recomputed hash or canonical form does not match what was recorded."""


class InvalidPlanError(PlanError):
    """A connector returned effects, preconditions or resources that do not form a valid plan."""


class PlanTooLargeError(PlanError):
    """The canonical plan exceeds what can be stored (B1: 64 KiB)."""


class NotPlannableError(PlanError):
    """Read tools run directly (SPEC §10.2); only writes are planned.

    Not a permission: a caller runs a read only after ``evaluate`` itself returns ``allow``.
    """


class PolicyDeniedError(PlanError):
    """Policy refused the request, so no plan exists. ``decision`` is safe to record."""

    def __init__(self, decision: PolicyDecision) -> None:
        super().__init__(decision.explanation)
        self.decision = decision


class ApprovalUnsupportedError(PolicyDeniedError):
    """Policy asks for approval of a read, which has no approval flow. Refused like a denial."""
