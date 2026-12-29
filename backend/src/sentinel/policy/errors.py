"""Policy errors. Messages are for operators: they name the problem and its location, never the
contents of the offending value."""


class PolicyError(Exception):
    """The policy could not be loaded. Sentinel must not evaluate anything without one."""


class PolicyFileError(PolicyError):
    """Missing, unreadable, oversized or not UTF-8."""


class PolicySyntaxError(PolicyError):
    """Not valid YAML, or uses YAML features policies forbid."""


class PolicyValidationError(PolicyError):
    """Valid YAML that does not match the policy schema."""
