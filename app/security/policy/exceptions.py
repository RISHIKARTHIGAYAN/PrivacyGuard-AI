class PolicyError(Exception):
    """Base exception for policy processing failures."""


class PolicyValidationError(PolicyError):
    """Raised when a policy definition contains unsafe or unsupported data."""


class PolicyNotFoundError(PolicyError):
    """Raised when a policy is not found in the caller's tenant scope."""


class PolicyStateConflict(PolicyError):
    """Raised when a concurrent update conflicts with a policy version or state."""
