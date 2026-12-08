"""Custom RetestKit exceptions."""


class RetestKitError(Exception):
    """Base exception for RetestKit."""


class AuthorizationDeniedError(RetestKitError):
    """Raised whenever a target, port, protocol, or window is not authorized."""


class EmergencyStopActiveError(AuthorizationDeniedError):
    """Raised when global emergency stop is active."""


class RateLimitExceededError(AuthorizationDeniedError):
    """Raised when max executions per minute is exceeded."""


class YAMLValidationError(RetestKitError):
    """Raised when a YAML test definition fails schema or safety validation."""
