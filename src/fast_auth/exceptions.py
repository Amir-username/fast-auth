"""Exception hierarchy for fast-auth.

Every exception inherits from :class:`AuthError`, which carries an HTTP status
code so a single FastAPI exception handler can translate them into responses.
"""

from __future__ import annotations


class AuthError(Exception):
    """Base class for all fast-auth errors.

    Attributes:
        status_code: HTTP status code to return when raised in a request.
        code: Machine-readable error code (e.g. ``"invalid_credentials"``).
    """

    status_code: int = 400
    code: str = "auth_error"

    def __init__(self, message: str = "", *, code: str | None = None) -> None:
        super().__init__(message or self.code)
        if code is not None:
            self.code = code
        self.message = message or self.code


class InvalidCredentials(AuthError):
    status_code = 401
    code = "invalid_credentials"


class UserAlreadyExists(AuthError):
    status_code = 409
    code = "user_already_exists"


class UserNotFound(AuthError):
    status_code = 404
    code = "user_not_found"


class TokenExpired(AuthError):
    status_code = 401
    code = "token_expired"


class TokenInvalid(AuthError):
    status_code = 401
    code = "token_invalid"


class TokenRevoked(AuthError):
    status_code = 401
    code = "token_revoked"


class TokenNotFound(AuthError):
    status_code = 401
    code = "token_not_found"


class PermissionDenied(AuthError):
    status_code = 403
    code = "permission_denied"


class UserInactive(AuthError):
    status_code = 403
    code = "user_inactive"


class UserNotVerified(AuthError):
    status_code = 403
    code = "user_not_verified"


class ConfigError(AuthError):
    status_code = 500
    code = "config_error"
