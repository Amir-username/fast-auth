"""FastAPI exception handler for fast-auth errors.

Wire it once on your app so any :class:`fast_auth.exceptions.AuthError` raised
anywhere in the request lifecycle is translated into a clean JSON response::

    from fastapi import FastAPI
    from fast_auth.dependencies import register_auth_error_handler

    app = FastAPI()
    register_auth_error_handler(app)
"""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from fast_auth.exceptions import AuthError


def auth_error_handler(_: Request, exc: AuthError) -> JSONResponse:
    """Translate :class:`AuthError` into a JSON response."""
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": exc.message, "code": exc.code},
    )


def register_auth_error_handler(app: FastAPI) -> None:
    """Register :func:`auth_error_handler` on *app*."""
    app.add_exception_handler(AuthError, auth_error_handler)


__all__ = ["auth_error_handler", "register_auth_error_handler"]
