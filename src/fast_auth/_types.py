"""Shared type aliases used across fast-auth."""

from __future__ import annotations

from typing import Any, Protocol, TypeVar, runtime_checkable

# JSON-serialisable claim payload stored inside a JWT.
TokenClaims = dict[str, Any]

# A unique identifier for a user. Kept as ``str | int`` to stay ORM-agnostic.
UserID = str | int

# Token type marker used in JWT ``type`` claim.
AccessTokenT = TypeVar("AccessTokenT")
RefreshTokenT = TypeVar("RefreshTokenT")


@runtime_checkable
class _StrOrInt(Protocol):
    """Internal marker — never used directly."""


__all__ = ["AccessTokenT", "RefreshTokenT", "TokenClaims", "UserID"]
