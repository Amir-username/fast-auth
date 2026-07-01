"""User & repository abstractions.

This is the seam that makes fast-auth reusable across ORMs. End-users either:

* implement :class:`UserProtocol` and :class:`UserRepository` on their own
  models, **or**
* use the bundled SQLAlchemy adapter (``fast_auth.adapters.sqlalchemy``),
  which provides a ready-to-use base model and repository.

The protocols intentionally require only the minimum surface area that the JWT
strategy needs. Anything beyond that (profile fields, billing info, etc.) lives
on the user's own model and is invisible to fast-auth.
"""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

from fast_auth._types import UserID


@runtime_checkable
class UserProtocol(Protocol):
    """Minimum interface a user model must satisfy.

    Implementations may add arbitrary fields — fast-auth only reads the ones
    below. The properties may be SQLAlchemy columns, Beanie fields, attrs,
    dataclass fields, etc.
    """

    @property
    def id(self) -> UserID: ...

    @property
    def email(self) -> str: ...

    @property
    def hashed_password(self) -> str: ...

    @property
    def is_active(self) -> bool: ...

    @property
    def is_verified(self) -> bool: ...

    @property
    def roles(self) -> list[str]: ...


@runtime_checkable
class UserRepository(Protocol):
    """Async CRUD surface over the user store.

    Implementations are responsible for:

    * hashing the password before persisting (or accepting it pre-hashed),
    * enforcing uniqueness of ``email`` (raising
      :class:`fast_auth.exceptions.UserAlreadyExists`),
    * returning ``None`` from ``get_*`` when nothing matches.
    """

    async def get_by_id(self, id: UserID) -> UserProtocol | None: ...

    async def get_by_email(self, email: str) -> UserProtocol | None: ...

    async def list_users(
        self,
        *,
        offset: int = 0,
        limit: int = 50,
    ) -> list[UserProtocol]:
        """Return a page of users ordered by id.

        ``offset`` is 0-based; ``limit`` is the page size. Implementations
        should cap ``limit`` to a sane maximum (e.g. 100) to protect the DB.
        """
        ...

    async def create(
        self,
        *,
        email: str,
        hashed_password: str,
        is_active: bool = True,
        is_verified: bool = False,
        roles: list[str] | None = None,
        extra: dict[str, Any] | None = None,
    ) -> UserProtocol: ...

    async def update(self, user: UserProtocol, **fields: Any) -> UserProtocol: ...

    async def delete(self, id: UserID) -> None: ...


__all__ = ["UserProtocol", "UserRepository"]
