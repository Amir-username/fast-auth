"""SQLAlchemy 2.x async adapter.

Provides:

* :class:`BaseUser` — a declarative base user table. Subclass it to add
  profile columns, or use it directly for quick prototypes.
* :class:`SQLAUserRepository` — :class:`fast_auth.models.UserRepository`
  implementation backed by an ``AsyncSession``.

Usage::

    from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker
    from fast_auth.adapters import BaseUser, SQLAUserRepository

    engine = create_async_engine("postgresql+asyncpg://...")
    Session = async_sessionmaker(engine, expire_on_commit=False)
    repo = SQLAUserRepository(Session)

The session factory pattern keeps the repository stateless and safe to share
across requests.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import JSON, Boolean, Integer, Select, String, func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from fast_auth.exceptions import UserAlreadyExists, UserNotFound
from fast_auth.models import UserProtocol

# Hard cap on ``limit`` so a careless client can't ask for millions of rows.
MAX_PAGE_SIZE = 100


class _Base(DeclarativeBase):
    """Private declarative base. End-users should subclass :class:`BaseUser`."""


class BaseUser(_Base):
    """Default user table.

    Subclass and add columns if you need extra profile data, e.g.::

        class User(BaseUser):
            __tablename__ = "users"
            full_name: Mapped[str | None] = mapped_column(String(255))

    Keep ``__tablename__`` set on the subclass — SQLAlchemy requires it.
    """

    __abstract__ = True

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True, nullable=False)
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    roles: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)


class _DefaultUser(BaseUser):
    """Concrete table used when the user doesn't subclass :class:`BaseUser`."""

    __tablename__ = "fast_auth_users"


def _user_to_protocol(user: Any) -> UserProtocol:
    """Adapter shim so SQLAlchemy rows satisfy :class:`UserProtocol`.

    ``UserProtocol`` only reads attributes — no subclassing needed.
    """
    return user  # type: ignore[return-value]


class SQLAUserRepository:
    """Async user repository backed by SQLAlchemy 2.x.

    The repository is **stateless**: it opens a fresh session per operation.
    Pass an ``async_sessionmaker`` (the factory), not an individual session.
    """

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        model: type[BaseUser] = _DefaultUser,
    ) -> None:
        self._session_factory = session_factory
        self._model = model

    def _select_by_id(self, id_: Any) -> Select[tuple[Any]]:
        return select(self._model).where(self._model.id == id_)

    def _select_by_email(self, email: str) -> Select[tuple[Any]]:
        return select(self._model).where(self._model.email == email)

    async def get_by_id(self, id: Any) -> UserProtocol | None:
        async with self._session_factory() as session:
            row = await session.scalar(self._select_by_id(id))
            return _user_to_protocol(row) if row else None

    async def get_by_email(self, email: str) -> UserProtocol | None:
        async with self._session_factory() as session:
            row = await session.scalar(self._select_by_email(email))
            return _user_to_protocol(row) if row else None

    async def list_users(
        self,
        *,
        offset: int = 0,
        limit: int = 50,
    ) -> list[UserProtocol]:
        """Return one page of users ordered by ``id``.

        ``limit`` is clamped to :data:`MAX_PAGE_SIZE`. Negative ``offset`` is
        treated as 0. Returns an empty list past the last row — no error.
        """
        offset = max(0, offset)
        limit = max(1, min(limit, MAX_PAGE_SIZE))
        stmt = (
            select(self._model)
            .order_by(self._model.id.asc())
            .offset(offset)
            .limit(limit)
        )
        async with self._session_factory() as session:
            result = await session.execute(stmt)
            rows = result.scalars().all()
            return [_user_to_protocol(r) for r in rows]

    async def count(self) -> int:
        """Total user count — useful for pagination metadata."""
        async with self._session_factory() as session:
            return int(
                await session.scalar(select(func.count()).select_from(self._model))
                or 0
            )

    async def create(
        self,
        *,
        email: str,
        hashed_password: str,
        is_active: bool = True,
        is_verified: bool = False,
        roles: list[str] | None = None,
        extra: dict[str, Any] | None = None,
    ) -> UserProtocol:
        # Check uniqueness up-front to give a clean error instead of relying
        # on the IntegrityError surfacing later.
        if await self.get_by_email(email) is not None:
            raise UserAlreadyExists(f"User with email {email!r} already exists")

        fields: dict[str, Any] = {
            "email": email,
            "hashed_password": hashed_password,
            "is_active": is_active,
            "is_verified": is_verified,
            "roles": roles or [],
        }
        if extra:
            # Allow callers to set subclass columns without subclassing the repo.
            for k, v in extra.items():
                if hasattr(self._model, k):
                    fields[k] = v

        async with self._session_factory() as session:
            row = self._model(**fields)
            session.add(row)
            try:
                await session.commit()
            except Exception:
                await session.rollback()
                raise
            await session.refresh(row)
            return _user_to_protocol(row)

    async def update(self, user: UserProtocol, **fields: Any) -> UserProtocol:
        async with self._session_factory() as session:
            row = await session.scalar(self._select_by_id(user.id))
            if row is None:
                raise UserNotFound(f"User {user.id} not found")
            for k, v in fields.items():
                if hasattr(row, k):
                    setattr(row, k, v)
            await session.commit()
            await session.refresh(row)
            return _user_to_protocol(row)

    async def delete(self, id: Any) -> None:
        async with self._session_factory() as session:
            row = await session.scalar(self._select_by_id(id))
            if row is None:
                raise UserNotFound(f"User {id} not found")
            await session.delete(row)
            await session.commit()


__all__ = ["BaseUser", "SQLAUserRepository"]
