"""High-level bootstrap class.

This is the single entry-point most users touch::

    from fastapi import FastAPI
    from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker
    from fast_auth import FastAuth
    from fast_auth.adapters import BaseUser, SQLAUserRepository

    engine = create_async_engine("sqlite+aiosqlite:///./app.db")
    Session = async_sessionmaker(engine, expire_on_commit=False)

    auth = FastAuth(repo=SQLAUserRepository(Session))

    app = FastAPI()
    auth.install(app)  # registers router + exception handler

    @app.get("/me", dependencies=[Depends(auth.depends.current_user)])
    async def me(user = Depends(auth.depends.current_user)):
        return {"id": user.id, "email": user.email}
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from fastapi import FastAPI

from fast_auth.core.config import FastAuthConfig
from fast_auth.core.hashing import PasswordHasher
from fast_auth.core.token_store import InMemoryTokenStore, TokenStore
from fast_auth.core.tokens import TokenService
from fast_auth.dependencies import register_auth_error_handler
from fast_auth.models import UserRepository
from fast_auth.strategies.jwt import JWTStrategy


@dataclass
class DependsShim:
    """Namespace object exposing dependency factories.

    ``auth.depends.current_user`` reads more naturally than
    ``auth.strategy.current_user()``.
    """

    strategy: JWTStrategy

    @property
    def current_user(self) -> Any:
        return self.strategy.current_user()

    @property
    def current_active_user(self) -> Any:
        return self.strategy.current_active_user()

    @property
    def current_verified_user(self) -> Any:
        return self.strategy.current_verified_user()

    def requires_roles(self, *roles: str) -> Any:
        return self.strategy.requires_roles(*roles)


@dataclass
class FastAuth:
    """Wires config + repo + strategy and exposes a clean public API."""

    repo: UserRepository
    config: FastAuthConfig = field(default_factory=FastAuthConfig)
    token_service: TokenService | None = None
    hasher: PasswordHasher | None = None
    token_store: TokenStore | None = None
    strategy: JWTStrategy | None = field(default=None, init=False)
    depends: DependsShim | None = field(default=None, init=False)

    def __post_init__(self) -> None:
        if self.token_service is None:
            self.token_service = TokenService(self.config)
        if self.hasher is None:
            self.hasher = PasswordHasher(self.config)
        if self.token_store is None:
            self.token_store = InMemoryTokenStore()

        self.strategy = JWTStrategy(
            config=self.config,
            repo=self.repo,
            token_service=self.token_service,
            hasher=self.hasher,
            token_store=self.token_store,
        )
        self.depends = DependsShim(strategy=self.strategy)

    # --- public API -------------------------------------------------------

    def install(self, app: FastAPI, *, prefix: str = "/auth") -> FastAuth:
        """Register the auth router and exception handler on *app*.

        Idempotent — safe to call multiple times.
        """
        assert self.strategy is not None, "FastAuth not initialized"
        register_auth_error_handler(app)
        # Avoid double-registration if install() is called twice.
        existing = {getattr(r, "prefix", None) for r in app.routes}
        router = self.strategy.router(prefix=prefix)
        if prefix not in existing:
            app.include_router(router)
        return self

    @property
    def router(self) -> Any:
        """The auth router. Prefer :meth:`install` for normal use."""
        assert self.strategy is not None, "FastAuth not initialized"
        return self.strategy.router()


__all__ = ["DependsShim", "FastAuth"]
