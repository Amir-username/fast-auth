"""fast-auth — reusable, async-first JWT authentication for FastAPI.

Quickstart::

    pip install "fast-auth[sqlalchemy]"

    from fastapi import FastAPI, Depends
    from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker
    from fast_auth import FastAuth
    from fast_auth.adapters import BaseUser, SQLAUserRepository

    engine = create_async_engine("sqlite+aiosqlite:///./app.db")
    Session = async_sessionmaker(engine, expire_on_commit=False)

    auth = FastAuth(repo=SQLAUserRepository(Session))

    app = FastAPI()
    auth.install(app)

    @app.get("/me")
    async def me(user = Depends(auth.depends.current_user)):
        return {"id": user.id, "email": user.email}
"""

from fast_auth.core.config import FastAuthConfig
from fast_auth.core.hashing import PasswordHasher, hash_password, verify_password
from fast_auth.core.token_store import (
    InMemoryTokenStore,
    RedisTokenStore,
    TokenStore,
)
from fast_auth.core.tokens import TokenPair, TokenService
from fast_auth.exceptions import (
    AuthError,
    InvalidCredentials,
    PermissionDenied,
    TokenExpired,
    TokenInvalid,
    TokenRevoked,
    UserAlreadyExists,
    UserInactive,
    UserNotFound,
    UserNotVerified,
)
from fast_auth.fastauth import DependsShim, FastAuth
from fast_auth.models import UserProtocol, UserRepository
from fast_auth.strategies.jwt import JWTStrategy

__version__ = "0.1.0"

__all__ = [
    "AuthError",
    "DependsShim",
    "FastAuth",
    "FastAuthConfig",
    "InMemoryTokenStore",
    "InvalidCredentials",
    "JWTStrategy",
    "PasswordHasher",
    "PermissionDenied",
    "RedisTokenStore",
    "TokenExpired",
    "TokenInvalid",
    "TokenPair",
    "TokenRevoked",
    "TokenService",
    "TokenStore",
    "UserAlreadyExists",
    "UserInactive",
    "UserNotFound",
    "UserNotVerified",
    "UserProtocol",
    "UserRepository",
    "__version__",
    "hash_password",
    "verify_password",
]
