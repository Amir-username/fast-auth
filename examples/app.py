"""Runnable example FastAPI app showing fast-auth end-to-end.

Run it::

    pip install -e ".[dev]"
    uvicorn examples.app:app --reload

Then open http://localhost:8000/docs and try:

1. POST /auth/register      {"email": "you@example.com", "password": "long-enough-pw"}
2. POST /auth/login          (use the form OR JSON) -> copy access_token
3. Authorize -> paste access_token
4. GET /me                   (protected by current_user)
5. GET /admin                (protected by requires_roles("admin"))
6. POST /auth/refresh        (with refresh_token)
7. POST /auth/logout         (with access_token + refresh_token)
"""

from __future__ import annotations

import os

from fastapi import Depends, FastAPI
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from fast_auth import FastAuth, UserProtocol
from fast_auth.adapters import SQLAUserRepository
from fast_auth.adapters.sqlalchemy import _DefaultUser

os.environ.setdefault("FASTAUTH_SECRET_KEY", "dev-only-not-for-production")

engine = create_async_engine("sqlite+aiosqlite:///./example.db")
Session = async_sessionmaker(engine, expire_on_commit=False)


async def _init_db() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(_DefaultUser.metadata.create_all)


auth = FastAuth(repo=SQLAUserRepository(Session))

app = FastAPI(title="fast-auth example")


@app.on_event("startup")
async def _startup() -> None:
    await _init_db()


auth.install(app)


@app.get("/me")
async def me(user: UserProtocol = Depends(auth.depends.current_user)) -> dict:  # type: ignore[valid-type]
    """Anyone authenticated can read their own profile."""
    return {"id": user.id, "email": user.email, "roles": user.roles}


@app.get("/admin")
async def admin_only(
    user: UserProtocol = Depends(auth.depends.requires_roles("admin")),  # type: ignore[valid-type]
) -> dict:
    """Only users with the 'admin' role."""
    return {"message": f"Hello admin {user.email}"}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("examples.app:app", host="127.0.0.1", port=8000, reload=True)
