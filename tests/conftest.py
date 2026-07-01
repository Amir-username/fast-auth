"""Shared pytest fixtures.

Builds an in-memory SQLite (aiosqlite) database, creates the default user
table, and exposes a ready-to-use :class:`SQLAUserRepository`, a
:class:`FastAuth` instance, and a fresh FastAPI app with the auth router
mounted.
"""

from __future__ import annotations

import asyncio
import os
from collections.abc import AsyncIterator

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

# Make the test config deterministic and avoid the insecure-default warning.
os.environ.setdefault(
    "FASTAUTH_SECRET_KEY",
    "test-secret-only-not-for-production-but-long-enough-for-hs256",
)

from fast_auth import FastAuth
from fast_auth.adapters import SQLAUserRepository
from fast_auth.adapters.sqlalchemy import _DefaultUser


@pytest.fixture(scope="session")
def event_loop():  # type: ignore[no-untyped-def]
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


@pytest.fixture
async def engine():
    eng = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with eng.begin() as conn:
        await conn.run_sync(_DefaultUser.metadata.create_all)
    yield eng
    await eng.dispose()


@pytest.fixture
async def session_factory(engine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine, expire_on_commit=False)


@pytest.fixture
async def repo(session_factory) -> SQLAUserRepository:
    return SQLAUserRepository(session_factory)


@pytest.fixture
def auth(repo) -> FastAuth:
    return FastAuth(repo=repo)


@pytest.fixture
def app(auth) -> FastAPI:
    a = FastAPI()
    auth.install(a)
    return a


@pytest.fixture
async def client(app) -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        yield c
