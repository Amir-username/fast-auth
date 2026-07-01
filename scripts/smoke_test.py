"""End-to-end smoke test of the example app: spin it up, run a real flow."""
from __future__ import annotations

import asyncio
import os
import sys

# Use the in-memory DB version of the example to avoid file creation.
os.environ["FASTAUTH_SECRET_KEY"] = "smoke-test-secret-32-bytes-long-please"

from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from fast_auth import FastAuth
from fast_auth.adapters import SQLAUserRepository
from fast_auth.adapters.sqlalchemy import _DefaultUser


async def main() -> None:
    eng = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with eng.begin() as conn:
        await conn.run_sync(_DefaultUser.metadata.create_all)
    Session = async_sessionmaker(eng, expire_on_commit=False)

    auth = FastAuth(repo=SQLAUserRepository(Session))
    app = FastAPI()
    auth.install(app)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
        # 1. Register
        r = await c.post("/auth/register", json={"email": "a@b.c", "password": "long-enough-1"})
        print(f"1. register        -> {r.status_code} {r.json()}")
        assert r.status_code == 201

        # 2. Login (JSON endpoint; /auth/login is form-encoded for Swagger)
        r = await c.post("/auth/login/json", json={"email": "a@b.c", "password": "long-enough-1"})
        print(f"2. login           -> {r.status_code}")
        tokens = r.json()
        assert r.status_code == 200
        access = tokens["access_token"]
        refresh = tokens["refresh_token"]

        # 3. /me
        r = await c.get("/auth/me", headers={"Authorization": f"Bearer {access}"})
        print(f"3. me              -> {r.status_code} {r.json()}")
        assert r.status_code == 200

        # 4. Refresh (rotates)
        r = await c.post("/auth/refresh", json={"refresh_token": refresh})
        print(f"4. refresh         -> {r.status_code}")
        assert r.status_code == 200
        new_tokens = r.json()
        assert new_tokens["refresh_token"] != refresh

        # 5. Old refresh token must be revoked
        r = await c.post("/auth/refresh", json={"refresh_token": refresh})
        print(f"5. old refresh     -> {r.status_code} {r.json()}")
        assert r.status_code == 401
        assert r.json()["code"] == "token_revoked"

        # 6. Logout (revoke new access + refresh)
        r = await c.post(
            "/auth/logout",
            json={"refresh_token": new_tokens["refresh_token"]},
            headers={"Authorization": f"Bearer {new_tokens['access_token']}"},
        )
        print(f"6. logout          -> {r.status_code} {r.json()}")
        assert r.status_code == 200

        # 7. /me after logout -> revoked
        r = await c.get(
            "/auth/me",
            headers={"Authorization": f"Bearer {new_tokens['access_token']}"},
        )
        print(f"7. me after logout -> {r.status_code} {r.json()}")
        assert r.status_code == 401

    print("\n*** All smoke checks passed ***")


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
