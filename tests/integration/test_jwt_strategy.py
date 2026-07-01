"""End-to-end tests for the JWT auth strategy against a real FastAPI app."""

from __future__ import annotations

import pytest
from httpx import AsyncClient

REGISTER_PAYLOAD = {"email": "alice@example.com", "password": "super-secret-123"}
LOGIN_PAYLOAD = {"email": "alice@example.com", "password": "super-secret-123"}


class TestRegister:
    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_register_returns_user(self, client: AsyncClient) -> None:
        r = await client.post("/auth/register", json=REGISTER_PAYLOAD)
        assert r.status_code == 201, r.text
        body = r.json()
        assert body["email"] == "alice@example.com"
        assert body["is_active"] is True
        assert body["roles"] == []
        assert "id" in body
        # Password must never leak.
        assert "hashed_password" not in body
        assert "password" not in body

    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_register_duplicate_email_409(self, client: AsyncClient) -> None:
        await client.post("/auth/register", json=REGISTER_PAYLOAD)
        r = await client.post("/auth/register", json=REGISTER_PAYLOAD)
        assert r.status_code == 409
        assert r.json()["code"] == "user_already_exists"

    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_register_short_password_rejected(self, client: AsyncClient) -> None:
        r = await client.post(
            "/auth/register", json={"email": "x@y.z", "password": "short"}
        )
        assert r.status_code == 422  # pydantic validation


class TestLogin:
    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_login_returns_token_pair(self, client: AsyncClient) -> None:
        await client.post("/auth/register", json=REGISTER_PAYLOAD)
        r = await client.post("/auth/login/json", json=LOGIN_PAYLOAD)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["token_type"] == "bearer"
        assert body["expires_in"] > 0
        assert body["access_token"]
        assert body["refresh_token"]

    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_login_wrong_password_401(self, client: AsyncClient) -> None:
        await client.post("/auth/register", json=REGISTER_PAYLOAD)
        r = await client.post(
            "/auth/login/json",
            json={"email": "alice@example.com", "password": "wrong"},
        )
        assert r.status_code == 401
        assert r.json()["code"] == "invalid_credentials"

    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_login_unknown_email_401(self, client: AsyncClient) -> None:
        r = await client.post(
            "/auth/login/json",
            json={"email": "ghost@example.com", "password": "anything"},
        )
        assert r.status_code == 401

    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_form_login_works(self, client: AsyncClient) -> None:
        """Swagger 'Authorize' button sends form-encoded data to /auth/login."""
        await client.post("/auth/register", json=REGISTER_PAYLOAD)
        r = await client.post(
            "/auth/login",
            data={"username": "alice@example.com", "password": "super-secret-123"},
        )
        assert r.status_code == 200, r.text
        assert r.json()["access_token"]


class TestMe:
    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_me_with_valid_token(self, client: AsyncClient) -> None:
        await client.post("/auth/register", json=REGISTER_PAYLOAD)
        tok = (await client.post("/auth/login/json", json=LOGIN_PAYLOAD)).json()["access_token"]
        r = await client.get("/auth/me", headers={"Authorization": f"Bearer {tok}"})
        assert r.status_code == 200, r.text
        assert r.json()["email"] == "alice@example.com"

    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_me_without_token_401(self, client: AsyncClient) -> None:
        r = await client.get("/auth/me")
        assert r.status_code == 401

    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_me_with_garbage_token_401(self, client: AsyncClient) -> None:
        r = await client.get(
            "/auth/me", headers={"Authorization": "Bearer not.a.jwt"}
        )
        assert r.status_code == 401


class TestRefresh:
    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_refresh_issues_new_pair(self, client: AsyncClient) -> None:
        await client.post("/auth/register", json=REGISTER_PAYLOAD)
        tokens = (await client.post("/auth/login/json", json=LOGIN_PAYLOAD)).json()
        r = await client.post(
            "/auth/refresh", json={"refresh_token": tokens["refresh_token"]}
        )
        assert r.status_code == 200, r.text
        new = r.json()
        assert new["access_token"] != tokens["access_token"]
        assert new["refresh_token"] != tokens["refresh_token"]

    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_refresh_rotates_old_token(self, client: AsyncClient) -> None:
        """After refresh, the old refresh token must be revoked."""
        await client.post("/auth/register", json=REGISTER_PAYLOAD)
        tokens = (await client.post("/auth/login/json", json=LOGIN_PAYLOAD)).json()
        # First refresh — succeeds
        r1 = await client.post(
            "/auth/refresh", json={"refresh_token": tokens["refresh_token"]}
        )
        assert r1.status_code == 200
        # Second refresh with the OLD token — must be rejected
        r2 = await client.post(
            "/auth/refresh", json={"refresh_token": tokens["refresh_token"]}
        )
        assert r2.status_code == 401
        assert r2.json()["code"] == "token_revoked"


class TestLogout:
    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_logout_revokes_access_token(self, client: AsyncClient) -> None:
        await client.post("/auth/register", json=REGISTER_PAYLOAD)
        tokens = (await client.post("/auth/login/json", json=LOGIN_PAYLOAD)).json()
        headers = {"Authorization": f"Bearer {tokens['access_token']}"}

        # /me works before logout
        assert (await client.get("/auth/me", headers=headers)).status_code == 200

        # Logout
        r = await client.post(
            "/auth/logout",
            json={"refresh_token": tokens["refresh_token"]},
            headers=headers,
        )
        assert r.status_code == 200

        # /me fails after logout — access token revoked
        r2 = await client.get("/auth/me", headers=headers)
        assert r2.status_code == 401
        assert r2.json()["code"] == "token_revoked"

    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_logout_revokes_refresh_token(self, client: AsyncClient) -> None:
        await client.post("/auth/register", json=REGISTER_PAYLOAD)
        tokens = (await client.post("/auth/login/json", json=LOGIN_PAYLOAD)).json()
        headers = {"Authorization": f"Bearer {tokens['access_token']}"}

        await client.post(
            "/auth/logout",
            json={"refresh_token": tokens["refresh_token"]},
            headers=headers,
        )
        r = await client.post(
            "/auth/refresh", json={"refresh_token": tokens["refresh_token"]}
        )
        assert r.status_code == 401


class TestDependencies:
    """Verify the dependency factories (current_user, requires_roles)."""

    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_current_user_blocks_unauthenticated(self, client: AsyncClient) -> None:
        # /auth/me is protected by current_user — proves the factory works.
        r = await client.get("/auth/me")
        assert r.status_code == 401

    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_requires_roles_blocks_missing_role(
        self, auth, repo
    ) -> None:
        """A route guarded by requires_roles('admin') rejects a user without it."""
        from fastapi import Depends, FastAPI
        from httpx import ASGITransport, AsyncClient

        app = FastAPI()
        auth.install(app)

        @app.get("/admin")
        async def admin(user=Depends(auth.depends.requires_roles("admin"))):  # type: ignore[no-untyped-def]
            return {"id": user.id}

        # Register + login a non-admin user
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
            await c.post("/auth/register", json=REGISTER_PAYLOAD)
            tok = (await c.post("/auth/login/json", json=LOGIN_PAYLOAD)).json()["access_token"]
            r = await c.get("/admin", headers={"Authorization": f"Bearer {tok}"})
            assert r.status_code == 403
            assert r.json()["code"] == "permission_denied"

        # Now grant the admin role and retry
        user = await repo.get_by_email("alice@example.com")
        assert user is not None
        await repo.update(user, roles=["admin"])

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
            tok = (await c.post("/auth/login/json", json=LOGIN_PAYLOAD)).json()["access_token"]
            r = await c.get("/admin", headers={"Authorization": f"Bearer {tok}"})
            assert r.status_code == 200


class TestAdminUserEndpoints:
    """Tests for GET /auth/users and GET /auth/users/{id}."""

    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_list_users_requires_admin(self, client: AsyncClient) -> None:
        """A logged-in non-admin user gets 403 on /auth/users."""
        await client.post("/auth/register", json=REGISTER_PAYLOAD)
        tok = (await client.post("/auth/login/json", json=LOGIN_PAYLOAD)).json()["access_token"]
        r = await client.get("/auth/users", headers={"Authorization": f"Bearer {tok}"})
        assert r.status_code == 403
        assert r.json()["code"] == "permission_denied"

    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_list_users_unauthenticated_401(self, client: AsyncClient) -> None:
        r = await client.get("/auth/users")
        assert r.status_code == 401

    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_list_users_returns_paginated(self, client: AsyncClient, repo) -> None:
        """Admin sees a paginated user list with metadata."""
        # Create 3 users
        for i in range(3):
            await client.post(
                "/auth/register",
                json={"email": f"user{i}@example.com", "password": "super-secret-123"},
            )
        # Promote the first one to admin
        user = await repo.get_by_email("user0@example.com")
        assert user is not None
        await repo.update(user, roles=["admin"])

        tok = (
            await client.post(
                "/auth/login/json",
                json={"email": "user0@example.com", "password": "super-secret-123"},
            )
        ).json()["access_token"]
        headers = {"Authorization": f"Bearer {tok}"}

        # Page 1 with limit=2 -> should return 2 users, total=3
        r = await client.get("/auth/users?offset=0&limit=2", headers=headers)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["total"] == 3
        assert body["offset"] == 0
        assert body["limit"] == 2
        assert len(body["items"]) == 2
        # Each item is a UserOut — never leaks hashed_password
        for item in body["items"]:
            assert "hashed_password" not in item
            assert "email" in item

        # Page 2 with offset=2, limit=2 -> should return 1 user
        r = await client.get("/auth/users?offset=2&limit=2", headers=headers)
        assert r.status_code == 200
        assert len(r.json()["items"]) == 1

    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_list_users_limit_clamped(self, client: AsyncClient, repo) -> None:
        """limit > MAX_PAGE_SIZE (100) should be clamped, not error."""
        await client.post("/auth/register", json=REGISTER_PAYLOAD)
        user = await repo.get_by_email("alice@example.com")
        assert user is not None
        await repo.update(user, roles=["admin"])

        tok = (await client.post("/auth/login/json", json=LOGIN_PAYLOAD)).json()["access_token"]
        headers = {"Authorization": f"Bearer {tok}"}

        r = await client.get("/auth/users?limit=9999", headers=headers)
        assert r.status_code == 200
        # Should be clamped to 100, not 9999
        assert r.json()["limit"] == 100

    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_get_user_by_id_returns_user(self, client: AsyncClient, repo) -> None:
        """Admin can fetch any user by ID."""
        # Register two users
        await client.post("/auth/register", json=REGISTER_PAYLOAD)
        r2 = await client.post(
            "/auth/register",
            json={"email": "bob@example.com", "password": "super-secret-123"},
        )
        bob_id = r2.json()["id"]

        # Promote alice to admin
        alice = await repo.get_by_email("alice@example.com")
        assert alice is not None
        await repo.update(alice, roles=["admin"])

        tok = (await client.post("/auth/login/json", json=LOGIN_PAYLOAD)).json()["access_token"]
        headers = {"Authorization": f"Bearer {tok}"}

        r = await client.get(f"/auth/users/{bob_id}", headers=headers)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["id"] == bob_id
        assert body["email"] == "bob@example.com"
        # Never leaks password
        assert "hashed_password" not in body

    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_get_user_by_id_404(self, client: AsyncClient, repo) -> None:
        """Admin gets a clean 404 for a non-existent ID."""
        await client.post("/auth/register", json=REGISTER_PAYLOAD)
        user = await repo.get_by_email("alice@example.com")
        assert user is not None
        await repo.update(user, roles=["admin"])

        tok = (await client.post("/auth/login/json", json=LOGIN_PAYLOAD)).json()["access_token"]
        headers = {"Authorization": f"Bearer {tok}"}

        r = await client.get("/auth/users/99999", headers=headers)
        assert r.status_code == 404
        assert r.json()["code"] == "user_not_found"

    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_get_user_by_id_requires_admin(self, client: AsyncClient) -> None:
        """A non-admin user gets 403 even if they request their own ID."""
        reg = await client.post("/auth/register", json=REGISTER_PAYLOAD)
        my_id = reg.json()["id"]
        tok = (await client.post("/auth/login/json", json=LOGIN_PAYLOAD)).json()["access_token"]
        r = await client.get(
            f"/auth/users/{my_id}",
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert r.status_code == 403
