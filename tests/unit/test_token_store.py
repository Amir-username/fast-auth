"""Unit tests for the in-memory token store."""

from __future__ import annotations

import pytest

from fast_auth.core.token_store import InMemoryTokenStore


class TestInMemoryTokenStore:
    @pytest.mark.asyncio
    async def test_revoke_then_check(self) -> None:
        store = InMemoryTokenStore()
        assert await store.is_revoked("jti-1") is False
        await store.revoke("jti-1")
        assert await store.is_revoked("jti-1") is True

    @pytest.mark.asyncio
    async def test_metadata_roundtrip(self) -> None:
        store = InMemoryTokenStore()
        assert await store.get_metadata("jti-1") is None
        await store.store_metadata("jti-1", {"ua": "curl/8", "ip": "1.2.3.4"})
        meta = await store.get_metadata("jti-1")
        assert meta == {"ua": "curl/8", "ip": "1.2.3.4"}

    @pytest.mark.asyncio
    async def test_delete_removes_everything(self) -> None:
        store = InMemoryTokenStore()
        await store.revoke("jti-1")
        await store.store_metadata("jti-1", {"x": 1})
        await store.delete("jti-1")
        assert await store.is_revoked("jti-1") is False
        assert await store.get_metadata("jti-1") is None

    @pytest.mark.asyncio
    async def test_expiry_self_cleans(self) -> None:
        import time

        store = InMemoryTokenStore()
        # Revoke with exp in the past — should immediately be GC'd.
        await store.revoke("jti-1", expires_at=int(time.time()) - 1)
        assert await store.is_revoked("jti-1") is False
