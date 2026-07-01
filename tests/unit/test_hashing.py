"""Unit tests for password hashing."""

from __future__ import annotations

import pytest

from fast_auth.core.hashing import PasswordHasher
from fast_auth.exceptions import InvalidCredentials


class TestPasswordHasher:
    @pytest.mark.asyncio
    async def test_hash_then_verify_roundtrip(self) -> None:
        hasher = PasswordHasher()
        h = hasher.hash("correct horse battery staple")
        assert h != "correct horse battery staple"
        assert hasher.verify(h, "correct horse battery staple") is True

    @pytest.mark.asyncio
    async def test_verify_wrong_password_raises(self) -> None:
        hasher = PasswordHasher()
        h = hasher.hash("right")
        with pytest.raises(InvalidCredentials):
            hasher.verify(h, "wrong")

    @pytest.mark.asyncio
    async def test_each_hash_is_unique(self) -> None:
        hasher = PasswordHasher()
        h1 = hasher.hash("same")
        h2 = hasher.hash("same")
        # Argon2 uses a random salt — two hashes of the same password differ.
        assert h1 != h2
        assert hasher.verify(h1, "same") is True
        assert hasher.verify(h2, "same") is True

    @pytest.mark.asyncio
    async def test_malformed_hash_raises_invalid(self) -> None:
        hasher = PasswordHasher()
        with pytest.raises(InvalidCredentials):
            hasher.verify("not-a-real-argon2-hash", "anything")
