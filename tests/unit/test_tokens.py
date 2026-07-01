"""Unit tests for the JWT token service."""

from __future__ import annotations

import time

import pytest

from fast_auth.core.config import FastAuthConfig
from fast_auth.core.tokens import TokenService
from fast_auth.exceptions import TokenExpired, TokenInvalid


def _config(**overrides) -> FastAuthConfig:
    base = dict(secret_key="unit-test-secret-at-least-32-bytes-long-for-hs256")
    base.update(overrides)
    return FastAuthConfig(**base)


class TestTokenService:
    @pytest.mark.asyncio
    async def test_issue_and_decode_access_token(self) -> None:
        svc = TokenService(_config())
        token, exp = svc.issue_access_token("user-1", extra_claims={"roles": ["admin"]})
        claims = svc.decode(token, expected_type="access")
        assert claims["sub"] == "user-1"
        assert claims["type"] == "access"
        assert claims["roles"] == ["admin"]
        assert claims["exp"] == int(exp.timestamp())

    @pytest.mark.asyncio
    async def test_issue_pair_has_both_tokens(self) -> None:
        svc = TokenService(_config())
        pair = svc.issue_pair("user-1", extra_claims={"email": "a@b.c"})
        access_claims = svc.decode(pair.access_token, expected_type="access")
        refresh_claims = svc.decode(pair.refresh_token, expected_type="refresh")
        assert access_claims["sub"] == "user-1"
        assert refresh_claims["sub"] == "user-1"
        assert access_claims["email"] == "a@b.c"

    @pytest.mark.asyncio
    async def test_decode_wrong_type_rejected(self) -> None:
        svc = TokenService(_config())
        pair = svc.issue_pair("user-1")
        with pytest.raises(TokenInvalid):
            svc.decode(pair.refresh_token, expected_type="access")

    @pytest.mark.asyncio
    async def test_expired_token_raises(self) -> None:
        cfg = _config(access_token_ttl_minutes=1)
        svc = TokenService(cfg)
        token, _ = svc.issue_access_token("user-1")
        # Decode once with leeway then forge an expired token by tampering exp.
        claims = svc.decode(token)
        # Manually re-encode with exp in the past
        import jwt

        past = int(time.time()) - 10
        expired = jwt.encode(
            {**claims, "exp": past},
            cfg.secret_key.get_secret_value(),
            algorithm=cfg.algorithm,
        )
        with pytest.raises(TokenExpired):
            svc.decode(expired)

    @pytest.mark.asyncio
    async def test_bad_signature_rejected(self) -> None:
        svc = TokenService(_config(secret_key="key-a" + "x" * 32))
        token, _ = svc.issue_access_token("user-1")
        svc2 = TokenService(_config(secret_key="key-b" + "y" * 32))
        with pytest.raises(TokenInvalid):
            svc2.decode(token)

    @pytest.mark.asyncio
    async def test_issuer_audience_validated(self) -> None:
        cfg = _config(issuer="my-app", audience="my-app-users")
        svc = TokenService(cfg)
        token, _ = svc.issue_access_token("user-1")
        claims = svc.decode(token, expected_type="access")
        assert claims["iss"] == "my-app"
        assert claims["aud"] == "my-app-users"

        # Wrong audience rejected
        svc_wrong = TokenService(_config(issuer="my-app", audience="other"))
        with pytest.raises(TokenInvalid):
            svc_wrong.decode(token)
