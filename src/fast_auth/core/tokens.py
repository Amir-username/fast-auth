"""JWT issuance and verification.

The :class:`TokenService` is the single source of truth for encoding/decoding
JWTs. It is deliberately framework-agnostic — it has no knowledge of FastAPI,
HTTP, or the user repository. Strategies compose it with a token store for
revocation semantics.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import jwt

from fast_auth._types import TokenClaims, UserID
from fast_auth.core.config import FastAuthConfig
from fast_auth.exceptions import TokenExpired, TokenInvalid

TokenType = Literal["access", "refresh"]


@dataclass(slots=True, frozen=True)
class TokenPair:
    """A matched access + refresh token, with their decoded claims."""

    access_token: str
    refresh_token: str
    access_expires_at: datetime
    refresh_expires_at: datetime


class TokenService:
    """Encode and decode JWTs according to :class:`FastAuthConfig`."""

    def __init__(self, config: FastAuthConfig | None = None) -> None:
        self._config = config or FastAuthConfig()

    # ------------------------------------------------------------------ encode
    def _encode(
        self,
        *,
        subject: UserID,
        token_type: TokenType,
        ttl: timedelta,
        extra_claims: TokenClaims | None = None,
        jti: str | None = None,
    ) -> tuple[str, datetime]:
        now = datetime.now(UTC)
        exp = now + ttl
        payload: TokenClaims = {
            "sub": str(subject),
            "iat": int(now.timestamp()),
            "exp": int(exp.timestamp()),
            "type": token_type,
            # Every token gets a unique jti so it can be revoked individually
            # in the token store. Callers may override with their own.
            "jti": jti or secrets.token_urlsafe(16),
        }
        if self._config.issuer:
            payload["iss"] = self._config.issuer
        if self._config.audience:
            payload["aud"] = self._config.audience
        if extra_claims:
            # Extra claims win — callers can override defaults if they want.
            payload.update(extra_claims)

        token = jwt.encode(
            payload,
            self._config.secret_key.get_secret_value(),
            algorithm=self._config.algorithm,
        )
        return token, exp

    def issue_access_token(
        self,
        subject: UserID,
        *,
        extra_claims: TokenClaims | None = None,
        jti: str | None = None,
    ) -> tuple[str, datetime]:
        """Return ``(access_token, expires_at)`` for *subject*."""
        return self._encode(
            subject=subject,
            token_type="access",
            ttl=timedelta(minutes=self._config.access_token_ttl_minutes),
            extra_claims=extra_claims,
            jti=jti,
        )

    def issue_refresh_token(
        self,
        subject: UserID,
        *,
        jti: str | None = None,
    ) -> tuple[str, datetime]:
        """Return ``(refresh_token, expires_at)`` for *subject*."""
        return self._encode(
            subject=subject,
            token_type="refresh",
            ttl=timedelta(days=self._config.refresh_token_ttl_days),
            jti=jti,
        )

    def issue_pair(
        self,
        subject: UserID,
        *,
        extra_claims: TokenClaims | None = None,
    ) -> TokenPair:
        """Issue a matched access + refresh token pair in one call."""
        access_token, access_exp = self.issue_access_token(
            subject, extra_claims=extra_claims
        )
        refresh_token, refresh_exp = self.issue_refresh_token(subject)
        return TokenPair(
            access_token=access_token,
            refresh_token=refresh_token,
            access_expires_at=access_exp,
            refresh_expires_at=refresh_exp,
        )

    # ------------------------------------------------------------------ decode
    def decode(
        self,
        token: str,
        *,
        expected_type: TokenType | None = None,
    ) -> TokenClaims:
        """Decode *token* and validate its signature, expiry, and type.

        Raises:
            TokenExpired: signature valid but ``exp`` has passed.
            TokenInvalid: bad signature, malformed payload, or wrong type.
        """
        try:
            payload: Any = jwt.decode(
                token,
                self._config.secret_key.get_secret_value(),
                algorithms=[self._config.algorithm],
                issuer=self._config.issuer,
                audience=self._config.audience,
                leeway=self._config.leeway_seconds,
                options={"require": ["exp", "iat", "sub", "type", "jti"]},
            )
        except jwt.ExpiredSignatureError as exc:
            raise TokenExpired("Token has expired") from exc
        except jwt.PyJWTError as exc:
            raise TokenInvalid(f"Token could not be decoded: {exc}") from exc

        if expected_type is not None and payload.get("type") != expected_type:
            raise TokenInvalid(
                f"Expected token type {expected_type!r}, got {payload.get('type')!r}"
            )

        return payload
