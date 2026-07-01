"""Pluggable token store for revocation lists and refresh-token rotation.

The store maps a token's ``jti`` (JWT ID) to metadata. Strategies use it to:

* revoke a refresh token after rotation,
* blacklist an access token on logout,
* track the active session for a user.

Three implementations are provided:

* :class:`InMemoryTokenStore` — for tests and single-process apps.
* :class:`RedisTokenStore` — for multi-process / multi-instance deployments.
* Bring-your-own — implement :class:`TokenStore` for any other backend.
"""

from __future__ import annotations

import time
from typing import Any, Protocol, runtime_checkable

from fast_auth.exceptions import TokenRevoked


@runtime_checkable
class TokenStore(Protocol):
    """Storage backend for token revocation and metadata.

    All methods are async and best-effort: returning ``False`` from
    :meth:`is_revoked` for an unknown ``jti`` is correct.
    """

    async def revoke(self, jti: str, *, expires_at: int | None = None) -> None:
        """Mark *jti* as revoked until *expires_at* (unix seconds)."""
        ...

    async def is_revoked(self, jti: str) -> bool:
        """Return ``True`` if *jti* is currently revoked."""
        ...

    async def store_metadata(self, jti: str, metadata: dict[str, Any]) -> None:
        """Attach arbitrary metadata to *jti* (e.g. user agent, IP)."""
        ...

    async def get_metadata(self, jti: str) -> dict[str, Any] | None:
        """Return previously stored metadata for *jti*, or ``None``."""
        ...

    async def delete(self, jti: str) -> None:
        """Remove all record of *jti* from the store."""
        ...


class InMemoryTokenStore:
    """Process-local token store. Suitable for tests and single-process apps.

    Not safe to share across multiple worker processes — use
    :class:`RedisTokenStore` for those deployments.
    """

    def __init__(self) -> None:
        # Maps jti -> {"revoked": bool, "exp": int | None, "meta": dict}
        self._data: dict[str, dict[str, Any]] = {}

    def _gc_one(self, jti: str, now: int) -> None:
        entry = self._data.get(jti)
        if not entry:
            return
        exp = entry.get("exp")
        if exp is not None and exp <= now:
            del self._data[jti]

    async def revoke(self, jti: str, *, expires_at: int | None = None) -> None:
        now = int(time.time())
        self._gc_one(jti, now)
        entry = self._data.setdefault(jti, {"meta": {}})
        entry["revoked"] = True
        entry["exp"] = expires_at

    async def is_revoked(self, jti: str) -> bool:
        now = int(time.time())
        self._gc_one(jti, now)
        entry = self._data.get(jti)
        return bool(entry and entry.get("revoked"))

    async def store_metadata(self, jti: str, metadata: dict[str, Any]) -> None:
        now = int(time.time())
        self._gc_one(jti, now)
        entry = self._data.setdefault(jti, {"meta": {}})
        entry.setdefault("meta", {}).update(metadata)

    async def get_metadata(self, jti: str) -> dict[str, Any] | None:
        now = int(time.time())
        self._gc_one(jti, now)
        entry = self._data.get(jti)
        return entry.get("meta") if entry else None

    async def delete(self, jti: str) -> None:
        self._data.pop(jti, None)


class RedisTokenStore:
    """Redis-backed token store for multi-instance deployments.

    Requires the ``redis`` extra: ``pip install fast-auth[redis]``.

    Revoked tokens are stored as keys ``fastauth:rev:{jti}`` with a TTL matching
    the token's own expiry, so the store self-cleans.
    """

    _REV_PREFIX = "fastauth:rev:"
    _META_PREFIX = "fastauth:meta:"

    def __init__(self, redis: Any) -> None:  # redis.asyncio.Redis
        self._redis = redis

    @staticmethod
    def _ttl_from(expires_at: int | None) -> int | None:
        if expires_at is None:
            return None
        now = int(time.time())
        return max(1, expires_at - now)

    async def revoke(self, jti: str, *, expires_at: int | None = None) -> None:
        ttl = self._ttl_from(expires_at)
        key = f"{self._REV_PREFIX}{jti}"
        if ttl is None:
            await self._redis.set(key, "1")
        else:
            await self._redis.set(key, "1", ex=ttl)

    async def is_revoked(self, jti: str) -> bool:
        return bool(await self._redis.exists(f"{self._REV_PREFIX}{jti}"))

    async def store_metadata(self, jti: str, metadata: dict[str, Any]) -> None:
        import json

        key = f"{self._META_PREFIX}{jti}"
        await self._redis.set(key, json.dumps(metadata))

    async def get_metadata(self, jti: str) -> dict[str, Any] | None:
        import json

        raw = await self._redis.get(f"{self._META_PREFIX}{jti}")
        if raw is None:
            return None
        if isinstance(raw, bytes):
            raw = raw.decode()
        return json.loads(raw)

    async def delete(self, jti: str) -> None:
        await self._redis.delete(
            f"{self._REV_PREFIX}{jti}",
            f"{self._META_PREFIX}{jti}",
        )


def assert_not_revoked(store: TokenStore, jti: str) -> Any:
    """Helper: raise :class:`TokenRevoked` if *jti* is revoked.

    Returns an awaitable — call inside an async context.
    """

    async def _check() -> None:
        if await store.is_revoked(jti):
            raise TokenRevoked("Token has been revoked")

    return _check()
