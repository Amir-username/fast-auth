"""Password hashing built on Argon2id (OWASP-recommended).

A thin wrapper around :mod:`argon2` so the rest of the package never touches
the hashing library directly. This makes it trivial to swap algorithms later
or to plug in a custom hasher.
"""

from __future__ import annotations

from argon2 import PasswordHasher as _Argon2Hasher
from argon2.exceptions import VerifyMismatchError

from fast_auth.core.config import FastAuthConfig
from fast_auth.exceptions import InvalidCredentials


class PasswordHasher:
    """Stateful Argon2id hasher configured from :class:`FastAuthConfig`."""

    def __init__(self, config: FastAuthConfig | None = None) -> None:
        self._config = config or FastAuthConfig()
        self._hasher = _Argon2Hasher(
            time_cost=self._config.argon2_time_cost,
            memory_cost=self._config.argon2_memory_cost,
            parallelism=self._config.argon2_parallelism,
        )

    def hash(self, password: str) -> str:
        """Return an Argon2id hash of *password*."""
        return self._hasher.hash(password)

    def verify(self, hashed_password: str, password: str) -> bool:
        """Return ``True`` if *password* matches *hashed_password*.

        Raises :class:`InvalidCredentials` on mismatch so callers can propagate
        the error straight into a FastAPI handler.
        """
        try:
            return self._hasher.verify(hashed_password, password)
        except VerifyMismatchError:
            raise InvalidCredentials("Password is incorrect") from None
        except Exception as exc:  # malformed hash, etc.
            raise InvalidCredentials("Stored password hash is invalid") from exc


# Module-level convenience functions backed by a lazily-instantiated default.
_default_hasher: PasswordHasher | None = None


def _get_default_hasher() -> PasswordHasher:
    global _default_hasher
    if _default_hasher is None:
        _default_hasher = PasswordHasher()
    return _default_hasher


def hash_password(password: str) -> str:
    """Hash *password* with the default config (Argon2id)."""
    return _get_default_hasher().hash(password)


def verify_password(hashed_password: str, password: str) -> bool:
    """Verify *password* against *hashed_password* using the default config."""
    return _get_default_hasher().verify(hashed_password, password)
