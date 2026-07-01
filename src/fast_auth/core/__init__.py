"""Core primitives of fast-auth.

This sub-package contains framework-agnostic building blocks: configuration,
password hashing, JWT issuance/verification, and a pluggable token store
interface for revocation lists and refresh-token rotation.
"""

from fast_auth.core.config import FastAuthConfig
from fast_auth.core.hashing import PasswordHasher, hash_password, verify_password
from fast_auth.core.token_store import InMemoryTokenStore, RedisTokenStore, TokenStore
from fast_auth.core.tokens import TokenPair, TokenService

__all__ = [
    "FastAuthConfig",
    "InMemoryTokenStore",
    "PasswordHasher",
    "RedisTokenStore",
    "TokenPair",
    "TokenService",
    "TokenStore",
    "hash_password",
    "verify_password",
]
