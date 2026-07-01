"""Configuration for fast-auth.

Uses :mod:`pydantic-settings` so values can come from environment variables,
a ``.env`` file, or be passed programmatically. All tunables live here so the
behaviour of every strategy stays consistent and discoverable.
"""

from __future__ import annotations

from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class FastAuthConfig(BaseSettings):
    """All tunable knobs for fast-auth.

    Most users will override ``secret_key`` and leave the rest at defaults.
    Every value can be set via an environment variable prefixed with
    ``FASTAUTH_`` (e.g. ``FASTAUTH_SECRET_KEY=...``).
    """

    model_config = SettingsConfigDict(
        env_prefix="FASTAUTH_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # --- Secrets -----------------------------------------------------------
    secret_key: SecretStr = Field(
        default=SecretStr("change-me-in-production"),
        description="HS256 signing key. Override via FASTAUTH_SECRET_KEY in prod.",
    )

    # --- JWT ---------------------------------------------------------------
    algorithm: Literal["HS256", "HS384", "HS512"] = "HS256"
    access_token_ttl_minutes: int = Field(default=15, ge=1)
    refresh_token_ttl_days: int = Field(default=30, ge=1)
    issuer: str | None = None
    audience: str | None = None
    leeway_seconds: int = Field(default=0, ge=0)

    # --- Tokens ------------------------------------------------------------
    access_token_claim: str = "type"
    access_token_value: str = "access"
    refresh_token_value: str = "refresh"

    # --- Cookies (used when strategies emit refresh tokens as cookies) -----
    refresh_cookie_name: str = "fastauth_refresh"
    cookie_secure: bool = True
    cookie_httponly: bool = True
    cookie_samesite: Literal["lax", "strict", "none"] = "lax"
    cookie_domain: str | None = None
    cookie_path: str = "/"

    # --- Passwords ---------------------------------------------------------
    # Argon2id parameters. Reasonable defaults per OWASP (2024).
    argon2_time_cost: int = 3
    argon2_memory_cost: int = 65536  # 64 MiB
    argon2_parallelism: int = 4

    # --- Behaviour ---------------------------------------------------------
    verify_email_by_default: bool = False
    require_verified_email_for_login: bool = False
    rotate_refresh_tokens: bool = True

    @field_validator("secret_key")
    @classmethod
    def _warn_insecure_default(cls, v: SecretStr) -> SecretStr:
        if v.get_secret_value() == "change-me-in-production":
            import warnings

            warnings.warn(
                "FastAuthConfig.secret_key is using its insecure default. "
                "Set FASTAUTH_SECRET_KEY to a strong random value in production.",
                stacklevel=2,
            )
        return v
