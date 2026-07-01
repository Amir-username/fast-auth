"""JWT auth strategy.

Owns the public auth endpoints (register / login / refresh / logout / me) and
the dependency factories that downstream routes use to require authentication,
roles, or verification.

Design notes
------------

* Refresh-token rotation is on by default (``rotate_refresh_tokens=True``).
  The old refresh ``jti`` is revoked in the token store immediately after a
  new pair is issued.
* Access tokens are short-lived (15 min default). Logout revokes the access
  token's ``jti`` so it cannot be used even before it expires.
* The strategy never touches password hashing directly — that goes through
  :class:`fast_auth.core.hashing.PasswordHasher` so the cost / algorithm is
  configurable in one place.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from fastapi import Depends, Request, status
from fastapi.routing import APIRouter
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel, EmailStr, Field

from fast_auth.core.config import FastAuthConfig
from fast_auth.core.hashing import PasswordHasher
from fast_auth.core.token_store import InMemoryTokenStore, TokenStore
from fast_auth.core.tokens import TokenPair, TokenService
from fast_auth.exceptions import (
    AuthError,
    InvalidCredentials,
    TokenInvalid,
    TokenRevoked,
    UserInactive,
    UserNotVerified,
)
from fast_auth.models import UserProtocol, UserRepository

# --- Request / response schemas --------------------------------------------


class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class TokenOut(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int  # seconds until access token expires


class RefreshIn(BaseModel):
    # Optional so clients can rely on the refresh cookie instead of the body.
    refresh_token: str = ""


class MessageOut(BaseModel):
    message: str


class UserOut(BaseModel):
    id: str | int
    email: EmailStr
    is_active: bool
    is_verified: bool
    roles: list[str]

    @classmethod
    def from_user(cls, user: UserProtocol) -> UserOut:
        return cls(
            id=user.id,
            email=user.email,
            is_active=user.is_active,
            is_verified=user.is_verified,
            roles=list(user.roles),
        )


class UserListOut(BaseModel):
    """Paginated user listing response."""

    items: list[UserOut]
    total: int
    offset: int
    limit: int

    @classmethod
    def from_page(
        cls,
        items: list[UserProtocol],
        *,
        total: int,
        offset: int,
        limit: int,
    ) -> "UserListOut":
        return cls(
            items=[UserOut.from_user(u) for u in items],
            total=total,
            offset=offset,
            limit=limit,
        )


# --- Strategy ---------------------------------------------------------------


@dataclass(slots=True)
class _BearerScheme:
    """Wraps OAuth2PasswordBearer so the token URL matches the router prefix."""

    scheme: OAuth2PasswordBearer


class JWTStrategy:
    """JWT-based authentication strategy.

    Instantiate once per app (typically inside :class:`fast_auth.FastAuth`) and
    call :meth:`router` to get the auth endpoints, or :meth:`current_user` /
    :meth:`requires_roles` for protected routes.
    """

    def __init__(
        self,
        *,
        config: FastAuthConfig | None = None,
        repo: UserRepository,
        token_service: TokenService | None = None,
        hasher: PasswordHasher | None = None,
        token_store: TokenStore | None = None,
        token_url: str = "login",
    ) -> None:
        self.config = config or FastAuthConfig()
        self.repo = repo
        self.token_service = token_service or TokenService(self.config)
        self.hasher = hasher or PasswordHasher(self.config)
        self.token_store: TokenStore = token_store or InMemoryTokenStore()
        # ``token_url`` is the path Swagger's "Authorize" button hits. It must
        # be the FULL path including the router prefix (e.g. "/auth/login"),
        # otherwise Swagger treats it as root-relative and POSTs to "/login".
        self.token_url = token_url
        # The router prefix is captured the first time ``router()`` is called
        # so the bearer scheme can build an absolute path.
        self._router_prefix: str = ""
        self._scheme: OAuth2PasswordBearer | None = None

    # --- internals --------------------------------------------------------

    def _bearer(self) -> OAuth2PasswordBearer:
        if self._scheme is None:
            # Build the full token URL: prefix + token_url. If the user passed
            # an absolute path as ``token_url``, respect it as-is.
            if self.token_url.startswith("/"):
                full_url = self.token_url
            else:
                full_url = f"{self._router_prefix}/{self.token_url}".replace(
                    "//", "/"
                )
            self._scheme = OAuth2PasswordBearer(tokenUrl=full_url)
        return self._scheme

    def _issue_pair_for(self, user: UserProtocol) -> TokenPair:
        extra = {"roles": list(user.roles), "email": user.email}
        return self.token_service.issue_pair(user.id, extra_claims=extra)

    async def _revoke_token(self, token: str) -> None:
        """Best-effort: revoke a token's jti in the store."""
        try:
            claims = self.token_service.decode(token)
        except AuthError:
            return  # already invalid — nothing to revoke
        jti = claims.get("jti")
        if not jti:
            return
        exp = claims.get("exp")
        await self.token_store.revoke(str(jti), expires_at=exp)

    async def _resolve_user_from_token(
        self,
        token: str,
        *,
        expected_type: str = "access",
    ) -> UserProtocol:
        claims = self.token_service.decode(token, expected_type=expected_type)  # type: ignore[arg-type]
        jti = claims.get("jti")
        if jti and await self.token_store.is_revoked(str(jti)):
            raise TokenRevoked("Token has been revoked")

        sub = claims.get("sub")
        if sub is None:
            raise TokenInvalid("Token missing 'sub' claim")
        user = await self.repo.get_by_id(sub)
        if user is None:
            raise InvalidCredentials("User no longer exists")
        if not user.is_active:
            raise UserInactive("User is inactive")
        return user

    # --- public endpoints -------------------------------------------------

    def router(self, prefix: str = "/auth") -> APIRouter:
        """Build and return the auth :class:`APIRouter`.

        Mount it with ``app.include_router(strategy.router())``.
        """
        r = APIRouter(prefix=prefix, tags=["auth"])
        # Capture the prefix BEFORE building the bearer scheme so the tokenUrl
        # can be resolved as an absolute path (e.g. "/auth/login"). This is
        # what makes Swagger's "Authorize" button hit the right endpoint.
        self._router_prefix = prefix.rstrip("/")
        bearer = self._bearer()

        # refresh token cookie (optional) — used if the client doesn't send
        # the refresh token in the body. We read both, body wins.
        async def _read_refresh(request: Request, body: RefreshIn) -> str:
            if body.refresh_token:
                return body.refresh_token
            cookie = request.cookies.get(self.config.refresh_cookie_name)
            if cookie:
                return cookie
            raise TokenInvalid("No refresh token provided")

        @r.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
        async def register(payload: RegisterIn) -> UserOut:
            hashed = self.hasher.hash(payload.password)
            is_verified = not self.config.verify_email_by_default
            user = await self.repo.create(
                email=payload.email,
                hashed_password=hashed,
                is_verified=is_verified,
            )
            return UserOut.from_user(user)

        async def _do_login(email: str, password: str) -> TokenOut:
            """Shared login logic for JSON and form-encoded clients."""
            user = await self.repo.get_by_email(email)
            if user is None:
                raise InvalidCredentials("Invalid email or password")
            if not self.hasher.verify(user.hashed_password, password):
                raise InvalidCredentials("Invalid email or password")
            if not user.is_active:
                raise UserInactive("User is inactive")
            if self.config.require_verified_email_for_login and not user.is_verified:
                raise UserNotVerified("Email is not verified")

            pair = self._issue_pair_for(user)
            return TokenOut(
                access_token=pair.access_token,
                refresh_token=pair.refresh_token,
                expires_in=self.config.access_token_ttl_minutes * 60,
            )

        @r.post("/login", response_model=TokenOut)
        async def login(
            form: OAuth2PasswordRequestForm = Depends(),
        ) -> TokenOut:
            """Login endpoint.

            Accepts ``application/x-www-form-urlencoded`` bodies (the OAuth2
            password flow that Swagger's "Authorize" button sends) with
            ``username`` and ``password`` fields. Programmatic clients can
            still use JSON via ``/auth/login/json``.
            """
            return await _do_login(form.username, form.password)

        @r.post("/login/json", response_model=TokenOut)
        async def login_json(payload: LoginIn) -> TokenOut:
            """JSON-body login for programmatic clients."""
            return await _do_login(payload.email, payload.password)

        @r.post("/refresh", response_model=TokenOut)
        async def refresh(
            request: Request,
            body: RefreshIn,
        ) -> TokenOut:
            token = await _read_refresh(request, body)
            claims = self.token_service.decode(token, expected_type="refresh")
            jti = claims.get("jti")
            if jti and await self.token_store.is_revoked(str(jti)):
                raise TokenRevoked("Refresh token has been revoked")

            user = await self.repo.get_by_id(claims["sub"])
            if user is None:
                raise InvalidCredentials("User no longer exists")
            if not user.is_active:
                raise UserInactive("User is inactive")

            if self.config.rotate_refresh_tokens and jti:
                exp = claims.get("exp")
                await self.token_store.revoke(str(jti), expires_at=exp)

            pair = self._issue_pair_for(user)
            return TokenOut(
                access_token=pair.access_token,
                refresh_token=pair.refresh_token,
                expires_in=self.config.access_token_ttl_minutes * 60,
            )

        @r.post("/logout", response_model=MessageOut)
        async def logout(
            request: Request,
            body: RefreshIn | None = None,
            access_token: str = Depends(bearer),
        ) -> MessageOut:
            # Revoke the access token immediately so it can't be reused.
            await self._revoke_token(access_token)
            # Also revoke the refresh token if one was supplied (body or cookie).
            refresh_token = None
            if body and body.refresh_token:
                refresh_token = body.refresh_token
            else:
                refresh_token = request.cookies.get(self.config.refresh_cookie_name)
            if refresh_token:
                await self._revoke_token(refresh_token)
            return MessageOut(message="Logged out")

        @r.get("/me", response_model=UserOut)
        async def me(
            access_token: str = Depends(bearer),
        ) -> UserOut:
            user = await self._resolve_user_from_token(access_token)
            return UserOut.from_user(user)

        # --- admin endpoints -------------------------------------------------
        # All gated behind requires_roles("admin"). The dependency is built
        # once and reused so the bearer scheme is shared with the rest of
        # the router.

        admin_dep = self.requires_roles("admin")

        @r.get("/users", response_model=UserListOut)
        async def list_users(
            offset: int = 0,
            limit: int = 50,
            _admin: UserProtocol = Depends(admin_dep),
        ) -> UserListOut:
            """List all users, paginated. Admin role required.

            ``limit`` is clamped to a sane maximum (100) to protect the DB.
            The response echoes the *effective* limit, not the requested one.
            """
            # Clamp here too so the response metadata is accurate even if the
            # repository doesn't clamp on its own.
            from fast_auth.adapters.sqlalchemy import MAX_PAGE_SIZE

            effective_offset = max(0, offset)
            effective_limit = max(1, min(limit, MAX_PAGE_SIZE))

            page = await self.repo.list_users(
                offset=effective_offset, limit=effective_limit
            )
            total = (
                await self.repo.count()
                if hasattr(self.repo, "count")
                else len(page)
            )
            return UserListOut.from_page(
                page,
                total=total,
                offset=effective_offset,
                limit=effective_limit,
            )

        @r.get("/users/{user_id}", response_model=UserOut)
        async def get_user(
            user_id: str,
            _admin: UserProtocol = Depends(admin_dep),
        ) -> UserOut:
            """Fetch a single user by ID. Admin role required."""
            from fast_auth.exceptions import UserNotFound

            user = await self.repo.get_by_id(user_id)
            if user is None:
                raise UserNotFound(f"User {user_id} not found")
            return UserOut.from_user(user)

        return r

    # --- dependency factories --------------------------------------------

    def current_user(self) -> Callable[..., Awaitable[UserProtocol]]:
        """Return a FastAPI dependency that resolves the current user."""
        bearer = self._bearer()

        async def _dep(access_token: str = Depends(bearer)) -> UserProtocol:
            return await self._resolve_user_from_token(access_token)

        return _dep

    def current_active_user(self) -> Callable[..., Awaitable[UserProtocol]]:
        """Same as :meth:`current_user` but enforces ``is_active=True``."""
        base = self.current_user()

        async def _dep(user: UserProtocol = Depends(base)) -> UserProtocol:
            if not user.is_active:
                raise UserInactive("User is inactive")
            return user

        return _dep

    def current_verified_user(self) -> Callable[..., Awaitable[UserProtocol]]:
        """Require an authenticated, verified user."""
        base = self.current_active_user()

        async def _dep(user: UserProtocol = Depends(base)) -> UserProtocol:
            if not user.is_verified:
                raise UserNotVerified("Email is not verified")
            return user

        return _dep

    def requires_roles(
        self, *required: str
    ) -> Callable[..., Awaitable[UserProtocol]]:
        """Require the user to hold *all* of *required* roles."""
        base = self.current_active_user()

        async def _dep(user: UserProtocol = Depends(base)) -> UserProtocol:
            missing = [r for r in required if r not in user.roles]
            if missing:
                from fast_auth.exceptions import PermissionDenied

                raise PermissionDenied(f"Missing roles: {', '.join(missing)}")
            return user

        return _dep


__all__ = [
    "JWTStrategy",
    "LoginIn",
    "MessageOut",
    "RefreshIn",
    "RegisterIn",
    "TokenOut",
    "UserListOut",
    "UserOut",
]
