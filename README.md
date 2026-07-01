# fast-auth

Reusable, async-first JWT authentication for FastAPI. Bring your own user model (or use the bundled SQLAlchemy adapter) and drop auth into any project in five lines.

## Why

Every new FastAPI project re-implements the same JWT login / register / refresh / logout boilerplate. `fast-auth` extracts that into a small, framework-respecting package:

- **Async-native** — built on `asyncio` end-to-end, no sync wrappers.
- **ORM-agnostic by design** — `UserProtocol` + `UserRepository` let you plug any ORM. SQLAlchemy 2.x adapter ships in the box.
- **Pluggable token store** — `InMemoryTokenStore` for dev, `RedisTokenStore` for production, or implement your own.
- **Secure defaults** — Argon2id hashing, refresh-token rotation, revocation on logout.
- **Typed** — full type hints, `py.typed` marker, mypy-strict internal.

## Install

```bash
pip install "fast-auth[sqlalchemy]"
# or, for Redis-backed token revocation:
pip install "fast-auth[sqlalchemy,redis]"
```

Requires Python 3.11+ and FastAPI 0.110+.

## Quickstart

```python
from fastapi import Depends, FastAPI
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from fast_auth import FastAuth, UserProtocol
from fast_auth.adapters import SQLAUserRepository
from fast_auth.adapters.sqlalchemy import _DefaultUser

# 1. Database
engine = create_async_engine("sqlite+aiosqlite:///./app.db")
Session = async_sessionmaker(engine, expire_on_commit=False)

# 2. Wire fast-auth
auth = FastAuth(repo=SQLAUserRepository(Session))

app = FastAPI()

@app.on_event("startup")
async def _init_db() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(_DefaultUser.metadata.create_all)

# 3. Mount the auth endpoints (register / login / refresh / logout / me)
auth.install(app)

# 4. Protect your own routes
@app.get("/me")
async def me(user: UserProtocol = Depends(auth.depends.current_user)):
    return {"id": user.id, "email": user.email}

@app.get("/admin")
async def admin(user: UserProtocol = Depends(auth.depends.requires_roles("admin"))):
    return {"hello": user.email}
```

That's it. Endpoints exposed under `/auth`:

| Method | Path             | Body / Auth                              | Returns           |
|--------|------------------|------------------------------------------|-------------------|
| POST   | `/auth/register` | `{email, password}`                      | `UserOut`         |
| POST   | `/auth/login`    | OAuth2 form (`username`, `password`) — what Swagger's "Authorize" button uses | `TokenOut` |
| POST   | `/auth/login/json` | `{email, password}` — for programmatic clients | `TokenOut`    |
| POST   | `/auth/refresh`  | `{refresh_token}`                        | `TokenOut`        |
| POST   | `/auth/logout`   | Bearer + `{refresh_token?}`              | `{message}`       |
| GET    | `/auth/me`       | Bearer                                   | `UserOut`         |
| GET    | `/auth/users`    | Bearer (admin) + `?offset=&limit=`       | `UserListOut`     |
| GET    | `/auth/users/{id}` | Bearer (admin)                         | `UserOut`         |

## Configuration

All settings live in `FastAuthConfig` and can be set via environment variables prefixed `FASTAUTH_`:

```bash
export FASTAUTH_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(64))')"
export FASTAUTH_ACCESS_TOKEN_TTL_MINUTES=15
export FASTAUTH_REFRESH_TOKEN_TTL_DAYS=30
export FASTAUTH_ROTATE_REFRESH_TOKENS=true
```

Or programmatically:

```python
from fast_auth import FastAuthConfig, FastAuth

config = FastAuthConfig(secret_key="your-strong-key", access_token_ttl_minutes=30)
auth = FastAuth(config=config, repo=repo)
```

## Custom User Model

Subclass `BaseUser` to add columns:

```python
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy import String
from fast_auth.adapters import BaseUser

class User(BaseUser):
    __tablename__ = "users"
    full_name: Mapped[str | None] = mapped_column(String(255))
```

Then pass the model to the repository:

```python
repo = SQLAUserRepository(Session, model=User)
```

## Using a Different ORM

Implement `UserProtocol` and `UserRepository`:

```python
from fast_auth.models import UserProtocol, UserRepository

class MyUser:
    # ... your Beanie / Tortoise / SQLModel fields ...
    @property
    def id(self): return self._id
    @property
    def email(self): return self._email
    # ... etc

class MyRepo:
    async def get_by_email(self, email): ...
    async def create(self, *, email, hashed_password, **kw): ...
    # ...

auth = FastAuth(repo=MyRepo())
```

## Token Store

By default an `InMemoryTokenStore` is used — fine for single-process dev. For production:

```python
from redis.asyncio import from_url
from fast_auth import RedisTokenStore

redis = from_url("redis://localhost")
auth = FastAuth(repo=repo, token_store=RedisTokenStore(redis))
```

## Security Notes

- **Argon2id** is used for password hashing (OWASP-recommended).
- **Refresh-token rotation** is on by default — the old refresh token is revoked on every `/auth/refresh`.
- **Logout revokes the access token** in the token store, so it cannot be reused before its TTL expires.
- **`secret_key` must be overridden** in production. The default value emits a warning on instantiation.
- This package **does not** implement CSRF protection for cookie-based refresh tokens — if you serve refresh tokens as cookies from a browser, add CSRF tokens yourself or stick to body-based refresh tokens.

## Development

```bash
git clone https://github.com/yourname/fast-auth
cd fast-auth
pip install -e ".[dev]"
pytest          # runs unit + integration tests with coverage
mypy src        # strict type checking
ruff check .    # linting
```

## Roadmap

- [x] JWT strategy (register / login / refresh / logout / me)
- [x] SQLAlchemy adapter
- [x] In-memory + Redis token stores
- [x] Role-based access control
- [ ] Email verification flow
- [ ] Password reset flow
- [ ] OAuth2 strategy (Google / GitHub)
- [ ] Session cookie strategy
- [ ] API key strategy
- [ ] Beanie / Tortoise adapters

## License

MIT — see [LICENSE](LICENSE).
