"""Create an admin user in the example app's SQLite database."""
import asyncio
import os
import sys

os.environ.setdefault("FASTAUTH_SECRET_KEY", "dev-only-not-for-production-long-enough")

from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from fast_auth.adapters.sqlalchemy import _DefaultUser
from fast_auth.core.hashing import PasswordHasher

EMAIL = "admin@example.com"
PASSWORD = "admin-password-123"   # <- change this in real use


async def main() -> None:
    eng = create_async_engine("sqlite+aiosqlite:///./example.db")
    Session = async_sessionmaker(eng, expire_on_commit=False)

    hasher = PasswordHasher()
    async with Session() as s:
        # If admin already exists, just update password + roles
        from sqlalchemy import select
        existing = (
            await s.execute(select(_DefaultUser).where(_DefaultUser.email == EMAIL))
        ).scalar_one_or_none()

        if existing is None:
            row = _DefaultUser(
                email=EMAIL,
                hashed_password=hasher.hash(PASSWORD),
                is_active=True,
                is_verified=True,
                roles=["admin"],
            )
            s.add(row)
            print(f"Created admin: {EMAIL}")
        else:
            existing.hashed_password = hasher.hash(PASSWORD)
            existing.roles = ["admin"]
            existing.is_active = True
            existing.is_verified = True
            print(f"Updated existing admin: {EMAIL}")

        await s.commit()

    await eng.dispose()


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
