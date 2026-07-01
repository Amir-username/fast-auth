"""Optional ORM adapters.

The SQLAlchemy adapter is the only one shipped by default because SQLAlchemy
2.x is the de-facto Python ORM. Beanie / Tortoise / SQLModel adapters can be
added later under the same protocol interface.
"""

from fast_auth.adapters.sqlalchemy import BaseUser, SQLAUserRepository

__all__ = ["BaseUser", "SQLAUserRepository"]
