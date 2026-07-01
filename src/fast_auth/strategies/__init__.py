"""Auth strategies.

Each strategy is a self-contained module exposing a consistent interface:
a ``Strategy`` class plus a router factory. Today only JWT ships; session /
OAuth2 / API-key strategies will live here later under the same shape.
"""

from fast_auth.strategies.jwt import JWTStrategy

__all__ = ["JWTStrategy"]
