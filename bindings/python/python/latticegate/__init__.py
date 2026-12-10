"""latticegate: post-quantum authentication for Python.

ML-DSA signed JWTs (RFC 9964), an access-token issuer, a cached remote JWK
Set, and middleware for FastAPI, Django and Flask, on the latticegate Rust
core: every signature, key, token and header check is the Rust crates'.

>>> from latticegate import create_authenticator, create_issuer, jwk, jwt

Experimental and unaudited; no timing guarantee. See :func:`info`.
"""

from __future__ import annotations

from . import jwk, jwt
from ._core import __version__
from .auth import Authenticator, AuthFailure, AuthResult, RequestInfo, create_authenticator
from .errors import ErrorCode, ErrorKind, LatticegateError
from .info import Info, info
from .issuer import JWKS_HEADERS, Issuer, create_issuer
from .jwk import PrivateJwk
from .jwks import FetchResponse, RemoteJwkSet, create_remote_jwk_set
from .jwt import VerifiedJwt

__all__ = [
    "JWKS_HEADERS",
    "AuthFailure",
    "AuthResult",
    "Authenticator",
    "ErrorCode",
    "ErrorKind",
    "FetchResponse",
    "Info",
    "Issuer",
    "LatticegateError",
    "PrivateJwk",
    "RemoteJwkSet",
    "RequestInfo",
    "VerifiedJwt",
    "__version__",
    "create_authenticator",
    "create_issuer",
    "create_remote_jwk_set",
    "info",
    "jwk",
    "jwt",
]
