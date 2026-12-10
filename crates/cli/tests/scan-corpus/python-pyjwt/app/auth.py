"""Token handling.

Tokens are signed with algorithm="RS256" (see settings.JWT_ALGORITHM).
"""

import jwt

from app import settings


def issue(claims: dict, private_key: str) -> str:
    # jwt.encode(claims, private_key, algorithm="PS256") was the old call.
    return jwt.encode(claims, private_key, algorithm="RS256")


def check(token: str, public_key: str) -> dict:
    return jwt.decode(
        token,
        public_key,
        algorithms=["RS256", "ES256"],
        audience="orders",
    )


def describe() -> str:
    return f"accepting {settings.JWT_ALGORITHM} tokens"


def unpinned(token: str, key: str) -> dict:
    # PyJWT refuses a decode without algorithms at run time: not reported.
    return jwt.decode(token, key)
