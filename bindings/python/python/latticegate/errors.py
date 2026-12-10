"""Every error this package raises is a :class:`LatticegateError` with a stable
``code``. Match on ``code``, not on the message: messages say what to do next
and may be improved between releases. The codes are the npm package's, the
Go module's and the Rust crates' (https://latticegate.dev/docs/reference/errors).
"""

from __future__ import annotations

from typing import Literal

__all__ = ["ErrorCode", "ErrorKind", "LatticegateError", "error_docs"]

ErrorCode = Literal[
    # Arguments and configuration
    "ERR_INVALID_ARGUMENT",
    "ERR_UNKNOWN_ALGORITHM",
    "ERR_ALGORITHM_NOT_ENABLED",
    "ERR_CONFIGURATION",
    # Keys
    "ERR_JWK_INVALID",
    # Tokens, in the order the checks run
    "ERR_JWT_TOO_LARGE",
    "ERR_JWT_MALFORMED",
    "ERR_JWT_ALGORITHM_NOT_ALLOWED",
    "ERR_JWT_CRITICAL_HEADER",
    "ERR_JWT_UNENCODED_PAYLOAD",
    "ERR_JWT_TYPE_MISMATCH",
    "ERR_JWT_INVALID_CLAIM",
    "ERR_JWT_MISSING_CLAIM",
    "ERR_JWT_UNKNOWN_ISSUER",
    "ERR_JWT_KEY_NOT_FOUND",
    "ERR_JWT_AMBIGUOUS_KEY",
    "ERR_JWT_SIGNATURE_INVALID",
    "ERR_JWT_EXPIRED",
    "ERR_JWT_NOT_YET_VALID",
    "ERR_JWT_ISSUED_IN_FUTURE",
    "ERR_JWT_AUDIENCE_MISMATCH",
    "ERR_JWT_CLAIMS_REJECTED",
    "ERR_JWT_TEST_TOKEN",
    # Remote JWK Sets
    "ERR_JWKS_UNAVAILABLE",
    "ERR_JWKS_INVALID",
    # HTTP requests
    "ERR_BEARER_MISSING",
    "ERR_BEARER_MULTIPLE",
    "ERR_BEARER_MALFORMED",
    "ERR_INSUFFICIENT_SCOPE",
    # Runtime
    "ERR_RANDOM_SOURCE",
    "ERR_INTERNAL",
]

ErrorKind = Literal[
    "argument",
    "configuration",
    "key",
    "malformed",
    "policy",
    "signature",
    "request",
    "unavailable",
    "random",
    "internal",
]

_ERRORS_PAGE = "https://latticegate.dev/docs/reference/errors"


def error_docs(code: str) -> str:
    """The URL of the error reference's entry for ``code``: what it means,
    its likely cause and what to change."""
    return f"{_ERRORS_PAGE}#{code.lower()}"


class LatticegateError(Exception):
    """The error class of this package.

    ``code`` is stable API (:data:`ErrorCode`); ``kind`` is a coarse group
    for logs and metrics (:data:`ErrorKind`); ``docs`` links to the error
    reference. ``str(error)`` is the message, which never contains a key, a
    token or a secret.
    """

    code: str
    kind: str
    docs: str

    def __init__(self, code: str, message: str, kind: str = "internal") -> None:
        super().__init__(message)
        self.code = code
        self.kind = kind
        self.docs = error_docs(code)

    @property
    def message(self) -> str:
        """What happened and what to do next."""
        return str(self.args[0]) if self.args else ""

    def __reduce__(self) -> tuple[type[LatticegateError], tuple[str, str, str]]:
        return (type(self), (self.code, self.message, self.kind))

    def __repr__(self) -> str:
        return f"LatticegateError({self.code!r}, {self.message!r}, kind={self.kind!r})"


def configuration_error(message: str) -> LatticegateError:
    """An ``ERR_CONFIGURATION`` error."""
    return LatticegateError("ERR_CONFIGURATION", message, "configuration")


def argument_error(message: str) -> LatticegateError:
    """An ``ERR_INVALID_ARGUMENT`` error."""
    return LatticegateError("ERR_INVALID_ARGUMENT", message, "argument")
