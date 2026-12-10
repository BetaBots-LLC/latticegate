"""FastAPI: ``require_auth`` as a dependency, and the ASGI middleware.

>>> from fastapi import Depends, FastAPI
>>> from latticegate.fastapi import exception_handlers, require_auth
>>> app = FastAPI(exception_handlers=exception_handlers)
>>> @app.get("/api/orders")
... def orders(token=Depends(require_auth(auth))):                 # doctest: +SKIP
...     return {"user": token.claims["sub"]}

``require_auth(auth)`` refuses with :class:`AuthRefused`, an
``HTTPException`` with the status and headers of the answer; with
``exception_handlers`` (or :func:`add_exception_handler`) the body is the
JSON body every latticegate middleware sends, without it FastAPI's own
``{"detail": ...}``. The verified token is the dependency's value, and also
``request.auth``.

FastAPI reads and parses a body the route declares *before* it runs the
route's dependencies (``fastapi.routing.get_request_handler``). To refuse a
request before any body is read, protect the application (or a mounted
sub-application) with :class:`AuthMiddleware` instead, which runs before
routing; the route then reads the token from ``request.auth``.

Requires ``pip install 'latticegate[fastapi]'``.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Coroutine
from typing import Any, TypeVar

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import Response

from ._util import asgi_authorization
from .asgi import AuthMiddleware
from .auth import Authenticator, AuthFailure, AuthResult, as_authenticator

__all__ = [
    "AuthMiddleware",
    "AuthRefused",
    "add_exception_handler",
    "exception_handlers",
    "refused_handler",
    "require_auth",
]

C = TypeVar("C")


class AuthRefused(HTTPException):
    """A request ``require_auth`` refused: the status and headers of the
    answer, the JSON body as ``detail``, and the failure (with its ``code``)
    as ``failure``."""

    def __init__(self, failure: AuthFailure) -> None:
        headers = {name: value for name, value in failure.headers.items() if name != "content-type"}
        super().__init__(status_code=failure.status, detail=dict(failure.body), headers=headers)
        self.failure = failure


async def refused_handler(request: Request, exc: Exception) -> Response:
    """Answers :class:`AuthRefused` as every latticegate middleware does."""
    if not isinstance(exc, AuthRefused):  # pragma: no cover - registered for AuthRefused only
        raise exc
    failure = exc.failure
    return Response(
        content=b"" if request.method == "HEAD" else failure.body_bytes(),
        status_code=failure.status,
        headers={name: value for name, value in failure.headers.items() if name != "content-type"},
        media_type=failure.headers.get("content-type", "application/json"),
    )


#: For ``FastAPI(exception_handlers=exception_handlers)``.
exception_handlers: dict[int | type[Exception], Callable[[Request, Any], Coroutine[Any, Any, Response]]] = {
    AuthRefused: refused_handler
}


def add_exception_handler(app: FastAPI) -> None:
    """Registers :func:`refused_handler` for :class:`AuthRefused` on ``app``."""
    app.add_exception_handler(AuthRefused, refused_handler)


def require_auth(auth: Authenticator[C]) -> Callable[[Request], Awaitable[AuthResult[C]]]:
    """A FastAPI dependency that authenticates the request with ``auth`` and
    returns the verified token (``Depends(require_auth(auth))``), or raises
    :class:`AuthRefused`. For other scopes on some routes, make another
    authenticator with them (it can share the remote JWK Set: ``keys=``)."""
    checked: Authenticator[C] = as_authenticator(auth, "require_auth")

    async def latticegate_auth(request: Request) -> AuthResult[C]:
        outcome = await checked.check_async(asgi_authorization(request.scope), request)
        if isinstance(outcome, AuthFailure):
            request.scope.pop("auth", None)
            raise AuthRefused(outcome)
        request.scope["auth"] = outcome
        return outcome

    return latticegate_auth
