"""FastAPI: ``require_auth`` as a dependency, and the ASGI middleware.

>>> from fastapi import Depends, FastAPI
>>> from latticegate.fastapi import exception_handlers, require_auth
>>> app = FastAPI(exception_handlers=exception_handlers)
>>> protected = require_auth(auth)                                  # doctest: +SKIP
>>> @app.get("/api/orders", dependencies=[Depends(protected)])
... def orders(token=Depends(protected)):                          # doctest: +SKIP
...     return {"user": token.claims["sub"]}

Put ``Depends(require_auth(auth))`` in the route's (or the router's, or the
application's) ``dependencies=[...]``. The application's cover only the
routes FastAPI itself adds to that application: an application mounted under
it (``app.mount(...)``), ``/docs``, ``/redoc`` and ``/openapi.json`` answer
without a token. To protect those too, use :class:`AuthMiddleware`.

FastAPI resolves the dependencies in that list first, before
the dependencies of the route's own parameters, so nothing of the route
runs for a request it refuses. A dependency listed in the parameters before
``Depends(require_auth(auth))``, and its sub-dependencies, would run first.
To read the token in the route, declare the same dependency object again
as a parameter: FastAPI resolves it once per request and gives the cached
result (or read ``request.auth``).

``require_auth(auth)`` refuses with :class:`AuthRefused`, an
``HTTPException`` with the status and headers of the answer; with
``exception_handlers`` (or :func:`add_exception_handler`) the body is the
JSON body every latticegate middleware sends, without it FastAPI's own
``{"detail": ...}``. ``on_error`` receives a
:class:`~latticegate.auth.RequestInfo` (the Starlette request as its
``request`` attribute).

FastAPI reads and parses a body the route declares *before* it resolves any
dependency (``fastapi.routing.get_request_handler``). To refuse a request
before any body is read, protect the application (or a mounted
sub-application) with :class:`AuthMiddleware` instead, which runs before
routing; the route then reads the token from ``request.auth``.

On a WebSocket route, ``require_auth(auth)`` refuses by closing before the
handshake is accepted (code 1008; the server answers 403), as the middleware
does.

Requires ``pip install 'latticegate[fastapi]'``.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Coroutine
from typing import Any, TypeVar

from fastapi import FastAPI, HTTPException, Request, WebSocketException
from fastapi.requests import HTTPConnection
from fastapi.responses import Response

from ._util import asgi_authorization
from .asgi import AuthMiddleware
from .auth import Authenticator, AuthFailure, AuthResult, RequestInfo, as_authenticator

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


def require_auth(auth: Authenticator[C]) -> Callable[[HTTPConnection], Awaitable[AuthResult[C]]]:
    """A FastAPI dependency that authenticates the request with ``auth`` and
    returns the verified token, or raises :class:`AuthRefused` (on a WebSocket
    route, ``WebSocketException`` with code 1008). Use it in
    ``dependencies=[Depends(...)]`` of the route, router or application (see
    the module documentation for why), and declare the same object again as
    a parameter to receive the token. For other scopes on some routes, make another
    authenticator with them (it can share the remote JWK Set: ``keys=``)."""
    checked: Authenticator[C] = as_authenticator(auth, "require_auth")

    async def latticegate_auth(request: HTTPConnection) -> AuthResult[C]:
        websocket = request.scope["type"] == "websocket"
        method = "WEBSOCKET" if websocket else str(request.scope["method"])
        info = RequestInfo(method, request.url.path, request)
        outcome = await checked.check_async(asgi_authorization(request.scope), info)
        if isinstance(outcome, AuthFailure):
            request.scope.pop("auth", None)
            if websocket:
                raise WebSocketException(code=1008)
            raise AuthRefused(outcome)
        request.scope["auth"] = outcome
        return outcome

    return latticegate_auth
