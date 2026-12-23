"""ASGI middleware: protects every request of an ASGI application (Starlette,
FastAPI, or any other) before the application sees it, so a refused request
never reaches routing, and no body is read or parsed.

>>> from starlette.applications import Starlette
>>> from latticegate.asgi import AuthMiddleware
>>> app = Starlette(routes=[...])                                  # doctest: +SKIP
>>> app.add_middleware(AuthMiddleware, auth=auth)                   # doctest: +SKIP
>>> # in a route: request.auth is the verified AuthResult           # doctest: +SKIP

The verified token goes in ``scope["auth"]``, which Starlette and FastAPI
hand out as ``request.auth``. ``on_error`` receives a
:class:`~latticegate.auth.RequestInfo` (method and path; the scope, which
holds the ``Authorization`` header, only as its ``request`` attribute). A value already there (put by other code
before this middleware) is replaced, or never reaches the application.
ASGI servers keep repeated header lines apart, so two ``Authorization``
lines arrive as two values and are refused (``ERR_BEARER_MULTIPLE``).

``lifespan`` (start-up and shutdown) carries no request and passes through.
A scope type other than ``http``, ``websocket`` and ``lifespan`` is not
handed to the application, since this middleware cannot tell how it would
carry a credential.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any

from ._util import asgi_authorization, shown
from .auth import Authenticator, AuthFailure, RequestInfo, as_authenticator
from .errors import configuration_error

__all__ = ["AuthMiddleware", "send_failure"]

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]


async def send_failure(send: Send, failure: AuthFailure, *, head: bool = False) -> None:
    """Sends the answer to a refused HTTP request."""
    body = failure.body_bytes()
    headers = [(name.encode("latin-1"), value.encode("latin-1")) for name, value in failure.headers.items()]
    headers.append((b"content-length", str(len(body)).encode()))
    await send({"type": "http.response.start", "status": failure.status, "headers": headers})
    await send({"type": "http.response.body", "body": b"" if head else body, "more_body": False})


class AuthMiddleware:
    """Refuses every HTTP (and WebSocket) request of the wrapped application
    that does not carry a valid token, with the answer of
    :class:`~latticegate.auth.AuthFailure`; passes the others on with
    ``scope["auth"]`` set to the verified :class:`~latticegate.auth.AuthResult`.
    To protect part of an application only, mount a sub-application with
    this middleware (``app.mount("/api", api)``)."""

    def __init__(self, app: ASGIApp, *, auth: Authenticator[Any]) -> None:
        self.app = app
        self.auth = as_authenticator(auth, "AuthMiddleware(auth=...)")

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        # Whatever put a value there, it is not a token verified here.
        scope.pop("auth", None)
        if scope["type"] not in ("http", "websocket"):
            if scope["type"] != "lifespan":
                raise configuration_error(
                    f"latticegate.asgi.AuthMiddleware protects http and websocket requests; the server sent "
                    f"the scope type {shown(str(scope['type']))!r}, which it cannot check. Serve that protocol "
                    "with an application of its own, outside this middleware"
                )
            await self.app(scope, receive, send)
            return
        info = RequestInfo(str(scope.get("method", "WEBSOCKET")), str(scope.get("path", "")), scope)
        outcome = await self.auth.check_async(asgi_authorization(scope), info)
        if isinstance(outcome, AuthFailure):
            if scope["type"] == "websocket":
                # Closing before the handshake is accepted: the server answers 403.
                await send({"type": "websocket.close", "code": 1008})
                return
            await send_failure(send, outcome, head=scope.get("method") == "HEAD")
            return
        await self.app({**scope, "auth": outcome}, receive, send)
