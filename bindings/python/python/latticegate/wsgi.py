"""WSGI middleware: refuses a request before the WSGI application (Flask, or
any other) sees it, so nothing of the application runs for a refused
request and no body is read.

>>> from flask import Flask
>>> from latticegate.flask import current_auth
>>> from latticegate.wsgi import AuthMiddleware
>>> app = Flask(__name__)
>>> app.wsgi_app = AuthMiddleware(app.wsgi_app, auth=auth, paths=["/api/"])   # doctest: +SKIP
>>> # in a view: current_auth().claims["sub"]

The verified token goes in the request's WSGI environ under
:data:`ENVIRON_KEY` (``"latticegate.auth"``, a key no client can set: header
values arrive as ``HTTP_*`` keys); a value already there is replaced, or
removed before the refusal is answered. ``PATH_INFO`` is compared with each
prefix of ``paths`` exactly (case-sensitively). WSGI servers join repeated
header lines with a comma; the core reads a second ``Bearer`` after a comma
as a second credential (``ERR_BEARER_MULTIPLE``). ``on_error`` receives a
:class:`~latticegate.auth.RequestInfo` (the environ only as its ``request``
attribute).
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from http import HTTPStatus
from typing import Any

from ._util import wsgi_authorization
from .auth import Authenticator, AuthFailure, RequestInfo, as_authenticator
from .errors import configuration_error

__all__ = ["ENVIRON_KEY", "AuthMiddleware"]

#: Where the verified :class:`~latticegate.auth.AuthResult` is kept in the environ.
ENVIRON_KEY = "latticegate.auth"

StartResponse = Callable[..., Any]
WSGIApp = Callable[[dict[str, Any], StartResponse], Iterable[bytes]]


def refuse(environ: dict[str, Any], start_response: StartResponse, failure: AuthFailure) -> list[bytes]:
    """Answers a refused request."""
    environ.pop(ENVIRON_KEY, None)
    body = failure.body_bytes()
    status = f"{failure.status} {HTTPStatus(failure.status).phrase}"
    headers = [*failure.headers.items(), ("content-length", str(len(body)))]
    start_response(status, headers)
    return [] if environ.get("REQUEST_METHOD") == "HEAD" else [body]


class AuthMiddleware:
    """Refuses every request under ``paths`` (default: every request) that
    does not carry a valid token; passes the others on with the verified
    token in ``environ[ENVIRON_KEY]``."""

    def __init__(self, app: WSGIApp, *, auth: Authenticator[Any], paths: Sequence[str] = ("/",)) -> None:
        if isinstance(paths, str) or not all(isinstance(p, str) and p.startswith("/") for p in paths):
            raise configuration_error('paths must be a list of path prefixes, such as ["/api/"]')
        self.app = app
        self.auth = as_authenticator(auth, "AuthMiddleware(auth=...)")
        self.paths = tuple(paths)

    def __call__(self, environ: dict[str, Any], start_response: StartResponse) -> Iterable[bytes]:
        path = str(environ.get("PATH_INFO", ""))
        if not any(path.startswith(prefix) for prefix in self.paths):
            environ.pop(ENVIRON_KEY, None)
            return self.app(environ, start_response)
        info = RequestInfo(str(environ.get("REQUEST_METHOD", "")), path, environ)
        outcome = self.auth.check(wsgi_authorization(environ), info)
        if isinstance(outcome, AuthFailure):
            return refuse(environ, start_response, outcome)
        environ[ENVIRON_KEY] = outcome
        return self.app(environ, start_response)
