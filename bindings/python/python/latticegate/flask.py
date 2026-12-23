"""Flask: the WSGI middleware (recommended for APIs), a view decorator, and
the same check for every route of a blueprint.

>>> from flask import Flask
>>> from latticegate.flask import AuthMiddleware, current_auth
>>> app = Flask(__name__)
>>> app.wsgi_app = AuthMiddleware(app.wsgi_app, auth=auth, paths=["/api/"])   # doctest: +SKIP
>>> @app.get("/api/orders")
... def orders():
...     return {"user": current_auth().claims["sub"]}

:class:`AuthMiddleware` (:mod:`latticegate.wsgi`) refuses before Flask sees
the request: no ``before_request`` hook, no extension (Flask-WTF's CSRF
protection, for example, which reads the form body) and no view runs for a
refused request. ``@require_auth(auth)`` on a view and ``protect(blueprint,
auth)`` (a ``before_request`` hook) run inside Flask, after the
application's own ``before_request`` hooks, which may read the body first.

``@require_auth(auth)`` goes *below* the route decorator, next to the
function. Above it, Flask has already registered the unprotected function,
and the route answers without a token:

>>> @app.get("/api/orders")          # right                      # doctest: +SKIP
... @require_auth(auth)
... def orders(): ...
>>> @require_auth(auth)              # WRONG: the route is open   # doctest: +SKIP
... @app.get("/api/orders")
... def orders(): ...

The verified token is kept per request, in the request's WSGI environ (a
key no client can set), and read with :func:`current_auth`: not in ``g``,
which outlives a request when an application context is pushed by hand. A
value already there is replaced, or removed before a refusal is answered.
Werkzeug's server (and every WSGI server) joins repeated header lines with a
comma; the core reads a second ``Bearer`` after a comma as a second
credential (``ERR_BEARER_MULTIPLE``). ``on_error`` receives a
:class:`~latticegate.auth.RequestInfo` (Flask's ``request``, whose ``repr``
shows the URL with its query string, only as its ``request`` attribute).

Flask answers ``OPTIONS`` itself, without the view, for a route that does not
list it in ``methods`` (``provide_automatic_options``); that answer carries
no data, and the middleware and ``protect`` refuse it as any other request.

Requires ``pip install 'latticegate[flask]'``.
"""

from __future__ import annotations

import functools
from collections.abc import Callable
from inspect import iscoroutinefunction
from typing import Any, TypeVar, cast

from flask import Blueprint, Flask, Response, request

from ._util import wsgi_authorization
from .auth import Authenticator, AuthFailure, AuthResult, RequestInfo, as_authenticator
from .errors import LatticegateError
from .wsgi import ENVIRON_KEY, AuthMiddleware

__all__ = ["AuthMiddleware", "current_auth", "protect", "require_auth"]

V = TypeVar("V", bound=Callable[..., Any])


def _response(failure: AuthFailure) -> Response:
    response = Response(
        failure.body_bytes(), status=failure.status, content_type=failure.headers["content-type"]
    )
    for name, value in failure.headers.items():
        if name != "content-type":
            response.headers[name] = value
    return response


def _check(auth: Authenticator[Any]) -> Response | None:
    environ = request.environ
    environ.pop(ENVIRON_KEY, None)
    info = RequestInfo(request.method, request.path, request)
    outcome = auth.check(wsgi_authorization(environ), info)
    if isinstance(outcome, AuthFailure):
        return _response(outcome)
    environ[ENVIRON_KEY] = outcome
    return None


def require_auth(auth: Authenticator[Any]) -> Callable[[V], V]:
    """A view decorator: the view runs only for a request with a valid token,
    which it reads with :func:`current_auth`. Put it below ``@app.get(...)``,
    next to the function: above it, the route stays open."""
    checked = as_authenticator(auth, "require_auth")

    def decorate(view: V) -> V:
        if iscoroutinefunction(view):

            @functools.wraps(view)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                refused = _check(checked)
                return refused if refused is not None else await view(*args, **kwargs)

            return cast(V, async_wrapper)

        @functools.wraps(view)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            refused = _check(checked)
            return refused if refused is not None else view(*args, **kwargs)

        return cast(V, wrapper)

    return decorate


def protect(target: Flask | Blueprint, auth: Authenticator[Any]) -> None:
    """Checks every request of ``target`` (a blueprint or the application)
    before its view, in a ``before_request`` hook."""
    checked = as_authenticator(auth, "protect")

    def latticegate_auth() -> Response | None:
        return _check(checked)

    target.before_request(latticegate_auth)


def current_auth() -> AuthResult[Any]:
    """The verified token of the current request."""
    result = request.environ.get(ENVIRON_KEY)
    if not isinstance(result, AuthResult):
        raise LatticegateError(
            "ERR_CONFIGURATION",
            "no verified token for this request: protect it with latticegate.flask.AuthMiddleware, "
            "@require_auth(auth) on the view, or protect(blueprint, auth)",
            "configuration",
        )
    return result
