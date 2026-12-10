"""Flask: a view decorator, and the same check for every route of a
blueprint (or application).

>>> from flask import Flask, g
>>> from latticegate.flask import require_auth
>>> app = Flask(__name__)
>>> @app.get("/api/orders")
... @require_auth(auth)                                               # doctest: +SKIP
... def orders():
...     return {"user": g.auth.claims["sub"]}

``protect(blueprint, auth)`` checks every request of the blueprint in a
``before_request`` hook. The verified token goes in ``g.auth``; a value
already there is replaced, or removed before the refusal is answered.
Flask parses a request body only when a view asks for it, so a refused
request's body is never read. Werkzeug's server (and every WSGI server)
joins repeated header lines with a comma; the core reads a second
``Bearer`` after a comma as a second credential and refuses it
(``ERR_BEARER_MULTIPLE``).

Flask answers ``OPTIONS`` itself, without the view, for a route that does not
list it in ``methods`` (``provide_automatic_options``); that answer carries
no data, and ``protect`` refuses it as any other request.

Requires ``pip install 'latticegate[flask]'``.
"""

from __future__ import annotations

import functools
from collections.abc import Callable
from inspect import iscoroutinefunction
from typing import Any, TypeVar, cast

from flask import Blueprint, Flask, Response, g, request

from ._util import wsgi_authorization
from .auth import Authenticator, AuthFailure, AuthResult, as_authenticator
from .errors import LatticegateError

__all__ = ["current_auth", "protect", "require_auth"]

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
    outcome = auth.check(wsgi_authorization(request.environ), request)
    if isinstance(outcome, AuthFailure):
        g.pop("auth", None)
        return _response(outcome)
    g.auth = outcome
    return None


def require_auth(auth: Authenticator[Any]) -> Callable[[V], V]:
    """A view decorator: the view runs only for a request with a valid token,
    which it finds in ``g.auth``."""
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
    """The verified token of the current request (``g.auth``)."""
    result = g.get("auth")
    if not isinstance(result, AuthResult):
        raise LatticegateError(
            "ERR_CONFIGURATION",
            "no verified token for this request: protect the view with @require_auth(auth) or its blueprint "
            "with protect(blueprint, auth)",
            "configuration",
        )
    return result
