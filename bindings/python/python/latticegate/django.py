"""Django: a middleware and a view decorator.

The decorator protects one view::

    from latticegate.django import require_auth

    @require_auth(auth)
    def orders(request):
        return JsonResponse({"user": request.latticegate_auth.claims["sub"]})

The middleware protects every request under the path prefixes you list,
before URL resolution and before any other middleware's view hook::

    MIDDLEWARE = ["latticegate.django.AuthMiddleware", ...]   # first, so a refused request meets no other
    LATTICEGATE = {"AUTHENTICATOR": "orders.auth.authenticator", "PATHS": ["/api/"]}

``AUTHENTICATOR`` is the dotted path of an :class:`~latticegate.Authenticator`
(or the object itself); ``PATHS`` defaults to ``["/"]``, every request, and
is compared with ``request.path_info`` exactly (case-sensitively, as Django
resolves URLs).

The verified token goes in ``request.latticegate_auth``, an attribute no
client can set and that nothing else uses (``request.auth`` belongs to
Django REST framework, which sets it during its own authentication; in a DRF
view, ``request.latticegate_auth`` reaches the same attribute of the
underlying request). A value already there is replaced, or never reaches the
view. ``on_error`` receives a :class:`~latticegate.auth.RequestInfo` (the
``HttpRequest`` only as its ``request`` attribute). Django reads a request
body only when a view asks for it, so a refused request's body is never
read.

CSRF: a request whose bearer token was verified here is not subject to
Django's CSRF check. A bearer token is not an ambient credential: a browser
never sends one by itself, so a cross-site page cannot make a request carry
it (the reason Django REST framework applies CSRF to session authentication
only). The decorator marks its view ``csrf_exempt``, the mechanism Django
documents; the CSRF check would also read the form body of a request about
to be refused. The middleware marks only the request it verified, as
``CsrfViewMiddleware`` marks a request it has accepted
(``request.csrf_processing_done``: Django documents no per-request switch,
and its other one, ``_dont_enforce_csrf_checks``, is for its test client).
Any position in ``MIDDLEWARE`` works for that, since Django runs the request
part of every middleware before ``CsrfViewMiddleware.process_view``. A
request without a bearer token, or under a path the middleware does not
protect, keeps Django's CSRF protection (it may rely on a session cookie); a
refused one is answered before the CSRF check. WSGI servers (and Django's ASGI handler) join
repeated header lines with a comma; the core reads a second ``Bearer`` after
a comma as a second credential and refuses it (``ERR_BEARER_MULTIPLE``).
Sync and async views and middleware stacks are supported.

Requires ``pip install 'latticegate[django]'``.
"""

from __future__ import annotations

import functools
from collections.abc import Callable
from typing import Any, TypeVar, cast

from asgiref.sync import iscoroutinefunction, markcoroutinefunction
from django.conf import settings
from django.http import HttpRequest, HttpResponse
from django.utils.module_loading import import_string

from ._util import latin1
from .auth import Authenticator, AuthFailure, RequestInfo, as_authenticator
from .errors import configuration_error

__all__ = ["AuthMiddleware", "require_auth"]

V = TypeVar("V", bound=Callable[..., Any])


#: The attribute of the request that holds the verified token.
ATTRIBUTE = "latticegate_auth"


def _info(request: HttpRequest) -> RequestInfo:
    return RequestInfo(str(request.method), request.path, request)


def _values(request: HttpRequest) -> list[bytes]:
    value = request.META.get("HTTP_AUTHORIZATION")
    return [] if value is None else [latin1(str(value))]


def _response(failure: AuthFailure) -> HttpResponse:
    response = HttpResponse(
        failure.body_bytes(), status=failure.status, content_type=failure.headers["content-type"]
    )
    for name, value in failure.headers.items():
        if name != "content-type":
            response[name] = value
    return response


def _refuse(request: HttpRequest, failure: AuthFailure) -> HttpResponse:
    if hasattr(request, ATTRIBUTE):
        delattr(request, ATTRIBUTE)
    return _response(failure)


def _verified(request: HttpRequest, outcome: Any) -> None:
    """Keeps the verified token, and exempts the request from Django's CSRF
    check: its credential is a bearer token, which a browser never sends by
    itself. Only for a request whose token was verified: the attribute is
    the one ``CsrfViewMiddleware`` sets on a request it has accepted, which
    its ``process_view`` (and a ``csrf_protect`` view) then skip."""
    setattr(request, ATTRIBUTE, outcome)
    request.csrf_processing_done = True


def require_auth(auth: Authenticator[Any]) -> Callable[[V], V]:
    """A view decorator: the view runs only for a request with a valid token,
    which it finds in ``request.latticegate_auth``. Async views (functions
    and class-based views) stay async."""
    auth = as_authenticator(auth, "require_auth")

    def decorate(view: V) -> V:
        if iscoroutinefunction(view):

            @functools.wraps(view)
            async def async_wrapper(request: HttpRequest, *args: Any, **kwargs: Any) -> Any:
                outcome = await auth.check_async(_values(request), _info(request))
                if isinstance(outcome, AuthFailure):
                    return _refuse(request, outcome)
                setattr(request, ATTRIBUTE, outcome)
                return await view(request, *args, **kwargs)

            wrapper: Any = async_wrapper
        else:

            @functools.wraps(view)
            def sync_wrapper(request: HttpRequest, *args: Any, **kwargs: Any) -> Any:
                outcome = auth.check(_values(request), _info(request))
                if isinstance(outcome, AuthFailure):
                    return _refuse(request, outcome)
                setattr(request, ATTRIBUTE, outcome)
                return view(request, *args, **kwargs)

            wrapper = sync_wrapper
        wrapper.csrf_exempt = True
        return cast(V, wrapper)

    return decorate


def _configured() -> tuple[Authenticator[Any], tuple[str, ...]]:
    config = getattr(settings, "LATTICEGATE", None)
    if not isinstance(config, dict) or "AUTHENTICATOR" not in config:
        raise configuration_error(
            'latticegate.django.AuthMiddleware needs settings.LATTICEGATE = {"AUTHENTICATOR": '
            '"yourapp.auth.authenticator", "PATHS": ["/api/"]}, the dotted path of an Authenticator made '
            "with latticegate.create_authenticator(...)"
        )
    unknown = set(config) - {"AUTHENTICATOR", "PATHS"}
    if unknown:
        raise configuration_error(
            f"settings.LATTICEGATE has no option {sorted(unknown)[0]!r}; it takes AUTHENTICATOR and PATHS. "
            "The other options belong to create_authenticator"
        )
    auth = config["AUTHENTICATOR"]
    if isinstance(auth, str):
        auth = import_string(auth)
    if not isinstance(auth, Authenticator):
        raise configuration_error(
            'settings.LATTICEGATE["AUTHENTICATOR"] must be an Authenticator (or its dotted path) made with '
            "latticegate.create_authenticator(...)"
        )
    paths = config.get("PATHS", ["/"])
    if isinstance(paths, str) or not all(isinstance(p, str) and p.startswith("/") for p in paths):
        raise configuration_error(
            'settings.LATTICEGATE["PATHS"] must be a list of path prefixes, such as ["/api/"]'
        )
    return auth, tuple(paths)


class AuthMiddleware:
    """Refuses every request under ``settings.LATTICEGATE["PATHS"]`` that does
    not carry a valid token, before Django resolves its URL; a request whose
    token it verified is exempt from Django's CSRF check (see the module).
    Sync and async."""

    sync_capable = True
    async_capable = True

    def __init__(self, get_response: Callable[[HttpRequest], Any]) -> None:
        self.get_response = get_response
        self.auth, self.paths = _configured()
        self.is_async = iscoroutinefunction(get_response)
        if self.is_async:
            markcoroutinefunction(self)

    def _protected(self, request: HttpRequest) -> bool:
        return any(request.path_info.startswith(prefix) for prefix in self.paths)

    def __call__(self, request: HttpRequest) -> Any:
        if self.is_async:
            return self._acall(request)
        if self._protected(request):
            outcome = self.auth.check(_values(request), _info(request))
            if isinstance(outcome, AuthFailure):
                return _refuse(request, outcome)
            _verified(request, outcome)
        return self.get_response(request)

    async def _acall(self, request: HttpRequest) -> Any:
        if self._protected(request):
            outcome = await self.auth.check_async(_values(request), _info(request))
            if isinstance(outcome, AuthFailure):
                return _refuse(request, outcome)
            _verified(request, outcome)
        return await self.get_response(request)
