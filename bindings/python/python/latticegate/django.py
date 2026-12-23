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
(or the object itself). Without ``PATHS``, every request needs a token. With
it, a request does when any reading of ``request.path_info`` starts with one
of the prefixes: without regard to case, and also after repeated slashes,
backslashes, ``.`` and ``..`` segments and percent-escapes are resolved, so
that no spelling of a protected path passes. A prefix also covers its own
path without the last slash (``"/api/"`` covers ``/api``).

The verified token goes in ``request.latticegate_auth``, an attribute no
client can set and that nothing else uses (``request.auth`` belongs to
Django REST framework, which sets it during its own authentication; in a DRF
view, ``request.latticegate_auth`` reaches the same attribute of the
underlying request). A value already there is replaced, or never reaches the
view. ``on_error`` receives a :class:`~latticegate.auth.RequestInfo` (the
``HttpRequest`` only as its ``request`` attribute). Django reads a request
body only when a view asks for it, so a refused request's body is never
read.

CSRF, one rule for both forms: a request is exempt from Django's CSRF check
only if its bearer token was verified here **and** it carries no ambient
credential, that is no cookie named in ``LATTICEGATE["AMBIENT_COOKIES"]``
(default: the session cookie, ``settings.SESSION_COOKIE_NAME``). A bearer
token is not ambient: a browser never sends one by itself, so a cross-site
page cannot make a request carry it (the reason Django REST framework
applies CSRF to session authentication only). A cookie is ambient: the
browser sends it with a cross-site request, and a view may still identify
the caller by it (``request.user``), so with one present Django's CSRF check
applies exactly as if this adapter were not there, valid token or not (a
browser client that sends both sends the CSRF token too). List in
``AMBIENT_COOKIES`` every cookie your views identify a caller by.

How: the middleware marks a request it verified that carries no ambient
cookie as ``CsrfViewMiddleware`` marks a request it has accepted
(``request.csrf_processing_done``; Django documents no per-request switch,
and its other one, ``_dont_enforce_csrf_checks``, is for its test client);
any position in ``MIDDLEWARE`` works, since Django runs the request part of
every middleware before ``CsrfViewMiddleware.process_view``. The decorator
marks its view ``csrf_exempt``, so that a request without a valid token gets
this adapter's 401 rather than Django's 403, and after a verified token with
an ambient cookie it runs the CSRF middleware installed in ``MIDDLEWARE``
itself, as Django REST framework's session authentication does
(``process_request``, then ``process_view(request, None, (), {})``),
answering with its refusal (Django's 403 page); without one installed,
nothing is checked, as without the adapter. A refused request (400, 401,
403, 503) is answered before any CSRF check. WSGI servers (and Django's ASGI handler) join
repeated header lines with a comma; the core reads a second ``Bearer`` after
a comma as a second credential and refuses it (``ERR_BEARER_MULTIPLE``).
Sync and async views and middleware stacks are supported.

Requires ``pip install 'latticegate[django]'``.
"""

from __future__ import annotations

import functools
from collections.abc import Callable
from typing import Any, TypeVar, cast

from asgiref.sync import iscoroutinefunction, markcoroutinefunction, sync_to_async
from django.conf import settings
from django.http import HttpRequest, HttpResponse
from django.middleware.csrf import CsrfViewMiddleware
from django.utils.module_loading import import_string

from ._paths import PathGate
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


def _ambient_cookies() -> tuple[str, ...]:
    """The cookies that identify a caller: ``LATTICEGATE["AMBIENT_COOKIES"]``,
    or the session cookie's name."""
    config = getattr(settings, "LATTICEGATE", None)
    names = config.get("AMBIENT_COOKIES") if isinstance(config, dict) else None
    if names is None:
        return (str(settings.SESSION_COOKIE_NAME),)
    if isinstance(names, str) or not all(isinstance(name, str) and name for name in names):
        raise configuration_error(
            'settings.LATTICEGATE["AMBIENT_COOKIES"] must be a list of cookie names, such as ["sessionid"]: '
            "the cookies your views identify a caller by (a request with one keeps Django's CSRF check)"
        )
    return tuple(names)


def _ambient(request: HttpRequest) -> bool:
    """Whether the request carries a credential the browser sends by itself."""
    return any(name in request.COOKIES for name in _ambient_cookies())


def _verified(request: HttpRequest, outcome: Any) -> None:
    """Keeps the verified token. Without an ambient cookie, the request is
    exempt from Django's CSRF check: its one credential is a bearer token,
    which a browser never sends by itself. The attribute is the one
    ``CsrfViewMiddleware`` sets on a request it has accepted, which its
    ``process_view`` (and a ``csrf_protect`` view) then skip. With an ambient
    cookie, nothing is marked: Django's check applies as usual."""
    setattr(request, ATTRIBUTE, outcome)
    if not _ambient(request):
        request.csrf_processing_done = True


@functools.lru_cache(maxsize=8)
def _installed_csrf(middleware: tuple[str, ...]) -> type[CsrfViewMiddleware] | None:
    """The CSRF middleware of ``settings.MIDDLEWARE``, Django's or a subclass
    of it, if one is installed."""
    for path in middleware:
        found = import_string(path)
        if isinstance(found, type) and issubclass(found, CsrfViewMiddleware):
            return found
    return None


def _no_response(request: HttpRequest) -> None:
    return None


def _decorated_csrf(request: HttpRequest) -> HttpResponse | None:
    """For the decorator's view, which is ``csrf_exempt``: after a verified
    token, exempt without an ambient cookie (as the middleware); with one,
    the installed CSRF middleware's check of this request, run as Django REST
    framework's session authentication runs it, and its refusal if any."""
    if not _ambient(request):
        request.csrf_processing_done = True
        return None
    installed = _installed_csrf(tuple(settings.MIDDLEWARE))
    if installed is None:
        return None
    check = installed(_no_response)
    check.process_request(request)
    refusal: HttpResponse | None = check.process_view(request, None, (), {})
    return refusal


def require_auth(auth: Authenticator[Any]) -> Callable[[V], V]:
    """A view decorator: the view runs only for a request with a valid token,
    which it finds in ``request.latticegate_auth``; with an ambient cookie
    (the session cookie, by default) the request must pass Django's CSRF
    check too (see the module). Async views (functions and class-based
    views) stay async."""
    auth = as_authenticator(auth, "require_auth")

    def decorate(view: V) -> V:
        if iscoroutinefunction(view):

            @functools.wraps(view)
            async def async_wrapper(request: HttpRequest, *args: Any, **kwargs: Any) -> Any:
                outcome = await auth.check_async(_values(request), _info(request))
                if isinstance(outcome, AuthFailure):
                    return _refuse(request, outcome)
                # The CSRF check may read the session (CSRF_USE_SESSIONS): off the event loop.
                refusal = await sync_to_async(_decorated_csrf)(request)
                if refusal is not None:
                    return refusal
                setattr(request, ATTRIBUTE, outcome)
                return await view(request, *args, **kwargs)

            wrapper: Any = async_wrapper
        else:

            @functools.wraps(view)
            def sync_wrapper(request: HttpRequest, *args: Any, **kwargs: Any) -> Any:
                outcome = auth.check(_values(request), _info(request))
                if isinstance(outcome, AuthFailure):
                    return _refuse(request, outcome)
                refusal = _decorated_csrf(request)
                if refusal is not None:
                    return refusal
                setattr(request, ATTRIBUTE, outcome)
                return view(request, *args, **kwargs)

            wrapper = sync_wrapper
        wrapper.csrf_exempt = True
        return cast(V, wrapper)

    return decorate


def _configured() -> tuple[Authenticator[Any], PathGate]:
    config = getattr(settings, "LATTICEGATE", None)
    if not isinstance(config, dict) or "AUTHENTICATOR" not in config:
        raise configuration_error(
            'latticegate.django.AuthMiddleware needs settings.LATTICEGATE = {"AUTHENTICATOR": '
            '"yourapp.auth.authenticator", "PATHS": ["/api/"]}, the dotted path of an Authenticator made '
            "with latticegate.create_authenticator(...)"
        )
    unknown = set(config) - {"AUTHENTICATOR", "PATHS", "AMBIENT_COOKIES"}
    if unknown:
        raise configuration_error(
            f"settings.LATTICEGATE has no option {sorted(unknown)[0]!r}; it takes AUTHENTICATOR, PATHS and "
            "AMBIENT_COOKIES. The other options belong to create_authenticator"
        )
    _ambient_cookies()  # checked at start-up
    auth = config["AUTHENTICATOR"]
    if isinstance(auth, str):
        auth = import_string(auth)
    if not isinstance(auth, Authenticator):
        raise configuration_error(
            'settings.LATTICEGATE["AUTHENTICATOR"] must be an Authenticator (or its dotted path) made with '
            "latticegate.create_authenticator(...)"
        )
    return auth, PathGate(config.get("PATHS"), 'settings.LATTICEGATE["PATHS"]')


class AuthMiddleware:
    """Refuses every request under ``settings.LATTICEGATE["PATHS"]`` that does
    not carry a valid token, before Django resolves its URL; a request whose
    token it verified and that carries no ambient cookie (the session
    cookie, by default) is exempt from Django's CSRF check (see the module).
    Sync and async."""

    sync_capable = True
    async_capable = True

    def __init__(self, get_response: Callable[[HttpRequest], Any]) -> None:
        self.get_response = get_response
        self.auth, self._gate = _configured()
        self.paths = self._gate.prefixes
        self.is_async = iscoroutinefunction(get_response)
        if self.is_async:
            markcoroutinefunction(self)

    def _protected(self, request: HttpRequest) -> bool:
        return self._gate.covers(request.path_info)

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
