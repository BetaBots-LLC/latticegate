"""The adapter kit's 57 request cases against each framework adapter, on the
real framework behind a real server on a loopback socket: uvicorn for FastAPI
and Starlette, Django's own server for Django, Werkzeug's server for Flask.

How each server hands over two ``Authorization`` lines: uvicorn (ASGI) keeps
them apart in ``scope["headers"]``, so the core sees two values; Django's
server and Werkzeug's (WSGI) join them with a comma into one
``HTTP_AUTHORIZATION`` value, ``Bearer x,Bearer x``, which the core reads as
a second credential. Both are ``ERR_BEARER_MULTIPLE``, 400.
"""

# No `from __future__ import annotations`: FastAPI reads the routes' annotations, which name
# classes imported inside the tests.

from typing import Any

import pytest

from adapter_kit import KIT_CASES, METHODS, Fixture, load, run_all
from frameworks import need
from servers import django_server, uvicorn_server, werkzeug_server

CASES = load()


def check(fixture: Fixture, port: int, allowed: dict[str, str] | None = None) -> None:
    """Every case passes, but those in ``allowed`` (name -> the exact problem,
    documented where the test is), which must fail exactly so."""
    assert len(CASES["cases"]) == KIT_CASES, f"the kit has {KIT_CASES} cases"
    results = run_all(fixture, port)
    assert len(results) == KIT_CASES, f"ran {len(results)} cases; the kit has {KIT_CASES}"
    allowed = allowed or {}
    failures = {r.name: r.problems for r in results if r.problems and r.name not in allowed}
    assert not failures, "\n".join(f"{name}: {'; '.join(problems)}" for name, problems in failures.items())
    for name, expected in allowed.items():
        problems = next(r.problems for r in results if r.name == name)
        assert any(expected in problem for problem in problems), f"{name}: {problems}"


# -- FastAPI and Starlette (uvicorn) ------------------------------------------------


def plant_asgi(app: Any, fixture: Fixture) -> Any:
    async def planted(scope: Any, receive: Any, send: Any) -> None:
        value = fixture.plant_value()
        if value is not None and scope["type"] == "http":
            scope = {**scope, "auth": value}
        await app(scope, receive, send)

    return planted


def test_fastapi_dependency() -> None:
    need("fastapi")
    from fastapi import Depends, FastAPI
    from fastapi.responses import JSONResponse, PlainTextResponse

    from latticegate.fastapi import exception_handlers, require_auth

    fixture = Fixture(CASES)
    app = FastAPI(exception_handlers=exception_handlers)
    protected = require_auth(fixture.authenticator())

    # The recommended form: in the route's dependencies (resolved first), and
    # again as a parameter for the token (resolved once, then cached).
    @app.api_route(fixture.path, methods=METHODS, dependencies=[Depends(protected)])
    def orders(token: Any = Depends(protected)) -> Any:
        answer = fixture.saw(token)
        if answer is None:
            return PlainTextResponse("the route ran without a verified token", status_code=500)
        return JSONResponse(answer)

    with uvicorn_server(plant_asgi(app, fixture)) as port:
        check(fixture, port)


def test_fastapi_middleware() -> None:
    need("fastapi")
    from fastapi import FastAPI, Request
    from fastapi.responses import JSONResponse, PlainTextResponse

    from latticegate.fastapi import AuthMiddleware

    fixture = Fixture(CASES)
    app = FastAPI()
    app.add_middleware(AuthMiddleware, auth=fixture.authenticator())

    @app.api_route(fixture.path, methods=METHODS)
    def orders(request: Request) -> Any:
        answer = fixture.saw(request.scope.get("auth"))
        if answer is None:
            return PlainTextResponse("the route ran without a verified token", status_code=500)
        return JSONResponse(answer)

    with uvicorn_server(plant_asgi(app, fixture)) as port:
        check(fixture, port)


def test_starlette_middleware() -> None:
    need("starlette")
    from starlette.applications import Starlette
    from starlette.middleware import Middleware
    from starlette.requests import Request
    from starlette.responses import JSONResponse, PlainTextResponse, Response
    from starlette.routing import Route

    from latticegate.asgi import AuthMiddleware

    fixture = Fixture(CASES)

    async def orders(request: Request) -> Response:
        answer = fixture.saw(request.auth)
        if answer is None:
            return PlainTextResponse("the route ran without a verified token", status_code=500)
        return JSONResponse(answer)

    app = Starlette(
        routes=[Route(fixture.path, orders, methods=METHODS)],
        middleware=[Middleware(AuthMiddleware, auth=fixture.authenticator())],
    )
    with uvicorn_server(plant_asgi(app, fixture)) as port:
        check(fixture, port)


def test_fastapi_dependency_runs_after_a_declared_body_is_parsed() -> None:
    """The documented limit of a FastAPI dependency, asserted: for a route that
    declares a body, FastAPI parses it before the dependency runs, so JSON
    that does not parse is answered 422 before the token is looked at. The
    middleware refuses first (401)."""
    need("fastapi")
    from fastapi import Body, Depends, FastAPI

    from adapter_kit import send
    from latticegate.fastapi import AuthMiddleware, exception_handlers, require_auth

    fixture = Fixture(CASES)
    broken = '{"order": 1, "note": "cut off in the middle'
    headers = [("content-type", "application/json")]

    dependency = FastAPI(exception_handlers=exception_handlers)

    @dependency.post(fixture.path)
    def with_dependency(
        order: dict[str, Any] = Body(...), token: Any = Depends(require_auth(fixture.authenticator()))
    ) -> Any:
        return {"ok": True}

    with uvicorn_server(dependency) as port:
        assert send(port, "POST", fixture.path, headers, broken).status == 422

    middleware = FastAPI()
    middleware.add_middleware(AuthMiddleware, auth=fixture.authenticator())

    @middleware.post(fixture.path)
    def with_middleware(order: dict[str, Any] = Body(...)) -> Any:
        return {"ok": True}

    with uvicorn_server(middleware) as port:
        answer = send(port, "POST", fixture.path, headers, broken)
        assert answer.status == 401
        assert answer.headers["www-authenticate"] == "Bearer"


# -- Django (its own server) ----------------------------------------------------------


def django_settings(fixture: Fixture, decorated: bool) -> dict[str, Any]:
    from django.urls import path

    import django_app
    from latticegate.django import require_auth

    auth = fixture.authenticator()
    django_app.STATE.update(fixture=fixture, auth=auth)
    view = require_auth(auth)(django_app.route) if decorated else django_app.route

    class Urls:
        urlpatterns = [path(fixture.path.lstrip("/"), view), path("web/form", django_app.form)]

    middleware = ["django_app.PlantMiddleware"]
    if not decorated:
        middleware.append("latticegate.django.AuthMiddleware")
    # Django's CSRF check is on, as in a new project. A request the adapter
    # refuses never reaches it (so neither reads a body); one whose bearer
    # token it verified is exempt (the decorator's view is csrf_exempt; the
    # middleware marks the request).
    middleware += ["django.middleware.common.CommonMiddleware", "django.middleware.csrf.CsrfViewMiddleware"]
    return {
        "ROOT_URLCONF": Urls,
        "MIDDLEWARE": middleware,
        "APPEND_SLASH": False,
        "LATTICEGATE": {"AUTHENTICATOR": auth, "PATHS": ["/api/"]},
    }


@pytest.mark.parametrize("decorated", [False, True], ids=["middleware", "decorator"])
def test_django(decorated: bool) -> None:
    need("django")
    from django.test.utils import override_settings

    fixture = Fixture(CASES)
    # Every case, the POST, PUT, PATCH and DELETE with a valid token among them, behind Django's
    # CsrfViewMiddleware.
    with override_settings(**django_settings(fixture, decorated)), django_server() as port:
        check(fixture, port)


#: A session cookie of this site, which a browser sends with a cross-site request too.
SESSION = ("cookie", "sessionid=a-session-of-this-site")
#: A page of another site.
EVIL = ("origin", "https://evil.example")
#: A CSRF secret of this site's form: the cookie, and the header a page of the site sends with it.
CSRF_SECRET = "abcdefghijklmnopqrstuvwxyz012345"


@pytest.mark.parametrize("decorated", [False, True], ids=["middleware", "decorator"])
def test_django_csrf_exempts_only_a_verified_token_without_an_ambient_cookie(decorated: bool) -> None:
    """A request is exempt from Django's CSRF check only if its bearer token
    was verified and it carries no ambient credential (the session cookie):
    the token is not ambient, the cookie is, and a view may still identify
    the caller by the cookie. With the cookie, Django's check applies as if
    the adapter were not there. A request the adapter refuses is answered
    before any CSRF check; a path it does not protect keeps the check."""
    need("django")
    from django.test.utils import override_settings

    from adapter_kit import send

    fixture = Fixture(CASES)
    tokens = fixture.tokens()
    valid, expired = (f"Bearer {tokens[_token_of(name)]}" for name in ("a valid token", "an expired token"))
    with override_settings(**django_settings(fixture, decorated)), django_server() as port:
        same_origin = ("origin", f"http://127.0.0.1:{port}")
        csrf = [
            ("cookie", f"sessionid=a-session-of-this-site; csrftoken={CSRF_SECRET}"),
            ("x-csrftoken", CSRF_SECRET),
        ]
        for method in ("POST", "PUT", "PATCH", "DELETE"):

            def status(path: str, headers: list[tuple[str, str]], method: str = method) -> tuple[int, bytes]:
                answer = send(port, method, path, headers, "{}")
                return answer.status, answer.body

            # A verified token, no ambient cookie: exempt, from any origin.
            assert status(fixture.path, [("authorization", valid), EVIL]) == (200, b'{"user": "alice"}'), (
                method
            )
            # A verified token and the session cookie, no CSRF token: Django's 403, as without the adapter.
            code, body = status(fixture.path, [("authorization", valid), SESSION, EVIL])
            assert (code, b"CSRF" in body) == (403, True), (method, code, body[:80])
            # A verified token, the session cookie and this site's CSRF token, same origin: the route runs.
            assert status(fixture.path, [("authorization", valid), *csrf, same_origin])[0] == 200, method
            # No token, or an expired one: the adapter's 401, before any CSRF check.
            for headers in ([SESSION, EVIL], [("authorization", expired), SESSION, EVIL]):
                assert status(fixture.path, headers)[0] == 401, (method, headers[0][0])
            # A path the adapter does not protect: Django's check, with a valid token or without one.
            for headers in ([("authorization", valid)], [("authorization", valid), SESSION, EVIL], [SESSION]):
                code, body = status("/web/form", headers)
                assert (code, b"CSRF" in body) == (403, True), (method, headers)


def test_django_ambient_cookies_names_the_cookies_that_keep_the_csrf_check() -> None:
    """LATTICEGATE["AMBIENT_COOKIES"]: an application whose views identify the
    caller by another cookie lists it; a request with that cookie keeps
    Django's CSRF check, valid token or not."""
    need("django")
    from django.test.utils import override_settings

    from adapter_kit import send

    fixture = Fixture(CASES)
    valid = f"Bearer {fixture.tokens()[_token_of('a valid token')]}"
    configured = django_settings(fixture, decorated=False)
    configured["LATTICEGATE"] = {**configured["LATTICEGATE"], "AMBIENT_COOKIES": ["sessionid", "remember_me"]}
    with override_settings(**configured), django_server() as port:
        for cookie, expected in (("remember_me=1", 403), ("sessionid=s", 403), ("theme=dark", 200)):
            answer = send(
                port, "POST", fixture.path, [("authorization", valid), ("cookie", cookie), EVIL], "{}"
            )
            assert answer.status == expected, (cookie, answer.status)


def _token_of(case_name: str) -> str:
    """The id of the token a case of the kit sends after `Bearer `."""
    case = next(c for c in CASES["cases"] if c["name"] == case_name)
    value = case["request"]["headers"][0][1]
    return str(value[1]["token"])


# -- Flask (Werkzeug's server) ----------------------------------------------------------


@pytest.mark.parametrize("form", ["middleware", "decorator", "protect"])
def test_flask(form: str) -> None:
    need("flask")
    from flask import Blueprint, Flask, request

    from latticegate.flask import AuthMiddleware, protect, require_auth
    from latticegate.wsgi import ENVIRON_KEY

    fixture = Fixture(CASES)
    auth = fixture.authenticator()
    app = Flask(__name__)

    @app.before_request
    def plant() -> None:
        value = fixture.plant_value()
        if value is not None and form != "middleware":
            request.environ[ENVIRON_KEY] = value

    def orders() -> Any:
        answer = fixture.saw(request.environ.get(ENVIRON_KEY))
        if answer is None:
            return "the route ran without a verified token", 500
        return answer

    if form == "decorator":
        app.add_url_rule(fixture.path, view_func=require_auth(auth)(orders), methods=METHODS)
    elif form == "protect":
        api = Blueprint("api", __name__)
        protect(api, auth)
        api.add_url_rule(fixture.path, view_func=orders, methods=METHODS)
        app.register_blueprint(api)
    else:
        app.add_url_rule(fixture.path, view_func=orders, methods=METHODS)
        inner = AuthMiddleware(app.wsgi_app, auth=auth, paths=["/api/"])

        def planted(environ: Any, start_response: Any) -> Any:
            value = fixture.plant_value()
            if value is not None:
                environ[ENVIRON_KEY] = value
            return inner(environ, start_response)

        app.wsgi_app = planted  # type: ignore[method-assign]
    with werkzeug_server(app) as port:
        check(fixture, port)


def test_fastapi_dependencies_before_it_do_not_run_for_a_refused_request() -> None:
    """In the recommended form (the route's dependencies), a dependency the
    route's parameters list before require_auth does not run for an
    anonymous request: FastAPI resolves dependencies=[...] first."""
    need("fastapi")
    from fastapi import Depends, FastAPI

    from adapter_kit import send
    from latticegate.fastapi import exception_handlers, require_auth

    fixture = Fixture(CASES)
    ran: list[str] = []

    def side_effect() -> str:
        ran.append("side effect")
        return "x"

    app = FastAPI(exception_handlers=exception_handlers)
    protected = require_auth(fixture.authenticator())

    @app.get(fixture.path, dependencies=[Depends(protected)])
    def orders(first: str = Depends(side_effect), token: Any = Depends(protected)) -> Any:
        return {"user": token.claims["sub"]}

    with uvicorn_server(app) as port:
        answer = send(port, "GET", fixture.path, [], None)
    assert answer.status == 401
    assert ran == [], "nothing of the route ran for a refused request"
