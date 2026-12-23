"""The path options (``paths`` of the WSGI middleware, ``PATHS`` of
Django's): no spelling of a protected path that a server hands on and a
router understands reaches the application without a token.

The WSGI tests call the middleware with environs made by hand, as a server
would: Flask's test client normalises the path first, which hides the
problem."""

from __future__ import annotations

import io
import json
import re
import socket
import subprocess
import sys
import textwrap
import time
from pathlib import Path
from typing import Any

import pytest

from frameworks import need
from latticegate import LatticegateError
from latticegate._paths import MAX_DECODINGS, PathGate
from latticegate.testing import TestIssuer, create_test_issuer
from latticegate.wsgi import ENVIRON_KEY, AuthMiddleware

#: Spellings of /api/orders that servers hand on and some router resolves to it.
SPELLINGS = [
    "/api/orders",
    "//api/orders",
    "///api/orders",
    "api/orders",
    "/API/orders",
    "/Api/Orders",
    "/x/../api/orders",
    "/./api/orders",
    "/x/..//api/orders",
    "/api//orders",
    "/%61pi/orders",
    "/%2561pi/orders",
    "/%2Fapi/orders",
    "%2Fapi/orders",
    "/x%2F..%2Fapi/orders",
    "/x/%2e%2e/api/orders",
    "\\api\\orders",
    "/x\\..\\api/orders",
    "/api",
    "/api/",
    "//api",
]
#: Paths that have nothing to do with /api/, some of them odd.
PUBLIC = [
    "/",
    "",
    "*",
    "/health",
    "/apis",
    "/v1/api/orders",
    "/public/a%20b",
    "/caf\u00c3\u00a9",
    "/a/../b",
    "//x//y",
]


@pytest.fixture(scope="module")
def issuer() -> TestIssuer:
    return create_test_issuer(audience="api")


def environ(path: Any, token: str | None = None) -> dict[str, Any]:
    made: dict[str, Any] = {
        "REQUEST_METHOD": "GET",
        "SCRIPT_NAME": "",
        "PATH_INFO": path,
        "QUERY_STRING": "",
        "SERVER_NAME": "127.0.0.1",
        "SERVER_PORT": "80",
        "SERVER_PROTOCOL": "HTTP/1.1",
        "wsgi.version": (1, 0),
        "wsgi.url_scheme": "http",
        "wsgi.input": io.BytesIO(),
        "wsgi.errors": io.StringIO(),
        "wsgi.multithread": True,
        "wsgi.multiprocess": False,
        "wsgi.run_once": False,
        ENVIRON_KEY: "planted",
    }
    if token is not None:
        made["HTTP_AUTHORIZATION"] = f"Bearer {token}"
    return made


def call(app: Any, env: dict[str, Any]) -> tuple[int, bytes]:
    answered: list[str] = []
    body = b"".join(app(env, lambda status, headers, exc_info=None: answered.append(status)))
    return int(answered[0].split()[0]), body


class Plain:
    """A WSGI application that records what reached it."""

    def __init__(self) -> None:
        self.reached: list[Any] = []

    def __call__(self, env: dict[str, Any], start_response: Any) -> list[bytes]:
        self.reached.append((env.get("PATH_INFO"), env.get(ENVIRON_KEY)))
        start_response("200 OK", [("content-type", "text/plain")])
        return [b"reached"]


@pytest.mark.parametrize("path", SPELLINGS)
def test_no_spelling_of_a_protected_path_reaches_a_wsgi_application(issuer: TestIssuer, path: str) -> None:
    plain = Plain()
    app = AuthMiddleware(plain, auth=issuer.authenticator(), paths=["/api/"])
    status, _ = call(app, environ(path))
    assert (status, plain.reached) == (401, [])
    status, _ = call(app, environ(path, issuer.token_for({"sub": "alice"})))
    assert status == 200
    assert plain.reached[0][1].claims["sub"] == "alice"


@pytest.mark.parametrize("path", PUBLIC)
def test_public_paths_still_reach_the_application(issuer: TestIssuer, path: str) -> None:
    plain = Plain()
    app = AuthMiddleware(plain, auth=issuer.authenticator(), paths=["/api/"])
    assert call(app, environ(path)) == (200, b"reached")
    assert plain.reached == [(path, None)], "and the planted value does not"


@pytest.mark.parametrize("options", [{}, {"paths": ["/"]}, {"paths": None}, {"paths": ["/public/", "/"]}])
def test_by_default_every_request_needs_a_token_whatever_its_path(
    issuer: TestIssuer, options: dict[str, Any]
) -> None:
    plain = Plain()
    app = AuthMiddleware(plain, auth=issuer.authenticator(), **options)
    for path in [*SPELLINGS, *PUBLIC, None, b"/x"]:
        assert call(app, environ(path))[0] == 401, path
    without = environ("/")
    del without["PATH_INFO"]
    assert call(app, without)[0] == 401
    assert plain.reached == []


def test_no_spelling_reaches_a_flask_view(issuer: TestIssuer) -> None:
    need("flask")
    from flask import Flask

    ran: list[str] = []
    app = Flask(__name__)

    @app.get("/api/orders")
    def orders() -> str:
        ran.append("orders")
        return "SECRET"

    @app.get("/health")
    def health() -> str:
        return "ok"

    bare = app.wsgi_app
    # Without the middleware, these spellings do reach the view: the tests
    # below would pass on a router that knows none of them.
    for path in ("//api/orders", "///api/orders", "api/orders"):
        assert call(bare, environ(path))[0] == 200, path
    ran.clear()
    for options in ({"paths": ["/api/"]}, {"paths": ["/api"]}, {}):
        guarded = AuthMiddleware(bare, auth=issuer.authenticator(), **options)
        for path in SPELLINGS:
            status, body = call(guarded, environ(path))
            assert (status, b"SECRET" in body) == (401, False), (options, path)
        if options:
            assert call(guarded, environ("/health")) == (200, b"ok")
        else:
            for path in ("", "*", "/health"):
                assert call(guarded, environ(path))[0] == 401, path
    assert ran == []
    token = issuer.token_for({"sub": "alice"})
    guarded = AuthMiddleware(bare, auth=issuer.authenticator(), paths=["/api/"])
    assert call(guarded, environ("//api/orders", token)) == (200, b"SECRET")


@pytest.mark.parametrize("asynchronous", [False, True])
def test_no_spelling_reaches_a_django_view(issuer: TestIssuer, asynchronous: bool) -> None:
    """Django's own handlers, with its middleware chain, on hand-built
    requests. The URL patterns take a path in any spelling, as a project's
    catch-all route would."""
    need("django")
    import asyncio
    import types

    from django.http import HttpResponse
    from django.test import override_settings
    from django.urls import re_path

    ran: list[str] = []

    def view(request: Any) -> HttpResponse:
        ran.append(request.path_info)
        return HttpResponse("SECRET")

    urls = types.ModuleType("latticegate_paths_urls")
    urls.urlpatterns = [re_path(r"^(?s:.*)$", view)]  # type: ignore[attr-defined]

    def ask(path: str) -> int:
        if not asynchronous:
            from django.core.handlers.wsgi import WSGIHandler

            return call(WSGIHandler(), environ(path))[0]
        from django.core.handlers.asgi import ASGIHandler, ASGIRequest

        async def main() -> int:
            handler = ASGIHandler()
            scope = {"type": "http", "method": "GET", "path": path, "headers": [], "query_string": b""}
            request = ASGIRequest(scope, io.BytesIO())
            return int((await handler.get_response_async(request)).status_code)

        return asyncio.run(main())

    def configured(**options: Any) -> Any:
        return override_settings(
            ROOT_URLCONF=urls,
            MIDDLEWARE=["latticegate.django.AuthMiddleware"],
            LATTICEGATE={"AUTHENTICATOR": issuer.authenticator(), **options},
        )

    with configured(PATHS=["/api/"]):
        for path in SPELLINGS:
            assert ask(path) == 401, path
        assert ran == []
        assert ask("/health") == 200
        assert ran == ["/health"]
    ran.clear()
    for options in ({}, {"PATHS": ["/"]}):
        with configured(**options):
            for path in [*SPELLINGS, "", "*", "/health"]:
                assert ask(path) == 401, path
    assert ran == []


def test_django_checks_paths_at_start_up(issuer: TestIssuer) -> None:
    need("django")
    from django.test import override_settings

    from latticegate.django import AuthMiddleware as DjangoMiddleware

    for paths, words in (([], "is empty"), (["/api/*"], "patterns"), ("/api/", "list"), (["api/"], '"/"')):
        with (
            override_settings(LATTICEGATE={"AUTHENTICATOR": issuer.authenticator(), "PATHS": paths}),
            pytest.raises(LatticegateError, match=re.escape(words)) as caught,
        ):
            DjangoMiddleware(lambda request: None)
        assert caught.value.code == "ERR_CONFIGURATION"
        assert 'LATTICEGATE["PATHS"]' in str(caught.value)


@pytest.mark.parametrize(
    ("paths", "words"),
    [
        ([], "leave the option out"),
        ((), "leave the option out"),
        (iter(()), "leave the option out"),
        (["/api/*"], "write the part before it"),
        (["/ok/", "/*/x"], "write the part before it"),
        ("/api/", 'such as ["/api/"]'),
        (b"/api/", 'such as ["/api/"]'),
        (7, 'such as ["/api/"]'),
        (["api/"], 'start with "/"'),
        ([""], 'start with "/"'),
        ([7], 'start with "/"'),
    ],
)
def test_prefixes_that_protect_nothing_are_refused(issuer: TestIssuer, paths: Any, words: str) -> None:
    with pytest.raises(LatticegateError, match=re.escape(words)) as caught:
        AuthMiddleware(Plain(), auth=issuer.authenticator(), paths=paths)
    assert caught.value.code == "ERR_CONFIGURATION"


def test_a_generator_of_prefixes_is_read_once(issuer: TestIssuer) -> None:
    app = AuthMiddleware(Plain(), auth=issuer.authenticator(), paths=(p for p in ["/api/"]))  # type: ignore[arg-type]
    assert app.paths == ("/api/",)
    assert call(app, environ("/api/orders"))[0] == 401


def test_whatever_a_plain_prefix_covered_stays_covered() -> None:
    prefixes = ["/api/", "/v1", "//odd/", "/a/../b/", "/Mixed/", "/a%20b/", "/back\\slash", "/caf\u00e9/"]
    for prefix in prefixes:
        gate = PathGate([prefix], "paths")
        for rest in ("", "x", "/x", "../../..", "%2e%2e/%2e%2e", "\\..\\..", "\u00e9\ud800"):
            assert gate.covers(prefix + rest), (prefix, rest)


def test_a_prefix_outside_ascii_covers_the_path_as_wsgi_hands_it_over() -> None:
    gate = PathGate(["/caf\u00e9/"], "paths")
    assert gate.covers("/caf\u00e9/menu".encode().decode("latin-1"))
    assert gate.covers("/caf%C3%A9/menu")
    assert not gate.covers("/cafe/menu")


def test_a_path_that_does_not_settle_is_protected() -> None:
    gate = PathGate(["/api/"], "paths")
    layered = "/public/%" + "25" * MAX_DECODINGS + "41"
    assert gate.covers(layered)
    assert not gate.covers("/public/%2541")
    started = time.perf_counter()
    for hostile in (
        "/%" + "25" * 30_000,
        "/" + "a/../" * 12_000 + "\\%2e" * 5_000,
        "/" * 60_000 + "%2f" * 5_000,
    ):
        gate.covers(hostile)
    assert time.perf_counter() - started < 5, "the work a path can cause is bounded"


# -- a real server ----------------------------------------------------------------


SERVED = """
from flask import Flask
from latticegate.flask import AuthMiddleware
from latticegate.testing import create_test_issuer

issuer = create_test_issuer(audience="api", dangerously_allow_outside_tests=True)
app = Flask(__name__)

@app.get("/api/orders")
def orders():
    return "SECRET"

@app.get("/health")
def health():
    return "ok"

app.wsgi_app = AuthMiddleware(app.wsgi_app, auth=issuer.authenticator(), paths=["/api/"])
"""


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def raw_get(port: int, target: str) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=10) as conn:
        conn.sendall(f"GET {target} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())
        data = b""
        while chunk := conn.recv(65536):
            data += chunk
    return data


@pytest.mark.parametrize("server", ["gunicorn", "waitress"])
def test_no_spelling_passes_on_a_production_wsgi_server(server: str, tmp_path: Path) -> None:
    """The servers that hand a path on as it was sent: ``//api/orders``
    reached a Flask view under ``paths=["/api/"]`` in 0.2.0."""
    if server == "gunicorn" and sys.platform == "win32":
        pytest.skip("gunicorn does not run on Windows")
    need(server)
    need("flask")
    (tmp_path / "served.py").write_text(textwrap.dedent(SERVED), encoding="utf-8")
    port = free_port()
    command = {
        "gunicorn": ["-m", "gunicorn", "--bind", f"127.0.0.1:{port}", "served:app"],
        "waitress": ["-m", "waitress", f"--listen=127.0.0.1:{port}", "served:app"],
    }[server]
    process = subprocess.Popen(
        [sys.executable, *command], cwd=tmp_path, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    try:
        deadline = time.monotonic() + 30
        while True:
            try:
                health = raw_get(port, "/health")
                break
            except OSError:
                assert process.poll() is None and time.monotonic() < deadline, f"{server} did not start"
                time.sleep(0.05)
        assert health.endswith(b"ok")
        for target in ("/api/orders", "//api/orders", "///api/orders", "/%2Fapi/orders", "/x/../api/orders"):
            answer = raw_get(port, target)
            assert b"SECRET" not in answer, target
            assert answer.startswith(b"HTTP/1.1 401"), (target, answer[:60])
    finally:
        process.terminate()
        process.wait(15)


def test_no_spelling_passes_on_werkzeugs_server(issuer: TestIssuer) -> None:
    need("flask")
    from flask import Flask

    from servers import werkzeug_server

    app = Flask(__name__)
    app.add_url_rule("/api/orders", view_func=lambda: "SECRET", endpoint="orders")
    app.add_url_rule("/health", view_func=lambda: "ok", endpoint="health")
    app.wsgi_app = AuthMiddleware(app.wsgi_app, auth=issuer.authenticator(), paths=["/api/"])  # type: ignore[method-assign]
    with werkzeug_server(app) as port:
        assert raw_get(port, "/health").endswith(b"ok")
        for target in ("/api/orders", "///api/orders", "/%2Fapi/orders", "/x/../api/orders", "/API/orders"):
            answer = raw_get(port, target)
            assert b"SECRET" not in answer and b" 401 " in answer.split(b"\r\n")[0], target


def test_the_refusal_is_the_usual_one(issuer: TestIssuer) -> None:
    app = AuthMiddleware(Plain(), auth=issuer.authenticator(), paths=["/api/"])
    status, body = call(app, environ("//api/orders"))
    assert status == 401
    assert json.loads(body)
