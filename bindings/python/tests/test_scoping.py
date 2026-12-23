"""What each adapter covers and what it does not: the ASGI scope types, a
FastAPI dependency's WebSocket routes, and the limits the guides state
(dependencies and mounted applications in FastAPI, decorator order in
Flask)."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from frameworks import need
from latticegate import LatticegateError
from latticegate.asgi import AuthMiddleware
from latticegate.testing import TestIssuer, create_test_issuer


@pytest.fixture(scope="module")
def issuer() -> TestIssuer:
    return create_test_issuer(audience="api")


def drive(app: Any, scope: dict[str, Any], received: list[dict[str, Any]] | None = None) -> list[Any]:
    """The messages ``app`` sends for one connection."""
    sent: list[Any] = []
    queue = list(received or [])

    async def receive() -> Any:
        return queue.pop(0) if queue else {"type": "http.disconnect"}

    async def send(message: Any) -> None:
        sent.append(message)

    asyncio.run(app(scope, receive, send))
    return sent


def test_asgi_hands_on_only_the_scope_types_it_knows(issuer: TestIssuer) -> None:
    reached: list[Any] = []

    async def inner(scope: Any, receive: Any, send: Any) -> None:
        reached.append((scope["type"], scope.get("auth")))

    app = AuthMiddleware(inner, auth=issuer.authenticator())
    drive(app, {"type": "lifespan", "auth": "planted", "state": {}})
    assert reached == [("lifespan", None)], "start-up runs, without a planted value"
    reached.clear()
    for kind in ("webtransport", "HTTP", ""):
        scope: dict[str, Any] = {"type": kind, "auth": "planted", "headers": []}
        with pytest.raises(LatticegateError, match="outside this middleware") as caught:
            drive(app, scope)
        assert caught.value.code == "ERR_CONFIGURATION"
        assert "auth" not in scope
    for kind in ("http", "websocket"):
        scope = {"type": kind, "auth": "planted", "headers": [], "path": "/", "method": "GET"}
        drive(app, scope)
        assert "auth" not in scope
    assert reached == []


def test_a_fastapi_websocket_route_is_refused_cleanly(issuer: TestIssuer) -> None:
    need("fastapi")
    from fastapi import APIRouter, Depends, FastAPI, WebSocket

    from latticegate.fastapi import exception_handlers, require_auth

    seen: list[Any] = []
    codes: list[str] = []
    protected = require_auth(issuer.authenticator(on_error=lambda error, _: codes.append(error.code)))
    router = APIRouter(dependencies=[Depends(protected)])

    async def live(websocket: Any, token: Any = Depends(protected)) -> None:
        seen.append((token.claims["sub"], websocket.scope["auth"] is token))
        await websocket.accept()
        await websocket.close()

    # Set here: FastAPI cannot resolve the name of a local import.
    live.__annotations__["websocket"] = WebSocket
    router.add_api_websocket_route("/live", live)
    app = FastAPI(exception_handlers=exception_handlers)
    app.include_router(router)

    def connect(*headers: tuple[bytes, bytes]) -> list[str]:
        scope = {
            "type": "websocket",
            "path": "/live",
            "raw_path": b"/live",
            "root_path": "",
            "scheme": "ws",
            "query_string": b"",
            "headers": [(b"host", b"x"), *headers],
            "subprotocols": [],
            "auth": "planted",
        }
        sent = drive(app, scope, [{"type": "websocket.connect"}])
        return [f"{m['type']} {m.get('code', '')}".strip() for m in sent]

    assert connect() == ["websocket.close 1008"], "closed before the handshake: the server answers 403"
    assert connect((b"authorization", b"Bearer x")) == ["websocket.close 1008"]
    assert (seen, codes) == ([], ["ERR_BEARER_MISSING", "ERR_JWT_MALFORMED"])
    token = issuer.token_for({"sub": "alice"}).encode()
    assert connect((b"authorization", b"Bearer " + token))[0] == "websocket.accept"
    assert seen == [("alice", True)]


def test_fastapi_application_dependencies_do_not_cover_what_the_guide_says_they_do_not(
    issuer: TestIssuer,
) -> None:
    """If FastAPI changes this, the guide's warning can go."""
    need("fastapi")
    from fastapi import Depends, FastAPI

    from latticegate.fastapi import exception_handlers, require_auth

    def build(**options: Any) -> Any:
        app = FastAPI(exception_handlers=exception_handlers, **options)
        mounted = FastAPI()

        @app.get("/orders")
        def orders() -> str:
            return "orders"

        @mounted.get("/orders")
        def sub_orders() -> str:
            return "orders"

        app.mount("/sub", mounted)
        return app

    def status(app: Any, path: str) -> int:
        scope = {
            "type": "http",
            "method": "GET",
            "path": path,
            "raw_path": path.encode(),
            "root_path": "",
            "scheme": "http",
            "query_string": b"",
            "headers": [(b"host", b"x")],
            "http_version": "1.1",
        }
        return int(drive(app, scope, [{"type": "http.request", "body": b""}])[0]["status"])

    paths = ("/orders", "/sub/orders", "/docs", "/openapi.json")
    auth = issuer.authenticator()
    by_dependency = build(dependencies=[Depends(require_auth(auth))])
    assert [status(by_dependency, path) for path in paths] == [401, 200, 200, 200]
    by_middleware = build()
    by_middleware.add_middleware(AuthMiddleware, auth=auth)
    assert [status(by_middleware, path) for path in paths] == [401, 401, 401, 401]


def test_flask_decorator_order(issuer: TestIssuer) -> None:
    """The guide's right and wrong pair."""
    need("flask")
    from flask import Flask

    from latticegate.flask import require_auth

    auth = issuer.authenticator()
    app = Flask(__name__)

    @app.get("/right")
    @require_auth(auth)
    def right() -> str:
        return "orders"

    @require_auth(auth)
    @app.get("/wrong")
    def wrong() -> str:
        return "orders"

    client = app.test_client()
    assert client.get("/right").status_code == 401
    assert client.get("/wrong").status_code == 200, "Flask registered the function before it was wrapped"
