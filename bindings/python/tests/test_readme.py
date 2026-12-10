"""The README's examples, run: every ```python block (not the ``no-run``
ones) is executed in order in one namespace, and the applications they make
are then served by real servers and sent real requests. The issuer's JWK Set
URL of the examples is served by a stand-in for the HTTP client, from the
key the issuer example reads from its environment."""

import json
import re
from pathlib import Path
from typing import Any

import pytest

import latticegate.jwks
from adapter_kit import send
from frameworks import need
from latticegate import AuthFailure, AuthResult, jwk
from servers import django_server, uvicorn_server, werkzeug_server

README = Path(__file__).resolve().parents[1] / "README.md"
JWKS_URI = "https://id.example.com/.well-known/jwks.json"


def blocks() -> list[str]:
    text = README.read_text(encoding="utf-8")
    return re.findall(r"^```python\n(.*?)^```", text, flags=re.MULTILINE | re.DOTALL)


def test_every_python_block_is_found() -> None:
    assert len(blocks()) == 9


@pytest.fixture
def readme(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    need("fastapi")
    need("django")
    need("flask")
    need("pydantic")
    key = jwk.generate()
    monkeypatch.setenv("ISSUER_PRIVATE_JWK", key.export_private_jwk())
    document = json.dumps(jwk.key_set([jwk.to_public(key)])).encode()

    def direct_get(
        self: Any, parts: Any, deadline: float, exchange: Any
    ) -> tuple[int, dict[str, str], bytes]:
        assert parts.geturl() == JWKS_URI
        return 200, {"content-type": "application/json"}, document

    # The README's issuer is not on the network: its JWK Set comes from here.
    monkeypatch.setattr(latticegate.jwks.RemoteJwkSet, "_direct_get", direct_get)
    namespace: dict[str, Any] = {"__name__": "readme"}
    captured: dict[str, Any] = {}
    for source in blocks():
        exec(compile(source, str(README), "exec"), namespace)
        if "latticegate.flask" in source:
            captured["flask"] = namespace["app"]
        elif "latticegate.django" in source:
            captured["django_view"] = namespace["orders"]
        elif "from latticegate.fastapi import AuthMiddleware" in source:
            captured["fastapi_middleware"] = namespace["api"]
        elif "from latticegate.fastapi import exception_handlers, require_auth\n\napp" in source:
            captured["fastapi"] = namespace["app"]
    namespace["captured"] = captured
    return namespace


def bearer(token: str) -> list[tuple[str, str]]:
    return [("authorization", f"Bearer {token}")]


def test_readme_examples(readme: dict[str, Any]) -> None:
    token = readme["issuer"].sign({"sub": "user-123", "scope": "orders:read"})
    unscoped = readme["issuer"].sign({"sub": "user-123"})
    captured = readme["captured"]
    refused_body = {"error": "unauthorized", "message": "Authentication required."}

    with uvicorn_server(captured["fastapi"]) as port:
        ok = send(port, "GET", "/api/orders", bearer(token), None)
        assert (ok.status, json.loads(ok.body)) == (200, {"user": "user-123"})
        missing = send(port, "GET", "/api/orders", [], None)
        assert (missing.status, missing.headers["www-authenticate"], json.loads(missing.body)) == (
            401,
            "Bearer",
            refused_body,
        )
        assert send(port, "GET", "/api/orders", bearer(unscoped), None).status == 403

    with uvicorn_server(captured["fastapi_middleware"]) as port:
        headers = [*bearer(token), ("content-type", "application/json")]
        ok = send(port, "POST", "/orders", headers, '{"item": 1}')
        assert (ok.status, json.loads(ok.body)) == (200, {"user": "user-123", "order": {"item": 1}})
        broken = send(port, "POST", "/orders", [("content-type", "application/json")], '{"item": ')
        assert (broken.status, json.loads(broken.body)) == (401, refused_body)

    from django.test.utils import override_settings
    from django.urls import path

    class Urls:
        urlpatterns = [path("api/orders", captured["django_view"])]

    with override_settings(ROOT_URLCONF=Urls, MIDDLEWARE=[]), django_server() as port:
        ok = send(port, "GET", "/api/orders", bearer(token), None)
        assert (ok.status, json.loads(ok.body)) == (200, {"user": "user-123"})
        assert send(port, "GET", "/api/orders", [], None).status == 401

    with werkzeug_server(captured["flask"]) as port:
        ok = send(port, "GET", "/api/orders", bearer(token), None)
        assert (ok.status, json.loads(ok.body)) == (200, {"user": "user-123"})
        assert json.loads(send(port, "GET", "/api/orders", [], None).body) == refused_body

    typed = readme["typed_auth"]
    refused = typed.check([f"Bearer {token}"])
    assert isinstance(refused, AuthFailure)
    assert (refused.status, refused.code) == (401, "ERR_JWT_CLAIMS_REJECTED")
    with_org = readme["issuer"].sign({"sub": "user-123", "org_id": "acme"})
    accepted = typed.check([f"Bearer {with_org}"])
    assert isinstance(accepted, AuthResult)
    assert accepted.claims == readme["OrderClaims"](sub="user-123", org_id="acme")

    readme["test_orders"]()
