"""latticegate.testing: the test issuer, its faults, the marker that every
other verifier refuses, and the refusal to run outside a test run. And how
each server hands over two Authorization lines."""

from __future__ import annotations

import sys
from typing import Any

import pytest

from frameworks import need
from latticegate import AuthFailure, AuthResult, LatticegateError, create_authenticator, jwt
from latticegate.testing import create_test_issuer, test_run


def test_the_test_issuer_makes_the_tokens_tests_need() -> None:
    issuer = create_test_issuer(audience="orders-api")
    auth = issuer.authenticator(scopes=["orders:read"])
    valid = issuer.token_for({"sub": "u", "scope": "orders:read"})
    assert isinstance(auth.check([f"Bearer {valid}"]), AuthResult)
    expected = {
        "expired": "ERR_JWT_EXPIRED",
        "wrong_audience": "ERR_JWT_AUDIENCE_MISMATCH",
        "wrong_issuer": "ERR_JWT_UNKNOWN_ISSUER",
        "tampered": "ERR_JWT_SIGNATURE_INVALID",
        "classical": "ERR_JWT_ALGORITHM_NOT_ALLOWED",
    }
    for fault, code in expected.items():
        token = issuer.token_for({"sub": "u", "scope": "orders:read"}, **{fault: True})  # type: ignore[arg-type]
        outcome = auth.check([f"Bearer {token}"])
        assert isinstance(outcome, AuthFailure) and outcome.code == code, fault
    unscoped = auth.check([f"Bearer {issuer.token_for({'sub': 'u'})}"])
    assert isinstance(unscoped, AuthFailure) and unscoped.code == "ERR_INSUFFICIENT_SCOPE"
    with pytest.raises(LatticegateError):
        issuer.token_for({"sub": "u"}, expired=True, tampered=True)
    with pytest.raises(LatticegateError):
        issuer.token_for({"sub": "u", "latticegate_test_token": False})
    short = issuer.token_for({"sub": "u"}, expires_in=10)
    claims = jwt.verify(
        short, issuer.remote_jwk_set(), algorithms=["ML-DSA-65"], issuer=issuer.issuer, audience="orders-api"
    )
    assert claims.claims["exp"] - claims.claims["iat"] == 10


def test_a_test_token_is_refused_by_every_other_verifier() -> None:
    issuer = create_test_issuer(audience="orders-api")
    token = issuer.token_for({"sub": "u"})
    trusting = create_authenticator(issuer=issuer.issuer, audience="orders-api", keys=issuer.jwks())
    outcome = trusting.check([f"Bearer {token}"])
    assert isinstance(outcome, AuthFailure)
    assert (outcome.status, outcome.code) == (401, "ERR_JWT_TEST_TOKEN")
    with pytest.raises(LatticegateError) as caught:
        jwt.verify(
            token, issuer.jwks(), algorithms=["ML-DSA-65"], issuer=issuer.issuer, audience="orders-api"
        )
    assert caught.value.code == "ERR_JWT_TEST_TOKEN"


def test_it_refuses_to_run_outside_a_test_run(monkeypatch: pytest.MonkeyPatch) -> None:
    import latticegate.testing

    assert test_run() == "wrap_session", "pytest's session is on the main thread's stack"
    # As in a deployment: no test runner running. What a deployment can have
    # by accident does not count: pytest's variables inherited from the
    # environment, and Django's locmem outbox.
    monkeypatch.setattr(latticegate.testing, "_RUNNER_FRAMES", ())
    monkeypatch.setenv("PYTEST_VERSION", "9.2.0")
    monkeypatch.setenv("PYTEST_CURRENT_TEST", "tests/test_x.py::test_y (call)")
    mail = type(sys)("django.core.mail")
    mail.outbox = []  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "django.core.mail", mail)
    assert test_run() is None
    with pytest.raises(LatticegateError) as caught:
        create_test_issuer(audience="orders-api")
    assert caught.value.code == "ERR_CONFIGURATION"
    assert "dangerously_allow_outside_tests" in str(caught.value)
    create_test_issuer(audience="orders-api", dangerously_allow_outside_tests=True)
    # Django's test environment, set up and not torn down, counts.
    utils = type(sys)("django.test.utils")
    utils._TestState = type("_TestState", (), {"saved_data": object()})  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "django.test.utils", utils)
    assert test_run() == "Django's test environment"


def test_a_unittest_run_counts(monkeypatch: pytest.MonkeyPatch) -> None:
    import io
    import unittest

    import latticegate.testing

    # Without pytest's frame: a TestCase that runs is enough.
    monkeypatch.setattr(latticegate.testing, "_RUNNER_FRAMES", latticegate.testing._RUNNER_FRAMES[1:])
    seen: list[str | None] = []

    class Case(unittest.TestCase):
        def test_it(self) -> None:
            seen.append(test_run())

    unittest.TextTestRunner(stream=io.StringIO()).run(unittest.defaultTestLoader.loadTestsFromTestCase(Case))
    assert seen == ["run"]


def test_its_fetch_serves_only_its_jwks() -> None:
    issuer = create_test_issuer(audience="orders-api")
    assert issuer.fetch(issuer.jwks_uri, 5).status == 200
    with pytest.raises(LatticegateError):
        issuer.fetch("https://elsewhere.example/keys?token=secret", 5)


def test_how_each_server_hands_over_two_authorization_lines() -> None:
    """uvicorn (ASGI) keeps two lines apart; Werkzeug's and Django's servers
    (WSGI) join them with a comma into one value. The adapters read both as
    two credentials (tests/test_adapter_cases.py)."""
    from adapter_kit import send
    from servers import django_server, uvicorn_server, werkzeug_server

    seen: dict[str, Any] = {}
    lines = [("authorization", "Bearer one"), ("authorization", "Bearer two")]

    async def asgi(scope: Any, receive: Any, send_: Any) -> None:
        seen["uvicorn"] = [v for k, v in scope["headers"] if k == b"authorization"]
        await send_({"type": "http.response.start", "status": 204, "headers": []})
        await send_({"type": "http.response.body", "body": b""})

    def wsgi(environ: Any, start_response: Any) -> list[bytes]:
        seen["wsgi"] = environ.get("HTTP_AUTHORIZATION")
        start_response("204 No Content", [])
        return []

    with uvicorn_server(asgi) as port:
        send(port, "GET", "/", lines, None)
    assert seen["uvicorn"] == [b"Bearer one", b"Bearer two"]
    with werkzeug_server(wsgi) as port:
        send(port, "GET", "/", lines, None)
    assert seen["wsgi"] == "Bearer one,Bearer two"
    need("django")
    from django.http import HttpResponse
    from django.test.utils import override_settings
    from django.urls import path

    def view(request: Any) -> HttpResponse:
        seen["django"] = request.META.get("HTTP_AUTHORIZATION")
        return HttpResponse(status=204)

    class Urls:
        urlpatterns = [path("", view)]

    with override_settings(ROOT_URLCONF=Urls, MIDDLEWARE=[]), django_server() as port:
        send(port, "GET", "/", lines, None)
    assert seen["django"] == "Bearer one,Bearer two"
