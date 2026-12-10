"""What the review of the package asked to hold: tokens kept per request,
the probe never accepting, a panic answered as an internal error, async
class-based views staying async, strict claims models with bounded
messages, private key text out of frame locals, caller values that cannot
escape as unstable exceptions, and messages that fit their caller."""

from __future__ import annotations

import asyncio
import json
import os
from typing import Any

import pytest

import latticegate
from frameworks import need
from latticegate import (
    AuthFailure,
    AuthResult,
    LatticegateError,
    _core,
    create_issuer,
    create_remote_jwk_set,
    jwk,
    jwt,
)
from latticegate._util import core_guard
from latticegate.testing import create_test_issuer

ISSUER = "https://id.example.com"


def code_of(work: Any) -> str:
    with pytest.raises(LatticegateError) as caught:
        work()
    return caught.value.code


# -- 5: Flask keeps the token per request -------------------------------------------


def test_flask_keeps_the_token_per_request_even_in_a_pushed_app_context() -> None:
    need("flask")
    from flask import Flask

    from latticegate.flask import current_auth, require_auth

    issuer = create_test_issuer(audience="api")
    app = Flask(__name__)
    context = app.app_context()
    context.push()  # as some applications do at import: g then outlives every request
    try:

        @app.get("/protected")
        @require_auth(issuer.authenticator())
        def protected() -> Any:
            return {"user": current_auth().claims["sub"]}

        @app.get("/open")
        def open_route() -> Any:
            try:
                return {"user": current_auth().claims["sub"]}
            except LatticegateError:
                return {"user": None}

        client = app.test_client()
        token = issuer.token_for({"sub": "alice"})
        assert client.get("/protected", headers={"Authorization": f"Bearer {token}"}).json == {
            "user": "alice"
        }
        assert client.get("/open").json == {"user": None}, "the previous request's token did not carry over"
    finally:
        context.pop()


# -- 7: the probe's verdict is never an acceptance ------------------------------------


def test_the_precheck_never_returns_an_acceptance() -> None:
    issuer = create_test_issuer(audience="api")
    auth = issuer.authenticator()
    valid = issuer.token_for({"sub": "alice"}).encode()
    # A token naming the probe's stand-in key: whatever the probe makes of it,
    # the precheck returns no acceptance.
    header = b"eyJhbGciOiJNTC1EU0EtNDQiLCJraWQiOiJsYXR0aWNlZ2F0ZS1wbGFjZWhvbGRlciIsInR5cCI6ImF0K2p3dCJ9"
    stand_in = header + b"." + valid.split(b".")[1] + b"." + b"A" * 3228
    allowed = {"ERR_BEARER_MISSING", "ERR_BEARER_MULTIPLE", "ERR_BEARER_MALFORMED", "ERR_JWT_TOO_LARGE"}
    for lines in (
        [b"Bearer " + valid],
        [b"Bearer " + stand_in],
        [],
        [b"Basic x"],
        [b"Bearer a b"],
        [b"Bearer " + valid, b"Bearer " + valid],
        [b"Bearer " + b"a" * 16_500],
    ):
        result = auth._core.precheck(lines)
        assert not isinstance(result, _core.Accepted)
        assert result is None or result.code in allowed, (lines[:1], result and result.code)


# -- 8: a panic in the core -------------------------------------------------------------


def test_a_panic_in_the_core_is_an_internal_error() -> None:
    if not hasattr(_core, "_test_panic"):
        # A published wheel has no hook; CI runs this test on a test-hooks
        # build, where LATTICEGATE_REQUIRE_TEST_HOOKS=1 makes its absence fail.
        assert os.environ.get("LATTICEGATE_REQUIRE_TEST_HOOKS") != "1", "this build has no test hooks"
        pytest.skip("needs a build with the test-hooks feature: maturin develop --features test-hooks")
    with pytest.raises(LatticegateError) as caught, core_guard():
        _core._test_panic()
    assert caught.value.code == "ERR_INTERNAL"
    assert "report it" in str(caught.value)

    issuer = create_test_issuer(audience="api")
    auth = issuer.authenticator()

    class Panicking:
        def precheck(self, values: Any) -> Any:
            _core._test_panic()

        authenticate = precheck

    auth._core = Panicking()  # type: ignore[assignment]
    token = issuer.token_for({"sub": "alice"})
    for outcome in (auth.check([f"Bearer {token}"]), asyncio.run(auth.check_async([f"Bearer {token}"]))):
        assert isinstance(outcome, AuthFailure)
        assert (outcome.status, outcome.code) == (500, "ERR_INTERNAL")


# -- 14: an async class-based view stays async on the lowest Python ----------------------


def test_django_require_auth_keeps_an_async_class_based_view_async() -> None:
    need("django")
    from asgiref.sync import iscoroutinefunction
    from django.http import HttpRequest, JsonResponse
    from django.test import RequestFactory
    from django.views import View

    from latticegate.django import require_auth

    issuer = create_test_issuer(audience="api")

    class Orders(View):  # type: ignore[misc]
        async def get(self, request: HttpRequest) -> JsonResponse:
            return JsonResponse({"user": request.latticegate_auth.claims["sub"]})

    view = require_auth(issuer.authenticator())(Orders.as_view())
    assert iscoroutinefunction(view)
    token = issuer.token_for({"sub": "alice"})
    request = RequestFactory().get("/api/orders", HTTP_AUTHORIZATION=f"Bearer {token}")
    response = asyncio.run(view(request))
    assert (response.status_code, json.loads(response.content)) == (200, {"user": "alice"})
    refused = asyncio.run(view(RequestFactory().get("/api/orders")))
    assert refused.status_code == 401


# -- 15: strict claims models, bounded messages -------------------------------------------


def test_claims_models_are_strict_and_their_messages_bounded() -> None:
    need("pydantic")
    from pydantic import BaseModel, ConfigDict

    class Claims(BaseModel):
        sub: str
        admin: bool

    class Closed(BaseModel):
        model_config = ConfigDict(extra="forbid")
        sub: str

    issuer = create_test_issuer(audience="api")
    lax = issuer.authenticator(claims=Claims).check(
        [f"Bearer {issuer.token_for({'sub': 'u', 'admin': 'yes'})}"]
    )
    assert isinstance(lax, AuthFailure) and lax.code == "ERR_JWT_CLAIMS_REJECTED", '"yes" is not True'
    strict_ok = issuer.authenticator(claims=Claims).check(
        [f"Bearer {issuer.token_for({'sub': 'u', 'admin': True})}"]
    )
    assert isinstance(strict_ok, AuthResult) and strict_ok.claims.admin is True
    hostile = "x" * 500 + "\n\x00" + chr(0x202E)  # long, with control and bidirectional characters
    refused = issuer.authenticator(claims=Closed).check(
        [f"Bearer {issuer.token_for({'sub': 'u', hostile: 1})}"]
    )
    assert isinstance(refused, AuthFailure) and refused.code == "ERR_JWT_CLAIMS_REJECTED"
    message = str(refused.error)
    assert len(message) < 700
    assert message.isascii() and message.isprintable()
    assert "x" * 65 not in message


# -- 17: private key text is not left in frame locals -------------------------------------


# The package's own directory, as the interpreter names it. A test of "the
# package's frames" by a path fragment such as "/latticegate/" also matches
# this file wherever the repository is checked out under that name.
PACKAGE_DIR = os.path.join(os.path.normcase(os.path.dirname(os.path.realpath(latticegate.__file__))), "")


def in_package(filename: str) -> bool:
    return os.path.normcase(os.path.realpath(filename)).startswith(PACKAGE_DIR)


def frames_hold(error: BaseException, secret: str) -> tuple[list[str], int]:
    """Local variables of the package's frames, in the traceback and its
    context, whose repr shows part of ``secret``; and how many of the
    package's frames were looked at."""
    found = []
    looked_at = 0
    seen: BaseException | None = error
    while seen is not None:
        tb = seen.__traceback__
        while tb is not None:
            frame = tb.tb_frame
            if in_package(frame.f_code.co_filename):
                looked_at += 1
                for name, value in frame.f_locals.items():
                    text = repr(value)
                    if any(secret[i : i + 12] in text for i in range(0, len(secret) - 11, 6)):
                        found.append(f"{frame.f_code.co_name}: {name}")
            tb = tb.tb_next
        seen = seen.__context__
    return found, looked_at


def test_failed_calls_leave_no_private_key_text_in_frame_locals() -> None:
    key = jwk.generate()
    private = json.loads(key.export_private_jwk())
    secret = private["priv"]
    broken = dict(private, alg="ML-DSA-87")  # the seed of another parameter set's key: refused
    calls: list[Any] = [
        lambda: create_issuer(issuer=ISSUER, key=json.dumps(broken), audience="api"),
        lambda: create_issuer(issuer=ISSUER, key=broken, audience="api"),
        lambda: jwt.sign({"sub": "u"}, broken),
        lambda: jwt.sign({"sub": "u"}, json.dumps(broken)),
        lambda: jwk.load_private(broken),
        lambda: jwk.to_public(json.dumps(broken)),
        lambda: jwk.thumbprint(broken),
    ]
    for call in calls:
        with pytest.raises(LatticegateError) as caught:
            call()
        found, looked_at = frames_hold(caught.value, secret)
        assert found == []
        # A filter that matched no frame would pass whatever the package kept.
        assert looked_at > 0
    # The filter does not take this file for the package, whatever the
    # checkout is called, and it does see a local that holds the text.
    assert not in_package(__file__)
    assert in_package(latticegate.__file__)


# -- 18: caller values never escape as unstable exceptions --------------------------------


def test_out_of_range_and_unencodable_values_have_codes() -> None:
    key = jwk.generate()
    public = jwk.to_public(key)
    token = jwt.sign({"iss": ISSUER, "sub": "u", "aud": "api"}, key)

    def verify(**options: Any) -> Any:
        return jwt.verify(
            token, public, **{"algorithms": ["ML-DSA-65"], "issuer": ISSUER, "audience": "api", **options}
        )

    assert code_of(lambda: jwt.sign({"sub": "u"}, key, expires_in=2**70)) == "ERR_INVALID_ARGUMENT"
    assert code_of(lambda: jwt.sign({"sub": "u"}, key, current_time=2**70)) == "ERR_INVALID_ARGUMENT"
    assert code_of(lambda: jwt.sign({"sub": "u"}, key, current_time=-1)) == "ERR_INVALID_ARGUMENT"
    assert code_of(lambda: jwt.sign({"x": "\ud800"}, key)) == "ERR_INVALID_ARGUMENT"
    assert code_of(lambda: verify(clock_tolerance=2**70)) == "ERR_CONFIGURATION"
    assert code_of(lambda: verify(max_token_length=-1)) == "ERR_CONFIGURATION"
    assert code_of(lambda: verify(issuer="\ud800")) == "ERR_CONFIGURATION"
    assert code_of(lambda: verify(current_time=2**64)) == "ERR_INVALID_ARGUMENT"
    assert (
        code_of(
            lambda: jwt.verify(
                "abc\ud800.b.c", public, algorithms=["ML-DSA-65"], issuer=ISSUER, audience="api"
            )
        )
        == "ERR_JWT_MALFORMED"
    )
    assert code_of(lambda: jwk.generate("\ud800")) == "ERR_INVALID_ARGUMENT"
    assert code_of(lambda: create_remote_jwk_set("https://issuer.example:99999/jwks")) == "ERR_CONFIGURATION"
    assert code_of(lambda: create_remote_jwk_set("https://éxample.com/jwks")) == "ERR_CONFIGURATION"
    issuer = create_issuer(issuer=ISSUER, key=key, audience="api")
    assert code_of(lambda: issuer.sign({"sub": "u"}, expires_in=-5)) == "ERR_INVALID_ARGUMENT"
    assert code_of(lambda: issuer.sign({"sub": "u"}, current_time=2**80)) == "ERR_INVALID_ARGUMENT"
    test_issuer = create_test_issuer(audience="api")
    assert code_of(lambda: test_issuer.token_for({"sub": "u"}, expires_in=2**70)) == "ERR_INVALID_ARGUMENT"
    auth = test_issuer.authenticator()
    for lines in (["Bearer \ud800"], ["Bearer é"], [b"Bearer \xff"]):
        outcome = auth.check(lines)
        assert isinstance(outcome, AuthFailure) and outcome.code == "ERR_BEARER_MALFORMED", lines


# -- 19: a message names an option only where the caller has it ---------------------------


def test_the_too_large_message_fits_its_caller() -> None:
    issuer = create_test_issuer(audience="api")
    auth = issuer.authenticator()
    oversized = "a" * 16_400
    outcome = auth.check([f"Bearer {oversized}"])
    assert isinstance(outcome, AuthFailure) and outcome.code == "ERR_JWT_TOO_LARGE"
    assert "max_token_length" not in str(outcome.error)
    key = jwk.generate()
    with pytest.raises(LatticegateError) as caught:
        jwt.verify(oversized, jwk.to_public(key), algorithms=["ML-DSA-65"], issuer=ISSUER, audience="api")
    assert caught.value.code == "ERR_JWT_TOO_LARGE"
    assert "max_token_length" in str(caught.value)
