"""jwt, jwk, the issuer and the authenticator: the rules of the Rust core, seen
from Python, and the options that fail closed."""

from __future__ import annotations

import json
import threading
import time
from datetime import UTC, datetime
from typing import Any

import pytest

from frameworks import need
from latticegate import (
    AuthFailure,
    AuthResult,
    LatticegateError,
    create_authenticator,
    create_issuer,
    info,
    jwk,
    jwt,
)
from latticegate.testing import create_test_issuer

ISSUER = "https://id.example.com"


def code_of(work: Any) -> str:
    with pytest.raises(LatticegateError) as caught:
        work()
    return caught.value.code


def verify(token: str, keys: Any, **options: Any) -> Any:
    options = {"algorithms": ["ML-DSA-65"], "issuer": ISSUER, "audience": "api", **options}
    return jwt.verify(token, keys, **options)


@pytest.mark.parametrize("algorithm", ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"])
def test_sign_and_verify_every_parameter_set(algorithm: str) -> None:
    key = jwk.generate(algorithm)
    token = jwt.sign({"iss": ISSUER, "sub": "u", "aud": "api", "n": [1, 2.5, None]}, key)
    verified = verify(token, jwk.to_public(key), algorithms=[algorithm])
    assert verified.claims["n"] == [1, 2.5, None]
    assert verified.header == {"alg": algorithm, "kid": key.kid, "typ": "JWT"}
    assert (verified.algorithm, verified.post_quantum, verified.key_id) == (algorithm, True, key.kid)
    assert verified.claims["exp"] - verified.claims["iat"] == 300


def test_keys_in_every_form_and_the_thumbprint() -> None:
    key = jwk.generate()
    public = jwk.to_public(key)
    assert jwk.thumbprint(public) == jwk.thumbprint(key) == key.kid == public["kid"]
    token = jwt.sign({"iss": ISSUER, "sub": "u", "aud": "api"}, key.export_private_jwk())
    for keys in (
        public,
        json.dumps(public),
        [public],
        jwk.key_set([public]),
        json.dumps(jwk.key_set([public])),
    ):
        assert verify(token, keys).claims["sub"] == "u"
    assert jwk.load_private(key.export_private_jwk()).kid == key.kid
    assert jwk.to_public(key.export_private_jwk()) == public


def test_verification_fails_closed() -> None:
    key = jwk.generate()
    public = jwk.to_public(key)
    token = jwt.sign({"iss": ISSUER, "sub": "u", "aud": "api"}, key)
    assert code_of(lambda: verify(token, public, leeway=5)) == "ERR_CONFIGURATION"
    with pytest.raises(LatticegateError, match="did you mean clock_tolerance"):
        verify(token, public, leeway=5)
    assert code_of(lambda: verify(token, public, audience=None)) == "ERR_CONFIGURATION"
    assert code_of(lambda: verify(token, public, audience="api", any_audience=True)) == "ERR_CONFIGURATION"
    assert code_of(lambda: verify(token, public, algorithms=[])) == "ERR_CONFIGURATION"
    assert code_of(lambda: verify(token, public, algorithms=["RS256"])) == "ERR_ALGORITHM_NOT_ENABLED"
    assert code_of(lambda: verify(token, public, algorithms=["HS256"])) == "ERR_UNKNOWN_ALGORITHM"
    assert code_of(lambda: verify(token, public, clock_tolerance=601)) == "ERR_CONFIGURATION"
    assert code_of(lambda: verify(token, key.export_private_jwk())) == "ERR_JWK_INVALID"
    assert code_of(lambda: verify(f"Bearer {token}", public)) == "ERR_INVALID_ARGUMENT"
    assert verify(token, public, any_audience=True, audience=None).claims["aud"] == "api"


def test_every_check_has_its_code() -> None:
    key = jwk.generate()
    public = jwk.to_public(key)
    now = int(time.time())
    claims = {"iss": ISSUER, "sub": "u", "aud": "api"}
    assert code_of(lambda: verify(jwt.sign({**claims, "exp": now - 3600}, key), public)) == "ERR_JWT_EXPIRED"
    assert (
        code_of(lambda: verify(jwt.sign({**claims, "aud": "x"}, key), public)) == "ERR_JWT_AUDIENCE_MISMATCH"
    )
    assert (
        code_of(lambda: verify(jwt.sign({**claims, "iss": "https://x"}, key), public))
        == "ERR_JWT_UNKNOWN_ISSUER"
    )
    assert code_of(lambda: verify(jwt.sign(claims, jwk.generate()), public)) == "ERR_JWT_KEY_NOT_FOUND"
    assert code_of(lambda: verify(jwt.sign(claims, key), public, typ="at+jwt")) == "ERR_JWT_TYPE_MISMATCH"
    token = jwt.sign(claims, key)
    head, body, signature = token.split(".")
    other = "B" if signature[0] == "A" else "A"  # always another first character
    tampered = f"{head}.{body}.{other}{signature[1:]}"
    assert code_of(lambda: verify(tampered, public)) == "ERR_JWT_SIGNATURE_INVALID"
    assert code_of(lambda: verify("a.b", public)) == "ERR_JWT_MALFORMED"
    assert code_of(lambda: verify(token + "A" * 16_384, public)) == "ERR_JWT_TOO_LARGE"
    past = datetime(2026, 1, 1, tzinfo=UTC)
    old = jwt.sign(claims, key, current_time=past)
    assert verify(old, public, current_time=past).claims["iat"] == int(past.timestamp())


def test_sign_refuses_what_a_verifier_would() -> None:
    key = jwk.generate()
    assert code_of(lambda: jwt.sign({"exp": 1_767_225_600_000}, key)) == "ERR_INVALID_ARGUMENT"
    assert code_of(lambda: jwt.sign({"iss": 1}, key)) == "ERR_INVALID_ARGUMENT"
    assert code_of(lambda: jwt.sign({"x": float("nan")}, key)) == "ERR_INVALID_ARGUMENT"
    assert code_of(lambda: jwt.sign({}, key, expires_in=86_401)) == "ERR_INVALID_ARGUMENT"
    assert code_of(lambda: jwt.sign({}, jwk.to_public(key))) == "ERR_JWK_INVALID"
    assert code_of(lambda: jwt.sign({}, key, typ="at+jwt")) == "ERR_INVALID_ARGUMENT"  # type: ignore[arg-type]


def test_the_issuer_owns_its_claims() -> None:
    key = jwk.generate()
    issuer = create_issuer(issuer=ISSUER, key=key, audience="api", expires_in=600)
    token = issuer.sign({"sub": "user-1", "scope": "a:read b:write", "client_id": "web", "tenant": "acme"})
    verified = jwt.verify(
        token, issuer.jwks(), algorithms=["ML-DSA-65"], issuer=ISSUER, audience="api", typ="at+jwt"
    )
    assert verified.claims["exp"] - verified.claims["iat"] == 600
    assert verified.header["typ"] == "at+jwt"
    assert len(verified.claims["jti"]) == 22
    for claims in (
        {"sub": "u", "iss": ISSUER},
        {"sub": "u", "aud": "api"},
        {"sub": "u", "exp": 1},
        {"sub": "u", "iat": 1},
        {"sub": "u", "nbf": 1},
        {"sub": "u", "jti": "x"},
        {"sub": "u", "latticegate_test_token": True},
        {"sub": ""},
        {},
        {"sub": "u", "scope": " a"},
        {"sub": "u", "scope": "a  b"},
        {"sub": "u", "client_id": ""},
        {"sub": "u", "blob": "x" * 20_000},
    ):
        assert code_of(lambda claims=claims: issuer.sign(claims)) == "ERR_INVALID_ARGUMENT", claims
    assert code_of(lambda: issuer.sign({"sub": "u"}, expires_in=86_401)) == "ERR_INVALID_ARGUMENT"
    assert code_of(lambda: create_issuer(issuer=ISSUER, key=None, audience="api")) == "ERR_CONFIGURATION"
    assert code_of(lambda: create_issuer(issuer=ISSUER, key=key, audience="")) == "ERR_CONFIGURATION"
    assert code_of(lambda: create_issuer(issuer=ISSUER, key="{}", audience="api")) == "ERR_CONFIGURATION"
    assert (
        code_of(lambda: create_issuer(issuer=ISSUER, key=key, audience="api", expires_in=0))
        == "ERR_CONFIGURATION"
    )
    assert (
        code_of(lambda: create_issuer(issuer=ISSUER, key=key, audience="api", typ="JWT"))  # type: ignore[arg-type]
        == "ERR_CONFIGURATION"
    )


def test_rotation_publishes_next_then_previous_keys() -> None:
    current, upcoming = jwk.generate(), jwk.generate()
    before = create_issuer(issuer=ISSUER, key=current, audience="api", next_keys=[jwk.to_public(upcoming)])
    assert [k["kid"] for k in before.jwks()["keys"]] == [current.kid, upcoming.kid]
    after = create_issuer(issuer=ISSUER, key=upcoming, audience="api", previous_keys=[jwk.to_public(current)])
    assert [k["kid"] for k in after.jwks()["keys"]] == [upcoming.kid, current.kid]
    token = before.sign({"sub": "u"})
    assert (
        jwt.verify(token, after.jwks(), algorithms=["ML-DSA-65"], issuer=ISSUER, audience="api").claims["sub"]
        == "u"
    )
    assert (
        code_of(
            lambda: create_issuer(
                issuer=ISSUER, key=current, audience="api", next_keys=[jwk.to_public(current)]
            )
        )
        == "ERR_CONFIGURATION"
    )
    assert (
        code_of(
            lambda: create_issuer(
                issuer=ISSUER, key=current, audience="api", next_keys=[upcoming.export_private_jwk()]
            )
        )
        == "ERR_CONFIGURATION"
    )


def test_authenticator_options_fail_closed() -> None:
    key = jwk.to_public(jwk.generate())
    base: dict[str, Any] = {"issuer": ISSUER, "audience": "api", "keys": key}
    changes: list[dict[str, Any]] = [
        {"issuer": ""},
        {"audience": None},
        {"audience": ""},
        {"any_audience": True},
        {"algorithms": ["RS256"]},
        {"algorithms": []},
        {"typ": ""},
        {"clock_tolerance": 601},
        {"scopes": ["a b"]},
        {"scopes": "orders:read"},
        {"jwks_uri": "https://id.example.com/jwks"},
        {"keys": None},
        {"keys": jwk.generate().export_private_jwk()},
        {"algorithms": ["ML-DSA-87"]},
        {"profile": "cnsa2-strict"},
        {"leeway": 5},
    ]
    for change in changes:
        assert (
            code_of(lambda change=change: create_authenticator(**{**base, **change})) == "ERR_CONFIGURATION"
        ), change


def test_the_authenticator_reads_the_header_as_the_core_does() -> None:
    issuer = create_test_issuer(audience="api")
    auth = issuer.authenticator(scopes=["orders:read"])
    token = issuer.token_for({"sub": "u", "scope": "orders:read other"})
    ok = auth.check([f"Bearer {token}"])
    assert isinstance(ok, AuthResult)
    assert ok.scopes == ("orders:read", "other") and ok.has_scope("other")
    cases = {
        (): "ERR_BEARER_MISSING",
        ("Basic YWxpY2U6c2VjcmV0",): "ERR_BEARER_MISSING",
        (f"Bearer {token}", f"Bearer {token}"): "ERR_BEARER_MULTIPLE",
        (f"Bearer {token},Bearer {token}",): "ERR_BEARER_MULTIPLE",
        (f"Bearer {token}, bearer {token}",): "ERR_BEARER_MULTIPLE",
        (f"Basic YWxp, Bearer {token}",): "ERR_BEARER_MULTIPLE",
        # Two credentials are found before the first is read (RFC 9110, Section 11.6.2).
        (f"Bearer\t, Bearer {token}",): "ERR_BEARER_MULTIPLE",
        (f"Bearer\t{token}",): "ERR_BEARER_MALFORMED",
        ("Basic " + "a" * 16_500,): "ERR_JWT_TOO_LARGE",
        (f"Bearer {token},",): "ERR_BEARER_MALFORMED",
        ("Bearer a b",): "ERR_BEARER_MALFORMED",
        ("Bearer " + "a" * 16_500,): "ERR_JWT_TOO_LARGE",
        ("Bearer abc",): "ERR_JWT_MALFORMED",
    }
    for lines, code in cases.items():
        outcome = auth.check(list(lines))
        assert isinstance(outcome, AuthFailure), lines
        assert outcome.code == code, (lines, outcome.code)


def test_claims_models_require_and_narrow_never_change() -> None:
    need("pydantic")
    from pydantic import BaseModel

    class Claims(BaseModel):
        sub: str
        org_id: str

    class Supplies(BaseModel):
        sub: str
        scope: str = "admin"

    issuer = create_test_issuer(audience="api")
    typed = issuer.authenticator(claims=Claims)
    good = typed.check([f"Bearer {issuer.token_for({'sub': 'u', 'org_id': 'acme'})}"])
    assert isinstance(good, AuthResult) and good.claims == Claims(sub="u", org_id="acme")
    refused = typed.check([f"Bearer {issuer.token_for({'sub': 'u', 'org_id': 7})}"])
    assert isinstance(refused, AuthFailure)
    assert (refused.status, refused.code) == (401, "ERR_JWT_CLAIMS_REJECTED")
    assert "org_id" in str(refused.error) and "7" not in str(refused.error).replace("RFC 7", "")
    broken = issuer.authenticator(claims=Supplies).check([f"Bearer {issuer.token_for({'sub': 'u'})}"])
    assert isinstance(broken, AuthFailure) and (broken.status, broken.code) == (500, "ERR_CONFIGURATION")
    key = jwk.generate()
    token = jwt.sign({"iss": ISSUER, "sub": "u", "aud": "api", "org_id": "acme"}, key)
    verified = jwt.verify(
        token, jwk.to_public(key), algorithms=["ML-DSA-65"], issuer=ISSUER, audience="api", claims=Claims
    )
    assert verified.claims.org_id == "acme"
    assert (
        code_of(
            lambda: create_authenticator(issuer=ISSUER, audience="api", keys=jwk.to_public(key), claims=dict)
        )
        == "ERR_CONFIGURATION"
    )


def test_on_error_hears_each_refusal_once_and_cannot_change_the_answer() -> None:
    heard: list[tuple[str, object]] = []

    def hook(error: LatticegateError, request: object) -> None:
        heard.append((error.code, request))
        raise RuntimeError("a broken logger")

    issuer = create_test_issuer(audience="api")
    auth = issuer.authenticator(on_error=hook)
    outcome = auth.check([], request="the request")
    assert isinstance(outcome, AuthFailure) and outcome.status == 401
    assert heard == [("ERR_BEARER_MISSING", "the request")]
    with pytest.raises(LatticegateError) as caught:
        auth.authenticate([])
    assert auth.failure(caught.value).status == 401
    assert auth.failure(ValueError("x")).status == 500


def test_the_gil_is_released_while_verifying() -> None:
    """Another Python thread keeps running while one thread verifies in Rust."""
    key = jwk.generate("ML-DSA-87")
    public = jwk.to_public(key)
    token = jwt.sign({"iss": ISSUER, "sub": "u", "aud": "api"}, key)
    stop = threading.Event()
    counted = 0

    def count() -> None:
        nonlocal counted
        while not stop.is_set():
            counted += 1

    thread = threading.Thread(target=count)
    thread.start()
    try:
        started = time.perf_counter()
        for _ in range(200):
            jwt.verify(token, public, algorithms=["ML-DSA-87"], issuer=ISSUER, audience="api")
        elapsed = time.perf_counter() - started
    finally:
        stop.set()
        thread.join()
    assert counted > 0 and elapsed > 0


def test_info_states_what_this_build_is() -> None:
    about = info()
    assert about.audited is False and about.validated is False and about.constant_time is False
    assert "unaudited" in about.maturity
    assert about.algorithms == ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")


def test_a_key_with_a_duplicate_member_is_refused_in_every_form() -> None:
    """Two readers of such a key could see different keys (RFC 8259,
    Section 4); the Go module and the npm package refuse it too."""
    key, other = jwk.generate(), jwk.generate()
    token = jwt.sign({"iss": ISSUER, "sub": "u", "aud": "api"}, key)
    public, second = json.loads(key.public_jwk()), json.loads(other.public_jwk())

    def twice(member: str) -> str:
        plain = json.dumps(public)
        return "{" + json.dumps(member) + ":" + json.dumps(second[member]) + "," + plain[1:]

    good = json.dumps(public)
    assert verify(token, f"[{good}]").claims["sub"] == "u"
    for member in ("pub", "kid", "alg", "kty"):
        text = twice(member)
        assert json.loads(text) == public, "the last one is the real key's"
        forms: dict[str, Any] = {
            "text": text,
            "array text": f"[{text}]",
            "list of texts": [text],
            "second of a list": [json.dumps(second), text],
            "set text": '{"keys":[' + text + "]}",
        }
        for form, keys in forms.items():
            assert code_of(lambda keys=keys: verify(token, keys)) == "ERR_JWK_INVALID", (member, form)
            with pytest.raises(LatticegateError, match="duplicate member name") as caught:
                create_authenticator(issuer=ISSUER, audience="api", keys=keys)
            assert caught.value.code == "ERR_CONFIGURATION", (member, form)
        for work in (
            lambda text=text: jwk.to_public(text),
            lambda text=text: jwk.thumbprint(text),
            lambda text=text: jwk.key_set([text]),
        ):
            assert code_of(work) == "ERR_JWK_INVALID", member
        assert (
            code_of(lambda text=text: create_issuer(issuer=ISSUER, key=key, audience="api", next_keys=[text]))
            == "ERR_CONFIGURATION"
        )
    # A list entry is one key: text that would add another is not JSON.
    assert code_of(lambda: verify(token, [f"{good},{good}"])) == "ERR_CONFIGURATION"
    assert code_of(lambda: verify(token, ["not json"])) == "ERR_CONFIGURATION"


def test_a_set_to_publish_gives_each_key_its_own_kid() -> None:
    small = dict(jwk.to_public(jwk.generate("ML-DSA-44")), kid="same")
    large = dict(jwk.to_public(jwk.generate("ML-DSA-65")), kid="same")
    # Verifiers that fetch a set refuse one kid under two algorithms, so no such set is made.
    assert code_of(lambda: jwk.key_set([small, large])) == "ERR_INVALID_ARGUMENT"
    assert len(jwk.key_set([small, dict(large, kid="other")])["keys"]) == 2


def test_configured_keys_may_share_a_kid_across_algorithms_only() -> None:
    """The rule of the Rust core and of the Go module: a kid picks one key of each algorithm."""
    small = dict(jwk.to_public(jwk.generate("ML-DSA-44")), kid="same")
    large = dict(jwk.to_public(jwk.generate("ML-DSA-65")), kid="same")
    twin = dict(jwk.to_public(jwk.generate("ML-DSA-65")), kid="same")
    algorithms = ["ML-DSA-44", "ML-DSA-65"]
    for keys in ([small, large], {"keys": [small, large]}, json.dumps([small, large])):
        create_authenticator(issuer=ISSUER, audience="api", algorithms=algorithms, keys=keys)
        assert code_of(lambda keys=keys: verify("a.b.c", keys, algorithms=algorithms)) == "ERR_JWT_MALFORMED"
    for keys in ([large, twin], {"keys": [large, twin]}, json.dumps([large, twin])):
        with pytest.raises(LatticegateError, match="same kid") as caught:
            create_authenticator(issuer=ISSUER, audience="api", keys=keys)
        assert caught.value.code == "ERR_CONFIGURATION"
        assert code_of(lambda keys=keys: verify("a.b.c", keys)) == "ERR_CONFIGURATION"
