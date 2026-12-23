"""No key material leaves through repr, str, pickling, copying, or an error
message: a key's seed (its priv text, known to the test) is planted in
objects and in the inputs of failing calls, and no 12-character window of it
may appear in what comes out."""

from __future__ import annotations

import copy
import json
import pickle
from typing import Any

import pytest

from latticegate import LatticegateError, create_authenticator, create_issuer, jwk, jwt
from latticegate.testing import create_test_issuer

ISSUER = "https://id.example.com"


def windows(secret: str) -> list[str]:
    return [secret[i : i + 12] for i in range(0, len(secret) - 11, 6)]


def assert_hidden(text: str, secret: str) -> None:
    for part in windows(secret):
        assert part not in text, f"{part!r} of the secret appears in {text[:120]!r}"


@pytest.fixture
def secret_key() -> tuple[jwk.PrivateJwk, str]:
    key = jwk.generate()
    return key, json.loads(key.export_private_jwk())["priv"]


def test_a_private_key_never_shows_its_seed(secret_key: tuple[jwk.PrivateJwk, str]) -> None:
    key, secret = secret_key
    for text in (repr(key), str(key), f"{key}", f"{key!r}", repr([key]), repr({"k": key})):
        assert_hidden(text, secret)
    for attempt in (pickle.dumps, copy.copy, copy.deepcopy, lambda k: pickle.dumps(k, protocol=0)):
        with pytest.raises(LatticegateError) as caught:
            attempt(key)
        assert caught.value.code == "ERR_INVALID_ARGUMENT"
        assert_hidden(str(caught.value), secret)
    assert not hasattr(key, "__dict__")
    assert "priv" not in key.public_jwk()


def test_issuers_never_show_their_key(secret_key: tuple[jwk.PrivateJwk, str]) -> None:
    key, secret = secret_key
    issuer = create_issuer(issuer=ISSUER, key=key.export_private_jwk(), audience="api")
    test_issuer = create_test_issuer(audience="api")
    for holder in (issuer, issuer._core, test_issuer, test_issuer._base):
        assert_hidden(repr(holder), secret)
        assert_hidden(str(holder), secret)
        with pytest.raises(LatticegateError):
            pickle.dumps(holder)
    for attempt in (copy.copy, copy.deepcopy):
        with pytest.raises(LatticegateError):
            attempt(issuer)
    assert_hidden(json.dumps(issuer.jwks()), secret)


def test_error_messages_never_repeat_key_material(secret_key: tuple[jwk.PrivateJwk, str]) -> None:
    key, secret = secret_key
    private = json.loads(key.export_private_jwk())
    attempts: list[Any] = [
        lambda: jwk.load_private(dict(private, pub=private["pub"][:-4] + "AAAA")),  # pub not of the seed
        lambda: jwk.load_private(dict(private, alg="ML-DSA-87")),
        lambda: jwk.load_private(dict(private, priv=secret + "A")),
        lambda: jwk.load_private(dict(private, kty="EC")),
        lambda: jwk.load_private(json.dumps(private)[:-2]),
        lambda: jwk.to_public(dict(private, crv="x", priv=secret[:-1])),
        lambda: jwt.verify("a.b.c", private, algorithms=["ML-DSA-65"], issuer=ISSUER, audience="api"),
        lambda: create_authenticator(issuer=ISSUER, audience="api", keys=private),
        lambda: create_authenticator(issuer=ISSUER, audience="api", keys={"keys": [private]}),
        lambda: create_issuer(issuer=ISSUER, key=dict(private, priv=secret[::-1]), audience="api"),
        lambda: create_issuer(issuer=ISSUER, key=key, audience="api", next_keys=[private]),
        lambda: jwk.key_set([private]),
        lambda: jwt.sign({"x": 1}, dict(private, priv=secret[:-2])),
    ]
    for attempt in attempts:
        with pytest.raises(LatticegateError) as caught:
            attempt()
        error = caught.value
        for text in (str(error), repr(error), error.message, repr(pickle.loads(pickle.dumps(error)))):
            assert_hidden(text, secret)


def test_errors_pickle_with_their_code() -> None:
    error = LatticegateError("ERR_JWT_EXPIRED", "the token expired; get a new one", "policy")
    again = pickle.loads(pickle.dumps(error))
    assert (again.code, again.kind, again.message, again.docs) == (
        "ERR_JWT_EXPIRED",
        "policy",
        "the token expired; get a new one",
        "https://latticegate.dev/docs/reference/errors#err_jwt_expired",
    )


def assert_no_trace(error: BaseException, secret: str) -> None:
    """The secret is nowhere an error reporter looks: in the exception's
    repr, arguments and attributes, nor in those of the exceptions it was
    raised from or while handling."""
    seen: list[BaseException] = []
    todo: list[BaseException | None] = [error]
    while todo:
        one = todo.pop()
        if one is None or one in seen:
            continue
        seen.append(one)
        for shown in (repr(one), str(one), repr(one.args), repr(vars(one))):
            assert_hidden(shown, secret)
        for name in ("object", "doc"):  # UnicodeError's and JSONDecodeError's copy of the input
            assert_hidden(repr(getattr(one, name, "")), secret)
        todo += [one.__context__, one.__cause__]


def test_key_text_that_cannot_be_read_is_not_in_the_exception(secret_key: tuple[jwk.PrivateJwk, str]) -> None:
    """A lone surrogate is what ``os.environ`` makes of a byte that is not
    UTF-8; the exceptions Python itself raises for it, and for text that is
    not JSON, hold the whole text."""
    key, secret = secret_key
    text = key.export_private_jwk()
    broken = {"surrogate": text + "\udce9", "cut": text[:-2], "nested": "[" * 200_000 + text}
    verify: dict[str, Any] = {"algorithms": ["ML-DSA-65"], "issuer": ISSUER, "audience": "api"}
    create: dict[str, Any] = {"issuer": ISSUER, "audience": "api"}
    entry_points: dict[str, Any] = {
        "load_private": jwk.load_private,
        "to_public": jwk.to_public,
        "thumbprint": jwk.thumbprint,
        "key_set": lambda t: jwk.key_set([t]),
        "sign": lambda t: jwt.sign({"sub": "u"}, t),
        "create_issuer": lambda t: create_issuer(key=t, **create),
        "next_keys": lambda t: create_issuer(key=key, next_keys=[t], **create),
        "previous_keys": lambda t: create_issuer(key=key, previous_keys=[t], **create),
        "verify text": lambda t: jwt.verify("a.b.c", t, **verify),
        "verify list": lambda t: jwt.verify("a.b.c", [t], **verify),
        "authenticator text": lambda t: create_authenticator(keys=t, **create),
        "authenticator list": lambda t: create_authenticator(keys=[t], **create),
    }
    codes = {"ERR_INVALID_ARGUMENT", "ERR_CONFIGURATION", "ERR_JWK_INVALID"}
    for name, call in entry_points.items():
        for how, given in broken.items():
            with pytest.raises(LatticegateError) as caught:
                call(given)
            assert caught.value.code in codes, (name, how)
            assert_no_trace(caught.value, secret)
        # A dict that JSON cannot hold, next to the seed.
        for bad in (object(), float("nan"), "\udce9"):
            with pytest.raises(LatticegateError) as caught:
                call(dict(json.loads(text), extra=bad, kid="\udce9"))
            assert caught.value.code in codes, (name, bad)
            assert_no_trace(caught.value, secret)
