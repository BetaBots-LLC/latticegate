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
