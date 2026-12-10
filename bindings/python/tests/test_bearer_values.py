"""The reading of the Authorization header is the Rust core's, through the
binding: every set of header lines of vectors/adapter-cases/bearer-values.json
(exported from latticegate-tower's reading, the reference) gets the code and
status the file holds, and a value the file gives a token reaches the keys
(unless its token is longer than a verifier reads: refused before them)."""

from __future__ import annotations

import json
from typing import Any

from adapter_kit import cases_path
from latticegate import AuthFailure, create_authenticator, jwk

#: The number of sets of header lines in the file: another number is a stale or truncated file.
BEARER_VALUE_COUNT = 2038
#: The longest token a verifier reads by default.
MAX_TOKEN_LENGTH = 16_384

#: Next to the adapter cases, wherever they are (scripts/test-wheel.sh runs a copy of the tests).
FILE = cases_path().with_name("bearer-values.json")


def decode(value: Any) -> bytes:
    """A line or token of the file: characters U+0000 to U+00FF are its bytes;
    a list holds such strings and {"repeat", "count"} runs."""
    if isinstance(value, str):
        return value.encode("latin-1")
    return b"".join(
        part.encode("latin-1") if isinstance(part, str) else part["repeat"].encode("latin-1") * part["count"]
        for part in value
    )


def test_every_value_gets_the_reference_s_answer() -> None:
    data = json.loads(FILE.read_text(encoding="utf-8"))
    assert data["format"] == "latticegate-bearer-values/v1"
    assert data["count"] == BEARER_VALUE_COUNT == len(data["values"])
    auth = create_authenticator(
        issuer="https://id.example.com", audience="orders-api", keys=jwk.generate().public_jwk()
    )
    wrong: list[str] = []
    ran = 0
    for index, value in enumerate(data["values"]):
        lines = [decode(line) for line in value["lines"]]
        ran += 1
        refusal = auth._core.precheck(lines)
        if "token" in value:
            token = decode(value["token"])
            expected = ("ERR_JWT_TOO_LARGE", 401) if len(token) > MAX_TOKEN_LENGTH else None
            got = None if refusal is None else (refusal.code, refusal.status)
            if got != expected:
                wrong.append(f"value {index}: {got}, want {expected} (the token is read)")
            continue
        expected = (value["code"], value["status"])
        outcome = auth.check(lines)
        for got in (
            None if refusal is None else (refusal.code, refusal.status),
            (outcome.code, outcome.status) if isinstance(outcome, AuthFailure) else None,
        ):
            if got != expected:
                wrong.append(f"value {index} {lines!r:.80}: {got}, want {expected}")
    assert ran == BEARER_VALUE_COUNT
    assert not wrong, "\n".join(wrong[:10])


def test_an_over_long_token_is_refused_before_any_fetch() -> None:
    """A token no verifier reads cannot make the JWK Set cache fetch, even
    while the keys cannot be had (latticegate-tower, the npm package and Go
    answer it so too): 401 ERR_JWT_TOO_LARGE, and no fetch."""
    from latticegate import create_remote_jwk_set

    fetches: list[str] = []

    def fetch(url: str, timeout: float) -> Any:
        fetches.append(url)
        raise OSError("connection refused")

    keys = create_remote_jwk_set("https://id.example.com/.well-known/jwks.json", fetch=fetch)
    auth = create_authenticator(issuer="https://id.example.com", audience="orders-api", keys=keys)
    outcome = auth.check([b"Bearer " + b"A" * (MAX_TOKEN_LENGTH + 1)])
    assert isinstance(outcome, AuthFailure) and (outcome.code, outcome.status) == ("ERR_JWT_TOO_LARGE", 401)
    assert fetches == []
    # At the limit, the token is read, and the keys are needed.
    outcome = auth.check([b"Bearer " + b"A" * MAX_TOKEN_LENGTH])
    assert isinstance(outcome, AuthFailure) and (outcome.code, outcome.status) == (
        "ERR_JWKS_UNAVAILABLE",
        503,
    )
    assert len(fetches) == 1
