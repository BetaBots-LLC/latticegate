"""Post-quantum JSON Web Tokens: ML-DSA signatures as RFC 9964 specifies
them (``"alg": "ML-DSA-65"`` and friends).

>>> from latticegate import jwk, jwt
>>> key = jwk.generate()
>>> token = jwt.sign({"iss": "https://id.example.com", "sub": "user-123", "aud": "orders-api"}, key)
>>> verified = jwt.verify(token, jwk.to_public(key), algorithms=["ML-DSA-65"],
...                       issuer="https://id.example.com", audience="orders-api")
>>> verified.claims["sub"]
'user-123'

:func:`verify` has no unsafe default to forget: ``algorithms``, ``issuer``
and ``audience`` (or ``any_audience=True``) are required, and an option it
does not implement is an error, never ignored.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Generic, Never, TypeVar, overload

from . import _core
from ._claims import apply_model, claims_model
from ._core import PrivateJwk
from ._util import (
    accepts_test_tokens,
    core_guard,
    epoch_seconds,
    int_option,
    keys_text,
    private_text,
    reject_unknown,
    text_option,
    to_json,
)
from .errors import LatticegateError, argument_error, configuration_error
from .jwks import RemoteJwkSet

__all__ = ["VerifiedJwt", "sign", "verify", "verify_async"]

C = TypeVar("C")
M = TypeVar("M")

_SIGN_HINTS = {
    "typ": "the typ header is set with the type option",
    "algorithm": "the algorithm is the key's alg; generate the key with jwk.generate(algorithm)",
    "kid": "the kid is the key's kid",
    "issuer": "put iss in the claims",
    "audience": "put aud in the claims",
    "subject": "put sub in the claims",
    "not_before": "put nbf (seconds since 1970) in the claims",
}

_VERIFY_HINTS = {
    "subject": "jwt.verify does not check sub; compare claims['sub'] yourself, or describe it in a claims model",
    "max_token_age": "issue short-lived tokens (jwt.sign's expires_in, default 300 s) or compare claims['iat'] yourself",
    "required_claims": "exp, iss and aud are always required; for any other claim, pass a claims model: claims=MyClaims",
    "schema": "did you mean claims (a Pydantic model class of the claims)?",
    "algorithm": 'did you mean algorithms (a list, for example ["ML-DSA-65"])?',
    "iss": "did you mean issuer?",
    "aud": "did you mean audience?",
    "leeway": "did you mean clock_tolerance (seconds)?",
    "clock_skew": "did you mean clock_tolerance (seconds)?",
    "now": "did you mean current_time (a datetime or seconds since 1970)?",
    "type": "did you mean typ (the required typ header)?",
    "options": "pass the options as keyword arguments: algorithms=..., issuer=..., audience=...",
    "verify_exp": "expired tokens are always refused: the client must get a new token; clock_tolerance "
    "(seconds, default 60, at most 600) only covers small clock skew",
    "verify_signature": "the signature is always verified",
}


@dataclass(frozen=True)
class VerifiedJwt(Generic[C]):
    """What :func:`verify` returns."""

    #: The claims, after every check passed: a ``dict``, or an instance of the
    #: ``claims`` model.
    claims: C
    #: The protected header.
    header: dict[str, Any]
    #: The algorithm that verified the signature.
    algorithm: str
    #: ``True``: this package verifies post-quantum (ML-DSA) tokens only.
    post_quantum: bool
    #: The trusted issuer.
    issuer: str
    #: The ID of the key that verified the token.
    key_id: str | None


def sign(
    claims: Mapping[str, Any],
    private_key: PrivateJwk | str | Mapping[str, Any],
    *,
    expires_in: int | None = None,
    type: str | None = None,  # noqa: A002 - the npm package's option name
    current_time: datetime | int | None = None,
    **unknown: Never,
) -> str:
    """Signs ``claims`` as a JWT with hedged ML-DSA. Adds ``iat`` (now) and
    ``exp`` (``iat`` plus ``expires_in``, default 300 s, at most 86,400 s)
    unless the claims set ``exp``. The header is ``{"alg","kid","typ":"JWT"}``
    (``typ`` from ``type``, for example ``"at+jwt"``). Include ``iss`` and
    ``aud``: verifiers require both. For access tokens, prefer
    :func:`latticegate.create_issuer`, which owns those claims."""
    if isinstance(private_key, PrivateJwk):
        key = private_key
    else:
        # The key text, wrapped at once: a frame that an error reporter
        # prints shows neither the argument nor the text.
        secret = private_text(private_key, "private_key")
        private_key = None  # type: ignore[assignment]
        with core_guard():
            key = PrivateJwk.load(secret.reveal())
    reject_unknown(unknown, _SIGN_HINTS, "jwt.sign", "ERR_INVALID_ARGUMENT")
    if not isinstance(claims, Mapping):
        raise argument_error("claims must be a dict, for example {'iss': ..., 'sub': ..., 'aud': ...}")
    if expires_in is not None:
        int_option(expires_in, "expires_in (seconds)", 1, 86_400)
    if type is not None:
        text_option(type, "type", "ERR_INVALID_ARGUMENT")
    now = epoch_seconds(current_time, "current_time")
    with core_guard():
        return _core.jwt_sign(key, to_json(dict(claims), "claims"), now, expires_in, type)


@dataclass(frozen=True)
class _Options:
    keys: str | None
    remote: RemoteJwkSet | None
    algorithms: list[str]
    issuer: str
    audience: list[str]
    any_audience: bool
    clock_tolerance: int | None
    max_token_length: int | None
    typ: str | None
    now: int
    accept_test_tokens: bool
    model: Any


def _options(
    token: object,
    keys: object,
    algorithms: object,
    issuer: object,
    audience: object,
    any_audience: object,
    clock_tolerance: object,
    max_token_length: object,
    typ: object,
    current_time: datetime | int | None,
    claims: object,
    unknown: Mapping[str, object],
) -> _Options:
    reject_unknown(unknown, _VERIFY_HINTS, "jwt.verify")
    if not isinstance(token, str):
        raise argument_error("token must be a str (the compact JWT, without a 'Bearer ' prefix)")
    if token.startswith(("Bearer ", "bearer ")):
        raise argument_error("token starts with 'Bearer '; pass only the token after the scheme")
    if not token.isascii():
        # Not a compact JWS (base64url and dots): refused as the core refuses it.
        raise LatticegateError(
            "ERR_JWT_MALFORMED",
            "the token contains characters outside ASCII, so it is not a compact JWS; the client must send "
            "the token exactly as issued",
            "malformed",
        )
    if (
        isinstance(algorithms, str)
        or not isinstance(algorithms, Sequence)
        or not all(isinstance(a, str) for a in algorithms)
    ):
        raise configuration_error('algorithms must be a list of algorithm names, for example ["ML-DSA-65"]')
    if not isinstance(issuer, str):
        raise configuration_error('issuer must be the iss of your tokens, such as "https://id.example.com"')
    text_option(issuer, "issuer")
    for name in algorithms:
        text_option(name, "algorithms")
    if audience is None:
        names: list[str] = []
    elif isinstance(audience, str):
        names = [audience]
    elif isinstance(audience, Sequence) and all(isinstance(a, str) for a in audience):
        names = list(audience)
    else:
        raise configuration_error("audience must be a string or a list of strings")
    for name in names:
        text_option(name, "audience")
    if not isinstance(any_audience, bool):
        raise configuration_error("any_audience must be True or False")
    if clock_tolerance is not None:
        int_option(clock_tolerance, "clock_tolerance (seconds)", 0, 600, "ERR_CONFIGURATION")
    if max_token_length is not None:
        int_option(max_token_length, "max_token_length (bytes)", 1, 1 << 31, "ERR_CONFIGURATION")
    checked_typ = None if typ is None else text_option(typ, "typ")
    model = claims_model(claims, "claims")
    remote = keys if isinstance(keys, RemoteJwkSet) else None
    return _Options(
        keys=None if remote is not None else keys_text(keys, "keys"),
        remote=remote,
        algorithms=list(algorithms),
        issuer=issuer,
        audience=names,
        any_audience=any_audience,
        clock_tolerance=clock_tolerance,  # type: ignore[arg-type]
        max_token_length=max_token_length,  # type: ignore[arg-type]
        typ=checked_typ,
        now=epoch_seconds(current_time, "current_time"),
        accept_test_tokens=accepts_test_tokens(keys),
        model=model,
    )


def _verify_with(token: str, keys_json: str, o: _Options) -> VerifiedJwt[Any]:
    with core_guard():
        return _verify_in_core(token, keys_json, o)


def _verify_in_core(token: str, keys_json: str, o: _Options) -> VerifiedJwt[Any]:
    claims, header, algorithm, post_quantum, issuer, key_id = _core.jwt_verify(
        token,
        keys_json,
        o.algorithms,
        o.issuer,
        o.audience,
        o.any_audience,
        o.clock_tolerance,
        o.max_token_length,
        o.typ,
        o.now,
        o.accept_test_tokens,
    )
    parsed: Any = json.loads(claims)
    if o.model is not None:
        parsed = apply_model(o.model, parsed)
    return VerifiedJwt(parsed, dict(json.loads(header)), algorithm, post_quantum, issuer, key_id)


@overload
def verify(
    token: str,
    keys: object,
    *,
    algorithms: Sequence[str],
    issuer: str,
    audience: str | Sequence[str] | None = None,
    any_audience: bool = False,
    clock_tolerance: int | None = None,
    max_token_length: int | None = None,
    typ: str | None = None,
    current_time: datetime | int | None = None,
    claims: type[M],
    **unknown: Never,
) -> VerifiedJwt[M]: ...
@overload
def verify(
    token: str,
    keys: object,
    *,
    algorithms: Sequence[str],
    issuer: str,
    audience: str | Sequence[str] | None = None,
    any_audience: bool = False,
    clock_tolerance: int | None = None,
    max_token_length: int | None = None,
    typ: str | None = None,
    current_time: datetime | int | None = None,
    claims: None = None,
    **unknown: Never,
) -> VerifiedJwt[dict[str, Any]]: ...
def verify(
    token: str,
    keys: object,
    *,
    algorithms: Sequence[str],
    issuer: str,
    audience: str | Sequence[str] | None = None,
    any_audience: bool = False,
    clock_tolerance: int | None = None,
    max_token_length: int | None = None,
    typ: str | None = None,
    current_time: datetime | int | None = None,
    claims: type[Any] | None = None,
    **unknown: Never,
) -> VerifiedJwt[Any]:
    """Verifies a JWT and returns its claims, or raises a
    :class:`~latticegate.LatticegateError` whose ``code`` names the first check
    that failed (``ERR_JWT_EXPIRED``, ``ERR_JWT_SIGNATURE_INVALID``, ...).

    Checks, in order (the Rust core's): length; compact form; header (``alg``
    in ``algorithms``, ``crit``, ``b64``, ``typ``); claims JSON; ``iss``;
    key selection by ``alg`` and ``kid`` among ``keys`` (keys in the token are
    never used); signature; ``exp`` (required), ``nbf``, ``iat``, ``aud``; a
    test token (``ERR_JWT_TEST_TOKEN``, unless the keys are a test issuer's);
    last, the ``claims`` model (``ERR_JWT_CLAIMS_REJECTED``).

    ``keys``: the issuer's public JWK, a list of them, its JWK Set (a dict or
    JSON text), or a :class:`~latticegate.jwks.RemoteJwkSet` (fetched and
    cached; a token whose key is not in the set makes it be fetched again, at
    most once per cool-down). This function blocks while a remote set is
    fetched; in async code use :func:`verify_async`.
    """
    o = _options(
        token,
        keys,
        algorithms,
        issuer,
        audience,
        any_audience,
        clock_tolerance,
        max_token_length,
        typ,
        current_time,
        claims,
        unknown,
    )
    if o.remote is None:
        assert o.keys is not None
        return _verify_with(token, o.keys, o)
    snapshot = o.remote._snapshot()
    try:
        return _verify_with(token, snapshot.text, o)
    except LatticegateError as error:
        if error.code != "ERR_JWT_KEY_NOT_FOUND":
            raise
        # The issuer may have rotated its key: ask for the set again, within
        # the cool-down.
        fresh = o.remote._refresh(snapshot)
        if fresh is snapshot:
            raise
        return _verify_with(token, fresh.text, o)


async def verify_async(
    token: str,
    keys: object,
    *,
    algorithms: Sequence[str],
    issuer: str,
    audience: str | Sequence[str] | None = None,
    any_audience: bool = False,
    clock_tolerance: int | None = None,
    max_token_length: int | None = None,
    typ: str | None = None,
    current_time: datetime | int | None = None,
    claims: type[Any] | None = None,
    **unknown: Never,
) -> VerifiedJwt[Any]:
    """:func:`verify` for async code: a remote JWK Set is fetched in a worker
    thread, off the event loop."""
    o = _options(
        token,
        keys,
        algorithms,
        issuer,
        audience,
        any_audience,
        clock_tolerance,
        max_token_length,
        typ,
        current_time,
        claims,
        unknown,
    )
    if o.remote is None:
        assert o.keys is not None
        return _verify_with(token, o.keys, o)
    snapshot = await o.remote._snapshot_async()
    try:
        return _verify_with(token, snapshot.text, o)
    except LatticegateError as error:
        if error.code != "ERR_JWT_KEY_NOT_FOUND":
            raise
        fresh = await o.remote._refresh_async(snapshot)
        if fresh is snapshot:
            raise
        return _verify_with(token, fresh.text, o)
