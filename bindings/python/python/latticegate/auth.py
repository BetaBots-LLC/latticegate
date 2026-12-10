"""Protect an HTTP API with post-quantum bearer tokens, in any framework.

>>> from latticegate import create_authenticator
>>> auth = create_authenticator(
...     issuer="https://id.example.com",
...     audience="orders-api",
...     jwks_uri="https://id.example.com/.well-known/jwks.json",
... )
>>> outcome = auth.check([b"Bearer ..."])           # the request's Authorization lines
>>> # an AuthResult (the verified token), or an AuthFailure: the status, headers and body to send

The framework adapters (``latticegate.fastapi``, ``latticegate.asgi``,
``latticegate.django``, ``latticegate.flask``) are a few lines over this.

What it checks, in order, is the Rust core's (``latticegate-tower``): exactly
one ``Authorization: Bearer`` header (RFC 6750, Section 2.1: never a query
parameter or the body; the scheme case-insensitive; one ``b64token``); the
token, with your issuer, audience, algorithms and ``typ``; the required
scopes; then the ``claims`` model, if you gave one. How each failure is
answered:

======  ========================================  =============================================
Status  ``WWW-Authenticate``                      When
======  ========================================  =============================================
401     ``Bearer``                                no Authorization header, or another scheme
400     ``Bearer error="invalid_request"``        a malformed header: more than one, no token, ...
401     ``Bearer error="invalid_token"``          a token that fails verification
403     ``Bearer error="insufficient_scope", ..`` a valid token without a required scope
503     none; ``Retry-After``                     the issuer's JWK Set cannot be fetched or used
500     none                                      anything else (a bug or a broken configuration)
======  ========================================  =============================================

Every answer has ``Cache-Control: no-store`` and a JSON body
``{"error": ..., "message": ...}`` that never says why; the reason, with its
stable code, goes to ``on_error``.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Generic, Never, TypeVar, overload

from . import _core
from ._claims import apply_model, claims_model
from ._util import (
    ALGORITHMS,
    accepts_test_tokens,
    core_guard,
    keys_text,
    latin1,
    reject_unknown,
    text_option,
    whole_seconds,
)
from .errors import LatticegateError, configuration_error
from .jwks import RemoteJwkSet, create_remote_jwk_set

__all__ = ["AuthFailure", "AuthResult", "Authenticator", "RequestInfo", "create_authenticator"]

C = TypeVar("C")
M = TypeVar("M")

#: The post-quantum algorithms the ``pq-web`` profile allows for verification today.
DEFAULT_ALGORITHMS = ("ML-DSA-44", "ML-DSA-65")

_HINTS = {
    "iss": "did you mean issuer?",
    "aud": "did you mean audience?",
    "jwks": "did you mean jwks_uri (a URL) or keys (the keys themselves)?",
    "jwks_url": "did you mean jwks_uri?",
    "public_key": "did you mean keys?",
    "secret": "HMAC tokens are never accepted; pass the issuer's public ML-DSA keys as keys, or jwks_uri",
    "algorithm": 'did you mean algorithms (a list, for example ["ML-DSA-65"])?',
    "scope": "did you mean scopes (a list of required scopes)?",
    "required_scopes": "did you mean scopes?",
    "type": "did you mean typ?",
    "leeway": "did you mean clock_tolerance (seconds)?",
    "optional": "every request must carry a valid token; leave public routes out of the protection instead",
    "get_token": "tokens are read from the Authorization header only (RFC 6750), never from the URL, "
    "cookies or the body",
    "profile": "policy profiles are not in the Python package yet; pass the algorithms they allow, for "
    'example algorithms=["ML-DSA-87"] for cnsa2-strict',
    "telemetry": "telemetry is not in the Python package; log from on_error",
    "schema": "did you mean claims (a Pydantic model class of the claims)?",
}

_SCOPE_CHARS = frozenset(chr(c) for c in range(0x21, 0x7F)) - {'"', "\\"}


@dataclass(frozen=True)
class AuthResult(Generic[C]):
    """A verified request: the token's claims, how it was verified, and its
    scopes."""

    #: The claims: a ``dict``, or an instance of the ``claims`` model.
    claims: C
    #: The algorithm that verified the signature, for example ``"ML-DSA-65"``.
    algorithm: str
    #: The trusted issuer.
    issuer: str
    #: The ID of the key that verified the token.
    key_id: str | None
    #: The token's scopes, from its ``scope`` claim.
    scopes: tuple[str, ...]
    #: ``True``: only post-quantum (ML-DSA) tokens are accepted.
    post_quantum: bool = True

    def has_scope(self, scope: str) -> bool:
        """Whether the token grants ``scope``."""
        return scope in self.scopes


@dataclass(frozen=True)
class RequestInfo:
    """What the framework adapters pass to ``on_error`` as ``request``: the
    method and the path (without the query string, which may carry a
    token). ``request`` is the framework's own request object (the ASGI scope,
    Django's ``HttpRequest``, Flask's ``request``, the WSGI environ), left out
    of ``repr`` because it holds the ``Authorization`` header: log the fields
    you need from it, never the object."""

    method: str
    path: str
    request: Any = field(default=None, repr=False, compare=False)


@dataclass(frozen=True)
class AuthFailure:
    """How to answer a refused request. The body never says why; ``code``
    (and the error passed to ``on_error``) does, for your logs."""

    status: int
    headers: Mapping[str, str]
    body: Mapping[str, str]
    code: str
    error: LatticegateError = field(repr=False, compare=False)

    def body_bytes(self) -> bytes:
        """The JSON body, as sent."""
        return json.dumps(dict(self.body), separators=(",", ":")).encode()


def as_authenticator(value: object, where: str) -> Authenticator[Any]:
    """``value``, checked to be an :class:`Authenticator` (for the adapters,
    whose callers may pass anything at run time)."""
    if not isinstance(value, Authenticator):
        raise configuration_error(
            f"{where} needs an Authenticator from latticegate.create_authenticator(...)"
        )
    return value


def _failure(refusal: _core.Refusal) -> AuthFailure:
    error = LatticegateError(refusal.code, refusal.message, refusal.kind)
    failure = AuthFailure(
        status=refusal.status,
        headers=dict(refusal.headers),
        body=dict(json.loads(refusal.body)),
        code=refusal.code,
        error=error,
    )
    error._latticegate_failure = failure  # type: ignore[attr-defined]
    return failure


def _internal(error: Exception) -> _core.Refusal:
    """The 500 answer to anything but a refusal: the error's own code for a
    ``LatticegateError`` (a configuration found broken at request time, a
    panic in the core), ``ERR_INTERNAL`` with what to do for anything else."""
    if isinstance(error, LatticegateError):
        return _core.AuthCore.internal(error.code, error.kind, error.message)
    return _core.AuthCore.internal(
        "ERR_INTERNAL",
        "internal",
        f"authentication failed unexpectedly ({type(error).__name__}); this is a bug: please report it at "
        "https://github.com/BetaBots-LLC/latticegate/issues (never with a key or a token)",
    )


def _values(authorization: Sequence[bytes | str] | bytes | str | None) -> list[bytes]:
    if authorization is None:
        return []
    if isinstance(authorization, bytes | str):
        authorization = [authorization]
    # A str is a header value as WSGI and most frameworks hand it out (decoded
    # as ISO-8859-1); one that cannot be is sent as UTF-8, which the core
    # refuses as not visible ASCII all the same.
    return [value if isinstance(value, bytes) else latin1(value) for value in authorization]


class Authenticator(Generic[C]):
    """Checks requests: :meth:`check` (or :meth:`check_async`) with the
    values of the request's ``Authorization`` lines. Thread-safe; make one at
    start-up with :func:`create_authenticator`."""

    def __init__(
        self,
        core: _core.AuthCore,
        remote: RemoteJwkSet | None,
        on_error: Callable[[LatticegateError, Any], object] | None,
        model: Any,
        description: str,
    ) -> None:
        self._core = core
        self._remote = remote
        self._on_error = on_error
        self._model = model
        self._description = description

    def __repr__(self) -> str:
        return f"Authenticator({self._description})"

    def check(
        self, authorization: Sequence[bytes | str] | bytes | str | None, request: Any = None
    ) -> AuthResult[C] | AuthFailure:
        """Checks a request, given its ``Authorization`` field lines in the
        order they arrived (none, one, or several: two are refused). Returns
        the verified token, or the answer to send. ``request`` is passed to
        ``on_error``. Blocks while the JWK Set is fetched; in async code use
        :meth:`check_async`."""
        try:
            with core_guard():
                values = _values(authorization)
                if self._remote is None:
                    outcome = self._core.authenticate(values)
                else:
                    outcome = self._core.precheck(values) or self._with_remote(values)
                return self._finish(outcome, request)
        except Exception as error:  # noqa: BLE001 - every failure is an answer (500 for a bug)
            return self._report(_failure(_internal(error)), request)

    async def check_async(
        self, authorization: Sequence[bytes | str] | bytes | str | None, request: Any = None
    ) -> AuthResult[C] | AuthFailure:
        """:meth:`check` for async code: the JWK Set is fetched in a worker
        thread, off the event loop; verification itself takes well under a
        millisecond and runs on the loop, without the GIL."""
        try:
            with core_guard():
                values = _values(authorization)
                if self._remote is None:
                    outcome = self._core.authenticate(values)
                else:
                    outcome = self._core.precheck(values) or await self._with_remote_async(values)
                return self._finish(outcome, request)
        except Exception as error:  # noqa: BLE001 - every failure is an answer (500 for a bug)
            return self._report(_failure(_internal(error)), request)

    def authenticate(
        self, authorization: Sequence[bytes | str] | bytes | str | None, request: Any = None
    ) -> AuthResult[C]:
        """:meth:`check` that raises the :class:`LatticegateError` of a
        refusal; :meth:`failure` turns it into the answer."""
        outcome = self.check(authorization, request)
        if isinstance(outcome, AuthFailure):
            raise outcome.error
        return outcome

    async def authenticate_async(
        self, authorization: Sequence[bytes | str] | bytes | str | None, request: Any = None
    ) -> AuthResult[C]:
        """:meth:`authenticate` for async code."""
        outcome = await self.check_async(authorization, request)
        if isinstance(outcome, AuthFailure):
            raise outcome.error
        return outcome

    def failure(self, error: BaseException) -> AuthFailure:
        """The answer for an error :meth:`authenticate` raised (500 for any
        other exception)."""
        failure = getattr(error, "_latticegate_failure", None)
        if isinstance(failure, AuthFailure):
            return failure
        if isinstance(error, LatticegateError):
            return _failure(_core.AuthCore.internal(error.code, error.kind, error.message))
        return _failure(
            _core.AuthCore.internal("ERR_INTERNAL", "internal", "authentication failed unexpectedly")
        )

    # -- internals ------------------------------------------------------------

    def _with_remote(self, values: list[bytes]) -> _core.Accepted | _core.Refusal:
        assert self._remote is not None
        try:
            snapshot = self._remote._snapshot()
        except LatticegateError as error:
            return _core.AuthCore.unavailable(error.code, error.message, self._remote._retry_after())
        outcome = self._core.authenticate(values, snapshot.generation, snapshot.text)
        if isinstance(outcome, _core.Refusal) and outcome.code == "ERR_JWT_KEY_NOT_FOUND":
            fresh = self._remote._refresh(snapshot)
            if fresh is not snapshot:
                return self._core.authenticate(values, fresh.generation, fresh.text)
        return outcome

    async def _with_remote_async(self, values: list[bytes]) -> _core.Accepted | _core.Refusal:
        assert self._remote is not None
        try:
            snapshot = await self._remote._snapshot_async()
        except LatticegateError as error:
            return _core.AuthCore.unavailable(error.code, error.message, self._remote._retry_after())
        outcome = self._core.authenticate(values, snapshot.generation, snapshot.text)
        if isinstance(outcome, _core.Refusal) and outcome.code == "ERR_JWT_KEY_NOT_FOUND":
            fresh = await self._remote._refresh_async(snapshot)
            if fresh is not snapshot:
                return self._core.authenticate(values, fresh.generation, fresh.text)
        return outcome

    def _finish(self, outcome: _core.Accepted | _core.Refusal, request: Any) -> AuthResult[C] | AuthFailure:
        if isinstance(outcome, _core.Refusal):
            return self._report(_failure(outcome), request)
        claims: Any = json.loads(outcome.claims)
        if self._model is not None:
            try:
                claims = apply_model(self._model, claims)
            except LatticegateError as error:
                refusal = (
                    _core.AuthCore.claims_rejected(error.message)
                    if error.code == "ERR_JWT_CLAIMS_REJECTED"
                    else _core.AuthCore.internal(error.code, error.kind, error.message)
                )
                return self._report(_failure(refusal), request)
        scopes = tuple(scope for scope in (outcome.scope or "").split(" ") if scope)
        return AuthResult(claims, outcome.algorithm, outcome.issuer, outcome.key_id, scopes)

    def _report(self, failure: AuthFailure, request: Any) -> AuthFailure:
        if self._on_error is not None:
            try:
                self._on_error(failure.error, request)
            except Exception:  # noqa: BLE001, S110 - a logging hook must not change how the request is answered
                pass
        return failure


@overload
def create_authenticator(
    *,
    issuer: str,
    audience: str | Sequence[str] | None = None,
    any_audience: bool = False,
    keys: object = None,
    jwks_uri: str | None = None,
    algorithms: Sequence[str] | None = None,
    typ: str = "at+jwt",
    clock_tolerance: int | None = None,
    scopes: Sequence[str] = (),
    on_error: Callable[[LatticegateError, Any], object] | None = None,
    claims: type[M],
    **unknown: Never,
) -> Authenticator[M]: ...
@overload
def create_authenticator(
    *,
    issuer: str,
    audience: str | Sequence[str] | None = None,
    any_audience: bool = False,
    keys: object = None,
    jwks_uri: str | None = None,
    algorithms: Sequence[str] | None = None,
    typ: str = "at+jwt",
    clock_tolerance: int | None = None,
    scopes: Sequence[str] = (),
    on_error: Callable[[LatticegateError, Any], object] | None = None,
    claims: None = None,
    **unknown: Never,
) -> Authenticator[dict[str, Any]]: ...
def create_authenticator(
    *,
    issuer: str,
    audience: str | Sequence[str] | None = None,
    any_audience: bool = False,
    keys: object = None,
    jwks_uri: str | None = None,
    algorithms: Sequence[str] | None = None,
    typ: str = "at+jwt",
    clock_tolerance: int | None = None,
    scopes: Sequence[str] = (),
    on_error: Callable[[LatticegateError, Any], object] | None = None,
    claims: type[Any] | None = None,
    **unknown: Never,
) -> Authenticator[Any]:
    """An authenticator for the tokens of ``issuer`` for ``audience`` (this
    API's name; or ``any_audience=True`` only if the issuer issues tokens for
    this API alone), with the keys at ``jwks_uri`` (fetched and cached) or
    ``keys`` (a public JWK, a list of them, a JWK Set, or a
    :class:`~latticegate.jwks.RemoteJwkSet`). Checks the options at once and
    raises ``ERR_CONFIGURATION`` naming what to change.

    ``algorithms``: default ``["ML-DSA-44", "ML-DSA-65"]`` (the ``pq-web``
    profile). ``typ``: default ``"at+jwt"`` (RFC 9068 access tokens).
    ``clock_tolerance``: seconds, default 60, at most 600. ``scopes``: every
    scope the token must grant (403 otherwise). ``on_error(error, request)``:
    called once with every refusal, before it is answered; log there.
    ``claims``: a Pydantic model class; a token whose claims it refuses is
    answered 401 (``ERR_JWT_CLAIMS_REJECTED``)."""
    reject_unknown(unknown, _HINTS, "create_authenticator")
    if not isinstance(issuer, str) or not issuer:
        raise configuration_error(
            'issuer is required: the iss of your tokens, such as "https://id.example.com"'
        )
    if not isinstance(any_audience, bool):
        raise configuration_error("any_audience must be True or False")
    given: object = audience
    if given is None:
        audiences: list[str] = []
    elif isinstance(given, str):
        audiences = [given]
    elif isinstance(given, Sequence):
        audiences = list(given)
    else:
        audiences = [""]
    if audience is not None and (not audiences or any(not isinstance(a, str) or not a for a in audiences)):
        raise configuration_error(
            'audience must be this API\'s name (a non-empty string or list), such as "orders-api"'
        )
    text_option(issuer, "issuer")
    for name in audiences:
        text_option(name, "audience")
    if any_audience and audiences:
        raise configuration_error("audience and any_audience=True exclude each other; name the audience")
    if not any_audience and not audiences:
        raise configuration_error(
            'audience is required: the aud value that names this API, such as "orders-api" (or '
            "any_audience=True, only if the issuer issues tokens for this API alone)"
        )
    if on_error is not None and not callable(on_error):
        raise configuration_error("on_error must be a function on_error(error, request)")
    if algorithms is None:
        allowed = list(DEFAULT_ALGORITHMS)
    elif (
        isinstance(algorithms, str)
        or not isinstance(algorithms, Sequence)
        or not algorithms
        or any(a not in ALGORITHMS for a in algorithms)
    ):
        raise configuration_error(
            'algorithms must be a non-empty list of "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"; classical '
            "algorithms (RS256, ES256, EdDSA), HMAC and none are never accepted here"
        )
    else:
        allowed = list(algorithms)
    if not isinstance(typ, str) or not typ:
        raise configuration_error('typ must be a non-empty string such as "at+jwt"')
    text_option(typ, "typ")
    if clock_tolerance is not None:
        whole_seconds(clock_tolerance, "clock_tolerance", 0, 600)
    if (
        isinstance(scopes, str)
        or not isinstance(scopes, Sequence)
        or any(not isinstance(s, str) or not s or not set(s) <= _SCOPE_CHARS for s in scopes)
    ):
        raise configuration_error(
            'scopes must be a list of scope names without spaces, such as ["orders:read"]'
        )
    model = claims_model(claims, "claims")
    if keys is not None and jwks_uri is not None:
        raise configuration_error("give keys or jwks_uri, not both")
    remote: RemoteJwkSet | None = None
    keys_json: str | None = None
    if jwks_uri is not None:
        remote = create_remote_jwk_set(
            jwks_uri, on_error=(lambda error: on_error(error, None)) if on_error else None
        )
    elif isinstance(keys, RemoteJwkSet):
        remote = keys
    elif keys is None:
        raise configuration_error(
            "jwks_uri (the issuer's JWK Set URL) or keys (its public keys) is required; the keys come from "
            "your configuration, never from the token"
        )
    else:
        keys_json = keys_text(keys, "keys")
    with core_guard():
        core = _core.AuthCore(
            issuer,
            audiences,
            any_audience,
            allowed,
            typ,
            clock_tolerance,
            list(scopes),
            accepts_test_tokens(remote),
            keys_json,
        )
    description = f"issuer={issuer!r}, audience={audiences or 'any'}, algorithms={allowed}"
    return Authenticator(core, remote, on_error, model, description)
