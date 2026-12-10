"""Issuing access tokens and publishing the keys that verify them.

>>> import os
>>> from latticegate import create_issuer
>>> issuer = create_issuer(
...     issuer="https://id.example.com",
...     key=os.environ["ISSUER_PRIVATE_JWK"],   # the JSON of jwk.generate().export_private_jwk()
...     audience="orders-api",
... )  # doctest: +SKIP
>>> token = issuer.sign({"sub": "user-123", "scope": "orders:read"})  # doctest: +SKIP
>>> issuer.jwks()   # serve at /.well-known/jwks.json with JWKS_HEADERS  # doctest: +SKIP

Tokens are RFC 9068 access tokens: header ``typ: "at+jwt"``, claims ``iss``
(this issuer's), ``aud``, ``iat``, ``exp`` (five minutes by default, at most a
day) and a random ``jti``. The issuer owns those claims and refuses them from
the caller, even with the value it would set. The rules are the Rust core's
(``AccessTokenIssuer``), shared by every kit.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from datetime import datetime
from typing import Any, Never

from . import _core
from ._core import PrivateJwk
from ._util import (
    core_guard,
    epoch_seconds,
    int_option,
    jwk_text,
    private_text,
    reject_unknown,
    text_option,
    to_json,
)
from .errors import LatticegateError, argument_error, configuration_error

__all__ = ["JWKS_HEADERS", "Issuer", "create_issuer"]

#: Headers for a JWK Set response: JSON, cacheable for five minutes (the
#: default ``max_age`` of a remote JWK Set), no content sniffing.
JWKS_HEADERS: Mapping[str, str] = {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "public, max-age=300",
    "x-content-type-options": "nosniff",
}

_HINTS = {
    "private_key": "the option is key (the private JWK: a PrivateJwk, a dict or its JSON text)",
    "secret": "the option is key (the private JWK); latticegate signs with ML-DSA only, never with a shared secret",
    "algorithm": "the algorithm is the key's alg; make the key with jwk.generate(algorithm)",
    "iss": "did you mean issuer?",
    "aud": "did you mean audience?",
    "typ": 'the issuer signs access tokens, typed "at+jwt" (RFC 9068) as verifiers require; for another '
    "kind of token, use jwt.sign",
    "keys": "the signing key is key; keys published for verification only are previous_keys and next_keys",
}

_MISSING_KEY = (
    "key is missing: pass the private JWK (for example os.environ['ISSUER_PRIVATE_JWK'], holding the JSON of "
    "a private JWK from your secret manager). To make one in a new file only you can read (the private key "
    "is not printed):\n"
    "  python -c \"import os, latticegate; fd = os.open('issuer.jwk', os.O_WRONLY | os.O_CREAT | os.O_EXCL, "
    '0o600); os.write(fd, latticegate.jwk.generate().export_private_jwk().encode())"\n'
    "or latticegate keygen --out issuer.jwk; then move the file's content into your secret manager as "
    "ISSUER_PRIVATE_JWK and delete the file."
)


class Issuer:
    """Signs access tokens; holds the private key (in Rust memory; it never
    prints, pickles or copies). Make it with :func:`create_issuer`."""

    def __init__(self, core: _core.CoreIssuer) -> None:
        self._core = core

    @property
    def issuer(self) -> str:
        """The ``iss`` of every token."""
        return self._core.issuer

    @property
    def audience(self) -> str:
        """The ``aud`` of every token."""
        return self._core.audience

    @property
    def key_id(self) -> str:
        """The ``kid`` of the signing key."""
        return self._core.key_id

    @property
    def algorithm(self) -> str:
        """The signing key's algorithm, for example ``"ML-DSA-65"``."""
        return self._core.algorithm

    @property
    def public_key(self) -> dict[str, Any]:
        """The signing key's public JWK."""
        return dict(json.loads(self._core.public_jwk()))

    def sign(
        self,
        claims: Mapping[str, Any],
        *,
        expires_in: int | None = None,
        current_time: datetime | int | None = None,
        **unknown: Never,
    ) -> str:
        """Signs an access token for ``claims``, which must have ``sub`` (a
        non-empty string, RFC 9068, Section 2.2) and may have ``scope``
        (scope names separated by single spaces) and ``client_id``. Adds
        ``iss``, ``aud``, ``iat`` (now, or ``current_time``), ``exp`` (``iat``
        plus ``expires_in``, at most 86,400 s) and a random ``jti``; refuses
        those in ``claims``, and a token longer than a verifier accepts."""
        reject_unknown(
            unknown,
            {
                "audience": "the audience is the issuer's; create another issuer for another audience",
                "issuer": "every token of this issuer has its iss; create another issuer for another iss",
                "type": 'the issuer signs access tokens, typed "at+jwt"',
            },
            "Issuer.sign",
            "ERR_INVALID_ARGUMENT",
        )
        if not isinstance(claims, Mapping):
            raise argument_error("claims must be a dict, such as {'sub': 'user-123'}")
        if expires_in is not None:
            int_option(expires_in, "expires_in (seconds)", 1, 86_400)
        issued_at = None if current_time is None else epoch_seconds(current_time, "current_time")
        with core_guard():
            return self._core.sign(to_json(dict(claims), "claims"), expires_in, issued_at)

    def jwks(self) -> dict[str, Any]:
        """The public JWK Set to serve at ``/.well-known/jwks.json`` (with
        :data:`JWKS_HEADERS`): the signing key, then ``next_keys``, then
        ``previous_keys``."""
        return dict(json.loads(self._core.jwk_set()))

    def jwks_json(self) -> str:
        """:meth:`jwks` as the JSON text to send."""
        return self._core.jwk_set()

    def __repr__(self) -> str:
        return f"Issuer(issuer={self.issuer!r}, audience={self.audience!r}, key_id={self.key_id!r})"

    def __reduce__(self) -> Never:
        raise argument_error(
            "an Issuer cannot be pickled: it holds a private key. Create it again from the private JWK "
            "in your secret manager where it is needed"
        )

    def __copy__(self) -> Never:
        raise argument_error("an Issuer cannot be copied: it holds a private key; share the object itself")

    def __deepcopy__(self, memo: object) -> Never:
        raise argument_error("an Issuer cannot be copied: it holds a private key; share the object itself")


def _published(value: object, name: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str | bytes | Mapping) or not isinstance(value, Iterable):
        raise configuration_error(f"{name} must be a list of public JWKs")
    texts = []
    for index, entry in enumerate(value):
        # A private JWK is refused by the core: publish public keys only.
        texts.append(jwk_text(entry, f"{name}[{index}]"))
    return texts


def create_issuer(
    *,
    issuer: str,
    key: PrivateJwk | str | Mapping[str, Any] | None,
    audience: str,
    expires_in: int | None = None,
    next_keys: Iterable[str | Mapping[str, Any]] | None = None,
    previous_keys: Iterable[str | Mapping[str, Any]] | None = None,
    **unknown: Never,
) -> Issuer:
    """An issuer of access tokens for ``audience``, signing with ``key`` (a
    private JWK). Checks the key (its public part must match its seed) and
    the published keys at once, so that a wrong secret stops the server at
    start-up. Rotation: publish the next key with ``next_keys`` before
    signing with it, and keep the old one in ``previous_keys`` until its last
    token has expired."""
    # The key text first, wrapped, and the argument dropped: a frame that an
    # error reporter prints shows neither.
    if key is None or key == "":
        raise configuration_error(_MISSING_KEY)
    if isinstance(key, PrivateJwk):
        private: PrivateJwk | None = key
        secret = None
    else:
        private = None
        try:
            secret = private_text(key, "key")
        finally:
            key = None
    reject_unknown(unknown, _HINTS, "create_issuer")
    if not isinstance(issuer, str) or not issuer:
        raise configuration_error('issuer must be the iss of your tokens, such as "https://id.example.com"')
    text_option(issuer, "issuer")
    if not isinstance(audience, str) or not audience:
        raise configuration_error(
            'audience is required: the aud of the tokens, the API they are for, such as "orders-api". To issue '
            "tokens for several APIs, create one issuer per audience (they can share the key)"
        )
    if expires_in is not None and (
        isinstance(expires_in, bool) or not isinstance(expires_in, int) or not 1 <= expires_in <= 86_400
    ):
        raise configuration_error(f"expires_in must be whole seconds between 1 and 86400, got {expires_in!r}")
    text_option(audience, "audience")
    if private is None:
        assert secret is not None
        failure: LatticegateError | None = None
        try:
            with core_guard():
                private = PrivateJwk.load(secret.reveal())
        except LatticegateError as error:
            failure = error
        if failure is not None:
            raise configuration_error(f"key is not a usable private JWK: {failure.message}")
    assert private is not None
    with core_guard():
        core = _core.CoreIssuer(
            issuer,
            audience,
            private,
            _published(next_keys, "next_keys"),
            _published(previous_keys, "previous_keys"),
            expires_in,
        )
    return Issuer(core)
