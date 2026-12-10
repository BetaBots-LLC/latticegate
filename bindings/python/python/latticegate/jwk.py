"""ML-DSA keys as AKP JWKs (RFC 9964).

>>> from latticegate import jwk
>>> key = jwk.generate("ML-DSA-65")          # a PrivateJwk: the private key, in Rust memory
>>> public = jwk.to_public(key)                # a dict: the public JWK
>>> jwk.thumbprint(public) == key.kid
True

A :class:`PrivateJwk` holds secret material. It does not show it (``repr``,
``str``), and refuses pickling and copying; ``key.export_private_jwk()`` is
the one way to get the private JWK out, to store it in a secret manager.
The Rust memory that holds the seed is wiped when the object is collected,
but Python cannot wipe what it was given or handed: the text passed to
:func:`load_private`, or returned by ``export_private_jwk()``, stays in
Python's memory until the interpreter reuses it.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from typing import Any

from . import _core
from ._core import PrivateJwk
from ._util import core_guard, jwk_text, private_text, text_option
from .errors import LatticegateError

__all__ = ["PrivateJwk", "generate", "key_set", "load_private", "thumbprint", "to_public"]


def generate(algorithm: str = "ML-DSA-65") -> PrivateJwk:
    """A new ML-DSA key: ``"ML-DSA-44"``, ``"ML-DSA-65"`` (the default) or
    ``"ML-DSA-87"``. Its ``kid`` is its RFC 9964 thumbprint."""
    text_option(algorithm, "algorithm", "ERR_INVALID_ARGUMENT")
    with core_guard():
        return PrivateJwk.generate(algorithm)


def load_private(private_jwk: str | Mapping[str, Any] | PrivateJwk) -> PrivateJwk:
    """The private key in a private JWK (its JSON text, as
    ``export_private_jwk()`` writes it and a secret manager holds it, or a
    dict), with every check of RFC 9964: its ``pub`` must be the public key
    of its seed."""
    if isinstance(private_jwk, PrivateJwk):
        return private_jwk
    # Wrapped at once, and the argument dropped: a frame that an error
    # reporter prints shows neither.
    secret = private_text(private_jwk, "the private JWK")
    private_jwk = None  # type: ignore[assignment]
    with core_guard():
        return PrivateJwk.load(secret.reveal())


def to_public(key: str | Mapping[str, Any] | PrivateJwk) -> dict[str, Any]:
    """The public JWK of a private key (or a public JWK, checked and
    normalised)."""
    if isinstance(key, PrivateJwk):
        return dict(json.loads(key.public_jwk()))
    secret = private_text(key, "the JWK")
    key = None  # type: ignore[assignment]
    with core_guard():
        try:
            return dict(json.loads(PrivateJwk.load(secret.reveal()).public_jwk()))
        except LatticegateError as error:
            if "public JWK" not in error.message:
                raise
        return dict(json.loads(_core.public_jwk(secret.reveal())[0]))


def thumbprint(key: str | Mapping[str, Any] | PrivateJwk) -> str:
    """The RFC 9964 thumbprint of a key (over ``alg``, ``kty`` and ``pub``)."""
    if isinstance(key, PrivateJwk):
        return key.thumbprint()
    secret = private_text(key, "the JWK")
    key = None  # type: ignore[assignment]
    with core_guard():
        return _core.thumbprint(secret.reveal())


def key_set(public_jwks: Iterable[str | Mapping[str, Any]]) -> dict[str, Any]:
    """A JWK Set (``{"keys": [...]}``) of public JWKs, for a ``jwks_uri``.
    Each key is checked; private keys and two keys with one ``kid`` are
    refused."""
    texts = [jwk_text(key, f"keys[{index}]") for index, key in enumerate(public_jwks)]
    with core_guard():
        return dict(json.loads(_core.key_set(texts)))
