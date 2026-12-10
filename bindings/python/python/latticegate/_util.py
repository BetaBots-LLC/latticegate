"""Helpers shared by the modules of the package. Not public API."""

from __future__ import annotations

import json
import math
import time
import weakref
from collections.abc import Iterable, Mapping
from datetime import datetime
from typing import Any

from .errors import LatticegateError, argument_error, configuration_error

#: The ML-DSA algorithms the package signs and verifies.
ALGORITHMS = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")


def reject_unknown(
    unknown: Mapping[str, object],
    hints: Mapping[str, str],
    where: str,
    code: str = "ERR_CONFIGURATION",
) -> None:
    """Fails closed on an option this API does not implement, naming what to
    do instead where another library has an option of that name."""
    if not unknown:
        return
    name = next(iter(unknown))
    hint = hints.get(name)
    message = f"{where} has no option {name!r}" + (
        f": {hint}" if hint else "; remove it (an option that is not implemented is an error, never ignored)"
    )
    kind = "configuration" if code == "ERR_CONFIGURATION" else "argument"
    raise LatticegateError(code, message, kind)


def epoch_seconds(value: datetime | int | None, name: str) -> int:
    """Seconds since 1970 from a ``datetime`` (aware) or an ``int``; now when ``None``."""
    if value is None:
        return int(time.time())
    if isinstance(value, bool):
        raise argument_error(f"{name} must be a datetime or whole seconds since 1970, not a bool")
    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise argument_error(
                f"{name} is a naive datetime; pass an aware one, such as datetime.now(timezone.utc)"
            )
        return math.floor(value.timestamp())
    if isinstance(value, int):
        return value
    raise argument_error(f"{name} must be a datetime or whole seconds since 1970 (an int)")


def whole_seconds(value: object, name: str, low: int, high: int) -> int:
    """An ``int`` option of seconds between ``low`` and ``high``."""
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        unit = " (seconds, not milliseconds)" if isinstance(value, int) and value >= 1000 > high else ""
        raise configuration_error(f"{name} must be whole seconds from {low} to {high}{unit}, got {value!r}")
    return value


def to_json(value: object, what: str) -> str:
    """Compact JSON of ``value``; a value JSON cannot hold is refused."""
    try:
        return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as error:
        raise argument_error(
            f"{what} cannot be written as JSON ({type(error).__name__}); pass dicts, lists, strings, "
            "ints, floats (finite), booleans and None only"
        ) from None


def jwk_text(value: object, what: str) -> str:
    """JSON text of a JWK given as a ``dict`` or as text."""
    if isinstance(value, str):
        return value
    if isinstance(value, Mapping):
        return to_json(dict(value), what)
    raise argument_error(f"{what} must be a JWK: a dict or its JSON text")


def keys_text(value: object, what: str) -> str:
    """JSON text of verification keys: a public JWK, a list of them or a JWK Set."""
    if isinstance(value, str):
        return value
    if isinstance(value, Mapping):
        return to_json(dict(value), what)
    if isinstance(value, Iterable) and not isinstance(value, bytes | bytearray):
        entries: list[Any] = []
        for entry in value:
            entries.append(json.loads(entry) if isinstance(entry, str) else entry)
        return to_json(entries, what)
    raise configuration_error(
        f"{what} must be a public JWK, a list of them, a JWK Set, or a remote set from create_remote_jwk_set"
    )


def latin1(value: str) -> bytes:
    """The bytes of a WSGI header value (PEP 3333: decoded as ISO-8859-1)."""
    try:
        return value.encode("latin-1")
    except UnicodeEncodeError:
        # Not what a WSGI server hands over; keep every character visible to the
        # core, which refuses anything that is not visible ASCII.
        return value.encode("utf-8", "surrogateescape")


def wsgi_authorization(environ: Mapping[str, Any]) -> list[bytes]:
    """The ``Authorization`` value of a WSGI request. WSGI servers join
    repeated lines with a comma into one value; the core reads a second
    ``Bearer`` after a comma as a second credential."""
    value = environ.get("HTTP_AUTHORIZATION")
    return [] if value is None else [latin1(str(value))]


def asgi_authorization(scope: Mapping[str, Any]) -> list[bytes]:
    """Every ``Authorization`` line of an ASGI request, as sent: ASGI keeps
    repeated lines apart."""
    return [
        bytes(value) for name, value in scope.get("headers", ()) if bytes(name).lower() == b"authorization"
    ]


_TEST_KEY_SOURCES: weakref.WeakSet[object] = weakref.WeakSet()


def mark_test_keys(source: object) -> None:
    """Marks the key source of a test issuer: the only one whose verifiers
    accept test tokens."""
    _TEST_KEY_SOURCES.add(source)


def accepts_test_tokens(source: object) -> bool:
    try:
        return source in _TEST_KEY_SOURCES
    except TypeError:
        return False
