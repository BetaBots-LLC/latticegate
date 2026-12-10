"""Helpers shared by the modules of the package. Not public API."""

from __future__ import annotations

import json
import math
import time
import weakref
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from datetime import datetime
from typing import Any, Never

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


#: The latest time a token may name: 9999-12-31T23:59:59Z, as the Rust issuer.
LATEST_TIME = 253_402_300_799


def epoch_seconds(value: datetime | int | None, name: str) -> int:
    """Seconds since 1970 from a ``datetime`` (aware) or an ``int``; now when
    ``None``. Between 1970 and the year 9999."""
    if value is None:
        return int(time.time())
    if isinstance(value, bool):
        raise argument_error(f"{name} must be a datetime or whole seconds since 1970, not a bool")
    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise argument_error(
                f"{name} is a naive datetime; pass an aware one, such as datetime.now(timezone.utc)"
            )
        seconds = math.floor(value.timestamp())
    elif isinstance(value, int):
        seconds = value
    else:
        raise argument_error(f"{name} must be a datetime or whole seconds since 1970 (an int)")
    if not 0 <= seconds <= LATEST_TIME:
        raise argument_error(f"{name} must lie between 1970 and the year 9999, in seconds since 1970")
    return seconds


def int_option(value: object, name: str, low: int, high: int, code: str = "ERR_INVALID_ARGUMENT") -> int:
    """An ``int`` between ``low`` and ``high``, or the error ``code`` naming the range."""
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        hint = (
            " (seconds, not milliseconds)"
            if isinstance(value, int) and value > high >= 1 and value >= 1000
            else ""
        )
        kind = "configuration" if code == "ERR_CONFIGURATION" else "argument"
        raise LatticegateError(code, f"{name} must be a whole number from {low} to {high}{hint}", kind)
    return value


def text_option(value: object, name: str, code: str = "ERR_CONFIGURATION") -> str:
    """A ``str`` that can be written as UTF-8 (no lone surrogates)."""
    kind = "configuration" if code == "ERR_CONFIGURATION" else "argument"
    if not isinstance(value, str):
        raise LatticegateError(code, f"{name} must be a str", kind)
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise LatticegateError(
            code, f"{name} contains a lone surrogate, which no UTF-8 text can hold; pass valid text", kind
        ) from None
    return value


def shown(value: str, limit: int = 64) -> str:
    """At most ``limit`` printable ASCII characters of a text that came from
    a token or a request (as the core shows such text)."""
    return "".join(c if c.isascii() and (c.isprintable() or c == " ") else "?" for c in value[:limit])


class SecretText:
    """Text that holds a private key: its ``repr`` and ``str`` hide it, so
    that error reporters and debug pages that print local variables do not
    show it. Python cannot wipe it from memory."""

    __slots__ = ("_text",)

    def __init__(self, text: str) -> None:
        self._text = text

    def reveal(self) -> str:
        return self._text

    def __repr__(self) -> str:
        return "SecretText(<hidden>)"

    __str__ = __repr__

    def __reduce__(self) -> Never:
        raise argument_error("private key text cannot be pickled")


def private_text(value: object, what: str) -> SecretText:
    """The JSON text of a private JWK given as text or a dict, wrapped at once.
    On failure no frame of this function keeps the value."""
    if isinstance(value, str):
        return SecretText(value)
    if isinstance(value, Mapping):
        failed = False
        try:
            text = json.dumps(dict(value), separators=(",", ":"), ensure_ascii=True, allow_nan=False)
        except (TypeError, ValueError):
            failed = True
        if not failed:
            return SecretText(text)
    value = None
    raise argument_error(f"{what} must be a private JWK: a dict or its JSON text")


@contextmanager
def core_guard() -> Iterator[None]:
    """A panic in the Rust core reaches Python as PyO3's ``PanicException``,
    a ``BaseException`` that framework error handlers miss: here it becomes
    ``ERR_INTERNAL``. Other exceptions pass unchanged."""
    try:
        yield
    except LatticegateError:
        raise
    except Exception:
        raise
    except BaseException as error:
        if type(error).__name__ != "PanicException":
            raise
        raise LatticegateError(
            "ERR_INTERNAL",
            "the latticegate core failed unexpectedly (a panic); this is a bug in latticegate: please report it "
            "at https://github.com/BetaBots-LLC/latticegate/issues with what led to it (never a key or a token). "
            "Treat the operation as failed",
            "internal",
        ) from None


def whole_seconds(value: object, name: str, low: int, high: int) -> int:
    """An ``int`` option of seconds between ``low`` and ``high``."""
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        unit = " (seconds, not milliseconds)" if isinstance(value, int) and value >= 1000 > high else ""
        raise configuration_error(f"{name} must be whole seconds from {low} to {high}{unit}, got {value!r}")
    return value


def to_json(value: object, what: str) -> str:
    """Compact JSON of ``value``; a value JSON cannot hold is refused. ASCII
    only: a lone surrogate becomes an escape the core refuses, never an
    encoding error."""
    try:
        return json.dumps(value, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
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
        # Not what a WSGI server hands over: these characters (lone surrogates
        # included) become bytes outside ASCII, which the core refuses.
        return value.encode("utf-8", "surrogatepass")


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
