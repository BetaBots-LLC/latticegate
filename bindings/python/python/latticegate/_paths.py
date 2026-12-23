"""Which requests a path option (``paths``, Django's ``PATHS``) protects.
Not public API.

A middleware sees the path before the router does, and routers and servers
read one path in different ways: gunicorn hands on ``//api/orders`` as sent,
and Werkzeug then routes it as ``/api/orders``. A plain ``startswith`` on
the raw path would let that request through without a token. So a request is
protected when *any* reading of its path falls under a prefix. A reading no
router uses costs a needless 401; a missed one would cost the protection.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from string import ascii_lowercase, ascii_uppercase
from urllib.parse import unquote

from .errors import configuration_error

#: Percent-decoding rounds tried before a path counts as protected.
MAX_DECODINGS = 8
#: Distinct readings looked at before a path counts as protected: it bounds
#: the work a made-up path can cause.
MAX_READINGS = 64

_SLASHES = re.compile("/{2,}")
_ASCII_LOWER = str.maketrans(ascii_uppercase, ascii_lowercase)


def _resolved(path: str) -> str:
    """``path`` with its ``.`` and ``..`` segments resolved (RFC 3986,
    Section 5.2.4)."""
    out: list[str] = []
    segments = path.split("/")
    for segment in segments:
        if segment == "..":
            if len(out) > 1:
                out.pop()
        elif segment != ".":
            out.append(segment)
    if segments[-1] in (".", ".."):
        out.append("")
    return "/".join(out)


def _spellings(path: str) -> Iterable[str]:
    """The readings of ``path`` without percent-decoding."""
    for text in {path, path.replace("\\", "/")}:
        rooted = "/" + text.lstrip("/")
        for form in (text, rooted, _SLASHES.sub("/", rooted)):
            yield form
            if "." in form:
                resolved = _resolved(form)
                yield resolved
                yield "/" + resolved.lstrip("/")


class PathGate:
    """The prefixes of a path option, checked once, and the decision for each
    request. ``None`` and a prefix of ``"/"`` protect every request, whatever
    its path looks like."""

    __slots__ = ("_bare", "_everything", "_lowered", "prefixes")

    def __init__(self, paths: object, what: str) -> None:
        if paths is None:
            paths = ("/",)
        example = 'such as ["/api/"]'
        if isinstance(paths, str | bytes) or not isinstance(paths, Iterable):
            raise configuration_error(f"{what} must be a list of path prefixes, {example}")
        # Read once: a generator would be empty the second time.
        prefixes = tuple(paths)
        if not all(isinstance(prefix, str) and prefix.startswith("/") for prefix in prefixes):
            raise configuration_error(
                f'{what} must be a list of path prefixes that each start with "/", {example}'
            )
        if not prefixes:
            raise configuration_error(
                f"{what} is empty, so no request would be protected; list the path prefixes to protect, "
                f"{example}, or leave the option out to protect every request"
            )
        for prefix in prefixes:
            if "*" in prefix:
                raise configuration_error(
                    f'{what} takes path prefixes, not patterns, and {prefix!r} contains "*"; write the part '
                    f"before it, {example}, which protects everything under it"
                )
        self.prefixes: tuple[str, ...] = prefixes
        self._everything = any(not prefix.strip("/") for prefix in prefixes)
        self._lowered = tuple(prefix.translate(_ASCII_LOWER) for prefix in prefixes)
        self._bare = frozenset(prefix.rstrip("/") for prefix in self._lowered)

    def _under(self, path: str) -> bool:
        lowered = path.translate(_ASCII_LOWER)
        return lowered.startswith(self._lowered) or lowered in self._bare

    def covers(self, path: object) -> bool:
        """Whether a request for ``path`` needs a token."""
        if self._everything or not isinstance(path, str):
            return True
        starts = {path}
        try:
            # WSGI hands the path's bytes over as Latin-1 (PEP 3333); a prefix
            # is written as the text those bytes mean.
            starts.add(path.encode("latin-1").decode("utf-8"))
        except UnicodeError:
            pass
        seen: set[str] = set()
        for _ in range(MAX_DECODINGS + 1):
            readings = {form for start in starts for form in _spellings(start)} - seen
            if any(self._under(form) for form in readings):
                return True
            seen |= readings
            if len(seen) > MAX_READINGS:
                return True
            starts = {decoded for form in readings if (decoded := unquote(form)) != form} - seen
            if not starts:
                return False
        return True
