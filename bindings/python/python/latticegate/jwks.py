"""Remote JWK Sets: the issuer's public keys, fetched from its ``jwks_uri``,
cached, and fetched again when the issuer rotates its key.

>>> from latticegate import create_remote_jwk_set, jwt
>>> keys = create_remote_jwk_set("https://id.example.com/.well-known/jwks.json")
>>> # jwt.verify(token, keys, algorithms=["ML-DSA-65"], issuer=..., audience=...)

The rules are those of the npm package's ``createRemoteJwkSet`` and of
``latticegate-tower``'s ``RemoteJwks``, on the standard library
(``socket``, ``ssl`` and ``http.client``, no proxy):

- **https only.** ``http`` for exactly ``localhost``, ``127.0.0.0/8`` and
  ``[::1]``, and otherwise only with ``dangerously_allow_http=True``. No
  credentials in the URL. No redirects unless ``allow_redirects=True``, and
  then at most 5, each on the configured origin.
- **One fetch at a time**, however many threads (or coroutines) wait for it.
- **Cache.** A fetched set is used for ``max_age`` seconds (default 300) and
  never longer. In the last part of that time (from ``max_age - min(2 x
  cooldown, max_age / 2)``) one request refreshes it while the others keep
  using it.
- **Rotation.** A token whose key is not in the set makes it be fetched
  again, at most once per ``cooldown`` (default 30 s); failed fetches count
  toward the cool-down too.
- **One deadline.** ``timeout`` (default 5 s) bounds the whole exchange:
  connection, TLS handshake, request, headers, redirects and body. Before
  each blocking step the socket's timeout is set to the time left, and at
  the deadline the waiting thread shuts the socket down, which ends the
  worker thread that was reading it. Name resolution (DNS) cannot be
  interrupted: a worker stuck there is left to end on its own, and while
  any earlier worker of the set is still alive no new fetch starts (the
  request is answered 503), so a set never holds more than one thread or
  one socket.
- **Direct connections.** The key set is fetched from the issuer directly:
  no proxy setting is read (``HTTPS_PROXY``, the system's). TLS 1.3 at
  least, the system's certificate store, the host name checked, with a TLS
  context this set holds: code that changes the module defaults of ``ssl``
  changes nothing here.
- **Fail closed.** A fetch that fails, does not end by its deadline, answers anything but 200,
  sends more than 128 KiB (counted while reading) or more than 32 keys, is
  not a JSON object with a ``keys`` array, holds private or symmetric key
  material, or two keys with one ``kid``, leaves verification with
  ``ERR_JWKS_UNAVAILABLE`` or ``ERR_JWKS_INVALID`` (HTTP 503) when no current
  set is cached: never stale keys, never a token error. The document is
  checked by the Rust core.
- **No background work.** Nothing runs between requests.
- **Never stuck.** A request cancelled while it fetches (a client that
  disconnects, a timeout around the handler) leaves the fetch running for
  the others. A fetch that cannot start (no thread to be had) is a failed
  fetch. After ``fork`` (pre-fork servers), the child starts with the cached
  set and no fetch of its parent's.

``fetch`` replaces the HTTP client (for tests, a proxy, or your own client):
a function ``fetch(url, timeout) -> FetchResponse`` that does not follow
redirects and must itself end within ``timeout`` seconds. The size limit and
the deadline apply to what it returns; at the deadline the cache stops
waiting for it (it cannot be interrupted), and starts no new fetch while it
still runs.
"""

from __future__ import annotations

import asyncio
import contextvars
import http.client
import ipaddress
import json
import math
import os
import re
import socket
import ssl
import threading
import time
import urllib.parse
import weakref
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from . import _core
from .errors import LatticegateError, configuration_error

__all__ = [
    "MAX_JWKS_BYTES",
    "MAX_JWKS_KEYS",
    "Fetch",
    "FetchResponse",
    "RemoteJwkSet",
    "create_remote_jwk_set",
]

#: The largest JWK Set accepted, in bytes: 32 ML-DSA-87 keys with room to spare.
MAX_JWKS_BYTES = 131_072
#: The most keys a JWK Set may hold (of any algorithm).
MAX_JWKS_KEYS = 32
#: Redirects followed with ``allow_redirects=True``.
MAX_REDIRECTS = 5


@dataclass(frozen=True)
class FetchResponse:
    """What a ``fetch`` function returns: the status, the headers (only
    ``Location`` and ``Content-Length`` are read) and the body, as bytes or
    as chunks, which are read within the size and time limits."""

    status: int
    headers: Mapping[str, str]
    body: bytes | Iterable[bytes] = b""


#: ``fetch(url, timeout)``: GET ``url`` without following redirects, within
#: ``timeout`` seconds.
Fetch = Callable[[str, float], FetchResponse]


_ACCEPT = "application/jwk-set+json, application/json"


class _Abandoned(Exception):
    """The waiting side gave up on this exchange at its deadline."""


class _Exchange:
    """The sockets of one fetch, so that the waiting thread can shut them
    down at the deadline, which ends the worker blocked on them."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sockets: list[socket.socket] = []
        self.abandoned = False

    def register(self, sock: socket.socket) -> None:
        with self._lock:
            if self.abandoned:
                sock.close()
                raise _Abandoned
            self._sockets.append(sock)

    def check(self) -> None:
        if self.abandoned:
            raise _Abandoned

    def abort(self) -> None:
        with self._lock:
            self.abandoned = True
            sockets, self._sockets = self._sockets, []
        for sock in sockets:
            # shutdown() wakes a thread blocked in recv on this socket (or on
            # another descriptor of it); close() alone would not.
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()

    def release(self) -> None:
        with self._lock:
            sockets, self._sockets = self._sockets, []
        for sock in sockets:
            sock.close()


def _tls_context() -> ssl.SSLContext:
    """The TLS context of one key set: the system's certificate store, the
    host name checked, TLS 1.3 at least (as latticegate-tower's fetcher)."""
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    return context


@dataclass(frozen=True)
class _Snapshot:
    generation: int
    text: str


@dataclass
class _Attempt:
    """One fetch, shared by everyone who waits for it."""

    started: float
    #: Whether a thread has taken it on (under the set's lock).
    claimed: bool = False
    done: threading.Event = field(default_factory=threading.Event)
    snapshot: _Snapshot | None = None
    error: LatticegateError | None = None
    callbacks: list[Callable[[], None]] = field(default_factory=list)


def _left(deadline: float) -> float:
    """Seconds left before ``deadline``; past it, the exchange is over."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise _Abandoned
    return remaining


def _unavailable(message: str) -> LatticegateError:
    return LatticegateError("ERR_JWKS_UNAVAILABLE", message, "unavailable")


def _invalid(message: str) -> LatticegateError:
    return LatticegateError("ERR_JWKS_INVALID", message, "unavailable")


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _check_url(url: object, allow_http: bool, what: str) -> urllib.parse.SplitResult:
    if not isinstance(url, str):
        raise configuration_error(
            f'{what} must be a string such as "https://id.example.com/.well-known/jwks.json"'
        )
    if not url.isascii():
        raise configuration_error(
            f"{what} must be written in ASCII: a host name in its xn-- form, a path percent-encoded"
        )
    # Errors are raised outside the except blocks: a ValueError of urllib
    # quotes the URL, credentials included.
    parts: urllib.parse.SplitResult | None = None
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        pass
    # Python releases before gh-105704 was fixed read "[::1]x" as the host
    # "::1" and drop the rest: checked here, so that every version refuses it.
    if parts is not None and not _brackets_enclose_the_host(parts.netloc):
        parts = None
    if parts is None:
        raise configuration_error(
            f"{what} is not a valid URL (check the host name, and the brackets of an IPv6 address); write it "
            'in full, such as "https://id.example.com/.well-known/jwks.json"'
        )
    port_valid = True
    try:
        parts.port  # noqa: B018 - raises ValueError for a port out of range
    except ValueError:
        port_valid = False
    if not port_valid:
        raise configuration_error(f"{what} has a port that is not a number from 0 to 65535")
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise configuration_error(
            f"{what} {_display(parts)!r} is not an absolute https URL; write it in full, such as "
            '"https://id.example.com/.well-known/jwks.json"'
        )
    if parts.username is not None or parts.password is not None:
        raise configuration_error(f"{what} must not contain a user name or password; the JWK Set is public")
    if parts.scheme == "http" and not allow_http and not _is_loopback(parts.hostname):
        raise configuration_error(
            f"{what} {_display(parts)} uses http: anyone on the network path could replace the issuer's "
            "keys and sign tokens you would accept. Use https. (http is accepted for localhost, "
            "127.0.0.0/8 and [::1]. Only if this service and the issuer share a network you trust "
            "completely, there is dangerously_allow_http=True.)"
        )
    return parts._replace(fragment="")


def _brackets_enclose_the_host(netloc: str) -> bool:
    """Whether square brackets, if there are any, are around the whole host."""
    host = netloc.rpartition("@")[2]
    if "[" not in host and "]" not in host:
        return True
    return re.fullmatch(r"\[[^\[\]]*\](:[^\[\]]*)?", host) is not None


def _display(parts: urllib.parse.SplitResult) -> str:
    """The URL as messages show it: no user information, no query string."""
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    port = f":{parts.port}" if parts.port is not None else ""
    return f"{parts.scheme}://{host}{port}{parts.path}" + ("?…" if parts.query else "")


def _seconds(value: object, default: float, low: float, high: float, name: str, high_name: str = "") -> float:
    if value is None:
        if default > high:
            raise configuration_error(
                f"{high_name} is {high} s, less than the default {name} of {default} s; set {name} too"
            )
        return default
    if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(value):
        raise configuration_error(f"{name} must be a number of seconds, got {value!r}")
    if value <= 0 or value < low or value > high:
        bound = f"at least {low}" if low > 0 else "more than 0"
        extra = " (seconds, not milliseconds)" if value > high and value >= 1000 else ""
        raise configuration_error(
            f"{name} must be a number of seconds, {bound} and at most {high}"
            + (f" ({high_name})" if high_name else "")
            + f", got {value!r}{extra}"
        )
    return float(value)


#: Every live set, for the reset in a forked child.
_SETS: weakref.WeakSet[RemoteJwkSet] = weakref.WeakSet()


def _reset_after_fork() -> None:
    """In a forked child: only the thread that forked exists there, so a
    fetch the parent had running never ends, and a lock another thread held
    is never released. Each set gets a new lock and no fetch; what it had
    cached stays. This takes no lock, so it cannot wait for one that was held
    at the fork, and it runs before any other code of the child: a check of
    the process ID on each call would need a lock itself."""
    for one in list(_SETS):
        one._forked()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_after_fork)


class RemoteJwkSet:
    """An issuer's JWK Set, fetched from its URL and cached: a key source
    for :func:`latticegate.jwt.verify` and :func:`latticegate.create_authenticator`.
    Thread-safe; share one per issuer. Make it with :func:`create_remote_jwk_set`.
    """

    url: str
    cooldown: float

    def __init__(
        self,
        url: str,
        *,
        max_age: float | None = None,
        cooldown: float | None = None,
        timeout: float | None = None,
        allow_redirects: bool = False,
        dangerously_allow_http: bool = False,
        fetch: Fetch | None = None,
        now: Callable[[], float] | None = None,
        on_error: Callable[[LatticegateError], object] | None = None,
    ) -> None:
        for flag, value in (
            ("allow_redirects", allow_redirects),
            ("dangerously_allow_http", dangerously_allow_http),
        ):
            if not isinstance(value, bool):
                raise configuration_error(f"{flag} must be True or False")
        parts = _check_url(url, dangerously_allow_http, "the JWK Set URL")
        self._parts = parts
        self.url = parts.geturl()
        self._shown = _display(parts)
        self._allow_http = dangerously_allow_http
        self._allow_redirects = allow_redirects
        self.max_age = _seconds(max_age, 300, 1, 86_400, "max_age")
        # At least a second, or tokens with made-up key IDs could make it fetch
        # many times a second; at most five minutes.
        self.cooldown = _seconds(
            cooldown, 30, 1, min(self.max_age, 300), "cooldown", "max_age" if self.max_age < 300 else ""
        )
        # At most the cool-down, so that one fetch is over before the next may start.
        self.timeout = _seconds(timeout, 5, 0, self.cooldown, "timeout", "cooldown")
        if fetch is not None and not callable(fetch):
            raise configuration_error("fetch must be a function fetch(url, timeout) -> FetchResponse")
        if now is not None and not callable(now):
            raise configuration_error("now must be a function that returns seconds, like time.monotonic")
        if on_error is not None and not callable(on_error):
            raise configuration_error("on_error must be a function")
        self._fetch: Fetch | None = fetch
        self._tls = _tls_context()
        self._worker: threading.Thread | None = None
        # Set by the worker when it has finished with its sockets: a thread
        # can still be alive for a moment after that.
        self._worker_done: threading.Event | None = None
        self._clock: Callable[[], float] = now or time.monotonic
        self._on_error = on_error
        self._refresh_after = self.max_age - min(2 * self.cooldown, self.max_age / 2)
        self._lock = threading.Lock()
        self._cached: tuple[_Snapshot, float] | None = None
        self._inflight: _Attempt | None = None
        self._blocked_until = -math.inf
        self._last_failure: LatticegateError | None = None
        self._generation = 0
        _SETS.add(self)

    def _forked(self) -> None:
        self._lock = threading.Lock()
        self._inflight = None
        self._worker = None
        self._worker_done = None

    def __repr__(self) -> str:
        return f"RemoteJwkSet({self._shown!r})"

    # -- what verifiers call -------------------------------------------------

    def current(self) -> dict[str, Any]:
        """The JWK Set to verify with now, fetching it if needed. Raises
        ``ERR_JWKS_UNAVAILABLE`` or ``ERR_JWKS_INVALID``."""
        return dict(json.loads(self._snapshot().text))

    async def current_async(self) -> dict[str, Any]:
        """:meth:`current`, with the fetch in a worker thread."""
        return dict(json.loads((await self._snapshot_async()).text))

    def _now(self) -> float:
        value = self._clock()
        if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(value):
            raise LatticegateError(
                "ERR_INTERNAL", "now returned something other than a finite number", "internal"
            )
        return float(value)

    def _is_current(self, t: float) -> bool:
        """Under the lock: whether the cached set may be used at ``t``. A
        negative age (the clock went back) is not a known age: fetch again."""
        return self._cached is not None and 0 <= t - self._cached[1] < self.max_age

    def _is_blocked(self, t: float) -> bool:
        """Under the lock: whether the cool-down forbids a fetch at ``t``. It
        never lasts more than one cool-down from now, even if the clock went
        back since it was set."""
        self._blocked_until = min(self._blocked_until, t + self.cooldown)
        return t < self._blocked_until

    def _plan_current(self) -> tuple[_Snapshot | None, _Attempt | None, bool, bool]:
        """Under the lock: the snapshot to use, or the attempt to run (owner)
        or join, and whether it is an early refresh."""
        t = self._now()
        if self._cached is not None and self._is_current(t):
            snapshot, fetched_at = self._cached
            if self._inflight is None and t - fetched_at >= self._refresh_after and not self._is_blocked(t):
                return None, self._begin(t, unknown_kid=False), True, True
            return snapshot, None, False, False
        if self._inflight is not None:
            return None, self._inflight, False, False
        if self._last_failure is not None and self._is_blocked(t):
            wait = math.ceil(self._blocked_until - t)
            raise _unavailable(f"{self._last_failure.message} (not retried for another {wait} s)")
        return None, self._begin(t, unknown_kid=False), True, False

    def _snapshot(self) -> _Snapshot:
        with self._lock:
            snapshot, attempt, owner, early = self._plan_current()
        if snapshot is not None:
            return snapshot
        assert attempt is not None
        if owner:
            self._run(attempt)
        else:
            self._join(attempt)
        return self._settle(attempt, early)

    async def _snapshot_async(self) -> _Snapshot:
        with self._lock:
            snapshot, attempt, owner, early = self._plan_current()
        if snapshot is not None:
            return snapshot
        assert attempt is not None
        if owner:
            await self._run_async(attempt)
        else:
            await self._join_async(attempt)
        return self._settle(attempt, early)

    def _settle(self, attempt: _Attempt, early: bool) -> _Snapshot:
        if attempt.snapshot is not None:
            return attempt.snapshot
        if early:
            # A failed early refresh: the set is used only if it is still
            # current now, after the wait; never past max_age.
            with self._lock:
                if self._cached is not None and self._is_current(self._now()):
                    return self._cached[0]
        assert attempt.error is not None
        raise attempt.error

    def _plan_refresh(self, seen: _Snapshot) -> tuple[_Snapshot | None, _Attempt | None, bool]:
        if self._cached is not None and self._cached[0] is not seen:
            return self._cached[0], None, False
        if self._inflight is not None:
            return None, self._inflight, False
        t = self._now()
        if self._is_blocked(t):
            return seen, None, False
        return None, self._begin(t, unknown_kid=True), True

    def _refresh(self, seen: _Snapshot) -> _Snapshot:
        """A token named a key that ``seen`` lacks: a newer snapshot within
        the rate limits, or ``seen`` (also when that refetch fails)."""
        with self._lock:
            snapshot, attempt, owner = self._plan_refresh(seen)
        if snapshot is not None:
            return snapshot
        assert attempt is not None
        if owner:
            self._run(attempt)
        else:
            try:
                self._join(attempt)
            except LatticegateError:
                return seen
        return attempt.snapshot or seen

    async def _refresh_async(self, seen: _Snapshot) -> _Snapshot:
        with self._lock:
            snapshot, attempt, owner = self._plan_refresh(seen)
        if snapshot is not None:
            return snapshot
        assert attempt is not None
        if owner:
            await self._run_async(attempt)
        else:
            try:
                await self._join_async(attempt)
            except LatticegateError:
                return seen
        return attempt.snapshot or seen

    def _retry_after(self) -> int:
        """Whole seconds until the next fetch attempt is allowed: at least 1,
        and never more than the cool-down."""
        whole = math.ceil(self.cooldown)
        with self._lock:
            if self._blocked_until == -math.inf:
                return whole
            # ``(t + cooldown) - t`` can exceed the cool-down by a rounding
            # error while the clock has not moved (a coarse clock stands still
            # for milliseconds), and rounding up would then add a second.
            return max(1, min(whole, math.ceil(self._blocked_until - self._now())))

    # -- the fetch -------------------------------------------------------------

    def _begin(self, t: float, *, unknown_kid: bool) -> _Attempt:
        if unknown_kid:
            self._blocked_until = t + self.cooldown
        attempt = _Attempt(started=t)
        self._inflight = attempt
        return attempt

    async def _run_async(self, attempt: _Attempt) -> None:
        """:meth:`_run` in a worker thread. The fetch belongs to everyone who
        waits for it, so cancelling this request does not cancel it: a queued
        job that is cancelled never runs, and its attempt would never end.
        ``run_in_executor`` rather than ``to_thread``, whose task the end of
        ``asyncio.run`` cancels."""
        context = contextvars.copy_context()
        refused = ""
        try:
            running = asyncio.get_running_loop().run_in_executor(None, context.run, self._run, attempt)
        except Exception as error:  # noqa: BLE001 - whatever executor the application installed
            refused = type(error).__name__
        if not refused:
            await asyncio.shield(running)
        elif not self._abandon(
            attempt,
            f"the JWK Set at {self._shown} was not fetched: this process could not start a thread for it "
            f"({refused}); check its thread and memory limits, and that it is not shutting down",
        ):
            # A pool can queue the job, then fail to start a thread for it; an
            # older thread of the pool may have taken it since.
            await self._join_async(attempt)

    def _claim(self, attempt: _Attempt) -> bool:
        with self._lock:
            if attempt.claimed:
                return False
            attempt.claimed = True
            return True

    def _abandon(self, attempt: _Attempt, why: str) -> bool:
        """Ends an attempt no thread has taken on, as a failed fetch."""
        if not self._claim(attempt):
            return False
        try:
            self._failed(attempt, _unavailable(why))
        finally:
            self._finish(attempt)
        return True

    def _run(self, attempt: _Attempt) -> None:
        if not self._claim(attempt):
            return
        try:
            text = self._download()
        except LatticegateError as error:
            self._failed(attempt, error)
        except Exception as error:  # noqa: BLE001 - a broken fetch function must not break the cache
            self._failed(
                attempt,
                _unavailable(
                    f"GET {self._shown} failed ({type(error).__name__}); check that the issuer is reachable from this server"
                ),
            )
        else:
            with self._lock:
                self._generation += 1
                snapshot = _Snapshot(self._generation, text)
                self._cached = (snapshot, attempt.started)
                self._last_failure = None
                attempt.snapshot = snapshot
        finally:
            self._finish(attempt)

    def _finish(self, attempt: _Attempt) -> None:
        with self._lock:
            if self._inflight is attempt:
                self._inflight = None
            if attempt.snapshot is None and attempt.error is None:
                # The thread was interrupted (KeyboardInterrupt, SystemExit).
                attempt.error = _unavailable(
                    f"the fetch of the JWK Set at {self._shown} was interrupted; the next request fetches it again"
                )
            callbacks = list(attempt.callbacks)
            attempt.done.set()
        for callback in callbacks:
            # One waiter whose event loop is gone must not keep the others
            # waiting, nor reach the thread that ran the fetch.
            try:
                callback()
            except Exception:  # noqa: BLE001, S110
                pass

    def _failed(self, attempt: _Attempt, error: LatticegateError) -> None:
        with self._lock:
            # A failed or refused fetch never replaces the cached set; it
            # counts toward the cool-down.
            self._blocked_until = max(self._blocked_until, attempt.started + self.cooldown)
            self._last_failure = error
            attempt.error = error
            t = self._now()
            self._blocked_until = min(self._blocked_until, t + self.cooldown)
            still_current = self._is_current(t)
        if still_current and self._on_error is not None:
            try:
                self._on_error(error)
            except Exception:  # noqa: BLE001, S110 - a logging hook must not change what verification sees
                pass

    def _join(self, attempt: _Attempt) -> None:
        if not attempt.done.wait(self.timeout + 5):
            raise self._overdue(attempt)

    def _overdue(self, attempt: _Attempt) -> LatticegateError:
        """The error of a waiter whose attempt did not end in time. An attempt
        no thread has taken on (its executor dropped it) is ended here, so
        that a later request can fetch."""
        why = (
            f"the JWK Set at {self._shown} did not arrive within {self.timeout:g} s; check that the issuer is "
            "reachable from this server"
        )
        self._abandon(attempt, why)
        return _unavailable(why)

    async def _join_async(self, attempt: _Attempt) -> None:
        loop = asyncio.get_running_loop()
        future: asyncio.Future[None] = loop.create_future()

        def resolve() -> None:
            if not future.done():
                future.set_result(None)

        def wake() -> None:
            try:
                loop.call_soon_threadsafe(resolve)
            except RuntimeError:  # the waiter's event loop is closed
                pass

        with self._lock:
            if attempt.done.is_set():
                return
            attempt.callbacks.append(wake)
        try:
            await asyncio.wait_for(future, self.timeout + 5)
        except TimeoutError:
            raise self._overdue(attempt) from None
        finally:
            with self._lock:
                if wake in attempt.callbacks:
                    attempt.callbacks.remove(wake)

    def _download(self) -> str:
        """Fetches, bounds and checks the set by one deadline, in a worker
        thread. At the deadline the waiting thread shuts the worker's socket
        down; while an earlier worker of this set is alive (one abandoned in
        name resolution, or a ``fetch`` function that does not end), no new
        one starts."""
        box: dict[str, Any] = {}
        finished = threading.Event()
        exchange = _Exchange()
        deadline = time.monotonic() + self.timeout

        def work() -> None:
            try:
                box["text"] = self._fetch_and_parse(deadline, exchange)
            except BaseException as error:  # noqa: BLE001 - handed to the waiting thread
                box["error"] = error
            finally:
                exchange.release()
                finished.set()

        with self._lock:
            if self._worker_done is not None and not self._worker_done.is_set():
                raise _unavailable(
                    f"an earlier fetch of the JWK Set at {self._shown} has not ended yet (it did not finish by "
                    "its deadline and is waiting on the network); no other fetch starts until it does. Check "
                    "that the issuer, and its DNS, are reachable from this server"
                )
            worker = threading.Thread(target=work, name="latticegate-jwks-fetch", daemon=True)
            self._worker, self._worker_done = worker, finished
        refused = ""
        try:
            worker.start()
        except Exception as error:  # noqa: BLE001 - "can't start new thread", or no memory for one
            refused = type(error).__name__
        if refused:
            # Nothing runs, so nothing would ever set `finished`.
            with self._lock:
                if self._worker is worker:
                    self._worker = self._worker_done = None
            raise _unavailable(
                f"the JWK Set at {self._shown} was not fetched: this process could not start a thread for it "
                f"({refused}); check its thread and memory limits"
            )
        if not finished.wait(max(0.0, deadline - time.monotonic())):
            exchange.abort()
            raise _unavailable(
                f"the JWK Set at {self._shown} did not arrive within {self.timeout:g} s; check that the "
                "issuer is reachable from this server"
            )
        if "error" in box:
            cause = box["error"]
            if isinstance(cause, LatticegateError):
                raise cause
            if isinstance(cause, _Abandoned | TimeoutError | socket.timeout):
                raise _unavailable(
                    f"the JWK Set at {self._shown} did not arrive within {self.timeout:g} s; check that the "
                    "issuer is reachable from this server"
                )
            raise _unavailable(
                f"GET {self._shown} failed ({type(cause).__name__}: {_redact(str(cause))}); check that the "
                "issuer is reachable from this server"
            )
        return str(box["text"])

    def _fetch_and_parse(self, deadline: float, exchange: _Exchange) -> str:
        parts = self._parts
        for hop in range(MAX_REDIRECTS + 1):
            body: bytes | Iterable[bytes]
            if self._fetch is None:
                status, headers, body = self._direct_get(parts, deadline, exchange)
            else:
                response = self._fetch(parts.geturl(), _left(deadline))
                status = int(response.status)
                headers = {str(name).lower(): str(value) for name, value in dict(response.headers).items()}
                body = response.body
            if status in (301, 302, 303, 307, 308):
                if not self._allow_redirects:
                    raise _unavailable(
                        f"GET {_display(parts)} answered with a redirect; configure the final URL of the JWK "
                        "Set (where the redirect leads). Only if this issuer must be reached through a "
                        "redirect on its own origin, set allow_redirects=True"
                    )
                if hop == MAX_REDIRECTS:
                    raise _unavailable(f"GET {self._shown} redirected more than {MAX_REDIRECTS} times")
                parts = self._redirect_target(parts, headers.get("location"))
                continue
            if status != 200:
                raise _unavailable(
                    f"GET {_display(parts)} answered {status} instead of 200; check the URL and the issuer"
                )
            length = headers.get("content-length")
            if length is not None and length.isdigit() and int(length) > MAX_JWKS_BYTES:
                raise _invalid(f"the JWK Set at {self._shown} is larger than {MAX_JWKS_BYTES} bytes")
            data = self._read(body, deadline, exchange)
            return _core.parse_jwk_set(data, MAX_JWKS_KEYS, self._shown)
        raise _unavailable(f"GET {self._shown} redirected more than {MAX_REDIRECTS} times")

    def _too_large(self) -> LatticegateError:
        return _invalid(
            f"the JWK Set at {self._shown} is larger than {MAX_JWKS_BYTES} bytes; check that the URL is the "
            "issuer's jwks_uri and that the issuer publishes only its current keys"
        )

    def _read(self, body: bytes | Iterable[bytes], deadline: float, exchange: _Exchange) -> bytes:
        if isinstance(body, bytes | bytearray):
            if len(body) > MAX_JWKS_BYTES:
                raise self._too_large()
            return bytes(body)
        collected = bytearray()
        for chunk in body:
            exchange.check()
            _left(deadline)
            collected += chunk
            if len(collected) > MAX_JWKS_BYTES:
                raise self._too_large()
        return bytes(collected)

    def _direct_get(
        self, parts: urllib.parse.SplitResult, deadline: float, exchange: _Exchange
    ) -> tuple[int, dict[str, str], bytes]:
        """One GET on a connection of its own: no proxy, no redirect
        followed, the socket's timeout set to the time left before each
        blocking step, and every socket registered with ``exchange``."""
        host = parts.hostname or ""
        tls = parts.scheme == "https"
        port = parts.port or (443 if tls else 80)
        # Name resolution cannot be interrupted; see _download.
        addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        exchange.check()
        raw: socket.socket | None = None
        failure: OSError | None = None
        for family, kind, proto, _name, address in addresses:
            candidate = socket.socket(family, kind, proto)
            exchange.register(candidate)
            try:
                candidate.settimeout(_left(deadline))
                candidate.connect(address)
            except OSError as error:
                failure = error
                continue
            raw = candidate
            break
        if raw is None:
            raise failure or OSError(f"no address for {host}")
        # A second descriptor of the same socket: shutting it down at the
        # deadline also wakes a read through the TLS layer.
        exchange.register(raw.dup())
        connection: socket.socket = raw
        if tls:
            raw.settimeout(_left(deadline))
            connection = self._tls.wrap_socket(raw, server_hostname=host)
            exchange.register(connection)
        client = http.client.HTTPConnection(host, port)
        client.sock = connection  # used as it is: HTTPConnection never connects by itself here
        response: http.client.HTTPResponse | None = None
        try:
            target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
            connection.settimeout(_left(deadline))
            client.putrequest("GET", target, skip_accept_encoding=True)
            client.putheader("Accept", _ACCEPT)
            client.putheader("User-Agent", f"latticegate-python/{_core.__version__}")
            client.endheaders()
            connection.settimeout(_left(deadline))
            # Read here rather than through getresponse(), which may close the
            # socket whose timeout each read below sets.
            response = http.client.HTTPResponse(connection, method="GET")
            response.begin()
            status = response.status
            headers = {name.lower(): value for name, value in response.getheaders()}
            if status != 200:
                return status, headers, b""
            length = headers.get("content-length")
            if length is not None and length.isdigit() and int(length) > MAX_JWKS_BYTES:
                raise self._too_large()
            collected = bytearray()
            while True:
                connection.settimeout(_left(deadline))
                chunk = response.read(16_384)
                if not chunk:
                    break
                collected += chunk
                if len(collected) > MAX_JWKS_BYTES:
                    raise self._too_large()
            return status, headers, bytes(collected)
        finally:
            if response is not None:
                response.close()
            client.close()

    def _redirect_target(
        self, current: urllib.parse.SplitResult, location: str | None
    ) -> urllib.parse.SplitResult:
        if not location:
            raise _unavailable(f"GET {_display(current)} answered a redirect without a Location header")
        target = urllib.parse.urlsplit(urllib.parse.urljoin(current.geturl(), location))
        origin = (self._parts.scheme, self._parts.hostname, self._parts.port)
        if (target.scheme, target.hostname, target.port) != origin or target.username or target.password:
            raise _unavailable(
                f"the redirect of the JWK Set URL to {_display(target)} was not followed: it leaves the "
                f"configured origin {_display(self._parts._replace(path='', query=''))}; configure the final "
                "https URL"
            )
        return target._replace(fragment="")


def _redact(text: str) -> str:
    """An error text without URLs' query strings and user information."""
    words = []
    for word in text.split():
        if "://" not in word:
            words.append(word)
            continue
        parts = urllib.parse.urlsplit(word.strip("'\"<>()"))
        words.append(_display(parts) if parts.scheme and parts.hostname else "<URL>")
    return " ".join(words)[:200]


def create_remote_jwk_set(
    url: str,
    *,
    max_age: float | None = None,
    cooldown: float | None = None,
    timeout: float | None = None,
    allow_redirects: bool = False,
    dangerously_allow_http: bool = False,
    fetch: Fetch | None = None,
    now: Callable[[], float] | None = None,
    on_error: Callable[[LatticegateError], object] | None = None,
) -> RemoteJwkSet:
    """A key source that fetches the issuer's JWK Set from ``url``, caches it,
    and fetches it again when a token names a key it does not have. Every
    duration is in seconds. Creating it fetches nothing; the first
    verification does. Raises ``ERR_CONFIGURATION`` at once for a URL or an
    option that is not allowed.

    ``now`` (a monotonic clock in seconds, default ``time.monotonic``) and
    ``fetch`` are for tests and custom HTTP clients; ``on_error`` hears of a
    refetch that fails while the cached set is still in use (no verification
    reports that one)."""
    return RemoteJwkSet(
        url,
        max_age=max_age,
        cooldown=cooldown,
        timeout=timeout,
        allow_redirects=allow_redirects,
        dangerously_allow_http=dangerously_allow_http,
        fetch=fetch,
        now=now,
        on_error=on_error,
    )
