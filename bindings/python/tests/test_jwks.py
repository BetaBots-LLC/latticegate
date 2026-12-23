"""The remote JWK Set cache, against the situations the npm package's
test/jwks.test.ts covers: one fetch however many wait, the cache and its
lifetime, the early refresh, the rotation refetch and its cool-down, fail
closed, the size, time, key-count and content limits, redirects, http, and a
real server."""

from __future__ import annotations

import asyncio
import concurrent.futures
import functools
import http.server
import json
import os
import signal
import threading
import time
from collections.abc import Callable, Iterator
from typing import Any

import pytest

from latticegate import LatticegateError, create_authenticator, create_remote_jwk_set, jwk, jwt
from latticegate.auth import AuthFailure, AuthResult
from latticegate.jwks import MAX_JWKS_BYTES, FetchResponse

URL = "https://issuer.example/.well-known/jwks.json"
ISSUER = "https://issuer.example"


class Issuer:
    """An issuer's keys and its JWK Set endpoint, with a controllable clock."""

    def __init__(self) -> None:
        self.key = jwk.generate()
        self.keys = [self.key]
        self.fetches = 0
        self.now = 1000.0
        self.status = 200
        self.raise_error: BaseException | None = None
        self.body: Any = None
        self.delay = 0.0
        self.lock = threading.Lock()

    def document(self) -> bytes:
        return json.dumps(jwk.key_set([jwk.to_public(k) for k in self.keys])).encode()

    def fetch(self, url: str, timeout: float) -> FetchResponse:
        with self.lock:
            self.fetches += 1
        if self.delay:
            time.sleep(self.delay)
        if self.raise_error is not None:
            raise self.raise_error
        return FetchResponse(self.status, {}, self.body if self.body is not None else self.document())

    def clock(self) -> float:
        return self.now

    def remote(self, **options: Any) -> Any:
        options.setdefault("fetch", self.fetch)
        options.setdefault("now", self.clock)
        return create_remote_jwk_set(URL, **options)

    def token(self, key: Any = None, **claims: Any) -> str:
        return jwt.sign(
            {"iss": ISSUER, "sub": "alice", "aud": "api", **claims}, key or self.key, type="at+jwt"
        )


def verify(token: str, keys: Any) -> Any:
    return jwt.verify(
        token, keys, algorithms=["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"], issuer=ISSUER, audience="api"
    )


def code_of(work: Callable[[], object]) -> str:
    with pytest.raises(LatticegateError) as caught:
        work()
    return caught.value.code


def in_threads(n: int, work: Callable[[], Any]) -> list[Any]:
    results: list[Any] = [None] * n
    barrier = threading.Barrier(n)

    def run(i: int) -> None:
        barrier.wait()
        try:
            results[i] = work()
        except Exception as error:
            results[i] = error

    threads = [threading.Thread(target=run, args=(i,)) for i in range(n)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    return results


@pytest.fixture
def issuer() -> Iterator[Issuer]:
    yield Issuer()


def test_concurrent_cold_requests_make_one_fetch(issuer: Issuer) -> None:
    issuer.delay = 0.2
    keys = issuer.remote()
    token = issuer.token()
    results = in_threads(20, lambda: verify(token, keys).claims["sub"])
    assert results == ["alice"] * 20
    assert issuer.fetches == 1


def test_concurrent_coroutines_share_one_fetch_off_the_event_loop(issuer: Issuer) -> None:
    issuer.delay = 0.2
    keys = issuer.remote()
    auth = create_authenticator(issuer=ISSUER, audience="api", keys=keys, typ="at+jwt")
    token = issuer.token()
    ticks = 0

    async def ticker() -> None:
        nonlocal ticks
        for _ in range(10):
            ticks += 1
            await asyncio.sleep(0.01)

    async def main() -> list[Any]:
        tick = asyncio.create_task(ticker())
        results = await asyncio.gather(*(auth.check_async([f"Bearer {token}"]) for _ in range(20)))
        await tick
        return results

    results = asyncio.run(main())
    assert all(isinstance(r, AuthResult) for r in results)
    assert issuer.fetches == 1
    assert ticks == 10, "the event loop kept running during the fetch"


def test_later_requests_use_the_cache_while_it_is_fresh(issuer: Issuer) -> None:
    keys = issuer.remote()
    token = issuer.token()
    for _ in range(5):
        verify(token, keys)
        issuer.now += 50
    assert issuer.fetches == 1


def test_current_exposes_the_validated_public_set(issuer: Issuer) -> None:
    keys = issuer.remote()
    current = keys.current()
    assert [k["kid"] for k in current["keys"]] == [issuer.key.kid]
    assert all("priv" not in k for k in current["keys"])


def test_a_flood_of_made_up_kids_makes_one_fetch_per_cooldown(issuer: Issuer) -> None:
    keys = issuer.remote()
    stranger = jwk.generate()
    verify(issuer.token(), keys)
    for _ in range(50):
        assert code_of(lambda: verify(issuer.token(stranger), keys)) == "ERR_JWT_KEY_NOT_FOUND"
    assert issuer.fetches == 2  # the first load, and one refetch for the unknown kid
    issuer.now += 31
    for _ in range(50):
        assert code_of(lambda: verify(issuer.token(stranger), keys)) == "ERR_JWT_KEY_NOT_FOUND"
    assert issuer.fetches == 3


def test_tokens_of_another_issuer_or_algorithm_never_cause_a_fetch(issuer: Issuer) -> None:
    keys = issuer.remote()
    auth = create_authenticator(issuer=ISSUER, audience="api", keys=keys, algorithms=["ML-DSA-65"])
    other = jwt.sign({"iss": "https://evil.example", "sub": "x", "aud": "api"}, jwk.generate(), type="at+jwt")
    eighty_seven = issuer.token(jwk.generate("ML-DSA-87"))
    assert auth.check([f"Bearer {issuer.token()}"]).__class__ is AuthResult
    for token, code in ((other, "ERR_JWT_UNKNOWN_ISSUER"), (eighty_seven, "ERR_JWT_ALGORITHM_NOT_ALLOWED")):
        outcome = auth.check([f"Bearer {token}"])
        assert isinstance(outcome, AuthFailure)
        assert outcome.code == code
    assert issuer.fetches == 1


def test_picks_up_a_rotated_key_with_one_refetch(issuer: Issuer) -> None:
    keys = issuer.remote()
    old = issuer.token()
    verify(old, keys)
    rotated = jwk.generate()
    issuer.keys = [rotated, issuer.key]
    assert verify(issuer.token(rotated), keys).key_id == rotated.kid
    assert issuer.fetches == 2
    verify(old, keys)
    assert issuer.fetches == 2


def test_concurrent_tokens_of_a_just_rotated_key_wait_for_one_refetch(issuer: Issuer) -> None:
    keys = issuer.remote()
    verify(issuer.token(), keys)
    rotated = jwk.generate()
    issuer.keys = [rotated]
    issuer.delay = 0.2
    token = issuer.token(rotated)
    results = in_threads(20, lambda: verify(token, keys).key_id)
    assert results == [rotated.kid] * 20
    assert issuer.fetches == 2


def test_cached_keys_never_wait_behind_a_refetch_nor_get_503_in_the_cooldown(issuer: Issuer) -> None:
    keys = issuer.remote()
    good = issuer.token()
    verify(good, keys)
    issuer.raise_error = OSError("down")
    assert code_of(lambda: verify(issuer.token(jwk.generate()), keys)) == "ERR_JWT_KEY_NOT_FOUND"
    assert verify(good, keys).claims["sub"] == "alice"


def test_a_successful_scheduled_fetch_does_not_start_a_cooldown(issuer: Issuer) -> None:
    keys = issuer.remote()
    verify(issuer.token(), keys)
    rotated = jwk.generate()
    issuer.keys = [rotated]
    assert verify(issuer.token(rotated), keys).key_id == rotated.kid
    assert issuer.fetches == 2


def test_a_fetch_that_raises_or_a_body_that_fails_does_not_poison_the_shared_attempt(issuer: Issuer) -> None:
    keys = issuer.remote()
    issuer.raise_error = RuntimeError("boom")
    assert code_of(keys.current) == "ERR_JWKS_UNAVAILABLE"
    issuer.raise_error = None

    def failing() -> Iterator[bytes]:
        yield b'{"keys": ['
        raise OSError("connection reset")

    issuer.body = failing()
    issuer.now += 31
    assert code_of(keys.current) == "ERR_JWKS_UNAVAILABLE"
    issuer.body = None
    issuer.now += 31
    assert keys.current()["keys"][0]["kid"] == issuer.key.kid


def test_a_refused_refetch_never_replaces_the_cached_set_and_is_reported(issuer: Issuer) -> None:
    reported: list[str] = []
    keys = issuer.remote(on_error=lambda error: reported.append(error.code))
    good = issuer.token()
    verify(good, keys)
    issuer.body = b'{"keys": "not a list"}'
    rotated = jwk.generate()
    assert code_of(lambda: verify(issuer.token(rotated), keys)) == "ERR_JWT_KEY_NOT_FOUND"
    assert reported == ["ERR_JWKS_INVALID"]
    assert verify(good, keys).claims["sub"] == "alice"
    issuer.body = None
    issuer.keys = [rotated, issuer.key]
    issuer.now += 31
    assert verify(issuer.token(rotated), keys).key_id == rotated.kid


def test_never_shows_a_query_string_or_user_information() -> None:
    def fetch(url: str, timeout: float) -> FetchResponse:
        raise OSError(f"cannot reach {url}")

    keys = create_remote_jwk_set("https://issuer.example/jwks.json?api_key=secret-value", fetch=fetch)
    with pytest.raises(LatticegateError) as caught:
        keys.current()
    assert "secret-value" not in str(caught.value)
    assert "?…" in str(caught.value)
    assert "secret-value" not in repr(keys)
    with pytest.raises(LatticegateError) as config:
        create_remote_jwk_set("https://user:hunter2@issuer.example/jwks.json")
    assert config.value.code == "ERR_CONFIGURATION"
    assert "hunter2" not in str(config.value)


def test_retry_after_never_exceeds_the_cooldown_on_a_clock_that_stands_still(
    issuer: Issuer,
) -> None:
    # At 1000.4, (t + 30.0) - t is a rounding error above 30 in binary
    # floating point; rounded up, that would be 31 seconds.
    issuer.now = 1000.4
    assert (issuer.now + 30.0) - issuer.now > 30.0
    issuer.status = 502
    keys = issuer.remote()
    assert code_of(keys.current) == "ERR_JWKS_UNAVAILABLE"
    assert keys._retry_after() == 30


def test_a_failing_issuer_gets_one_fetch_then_none_within_the_cooldown(issuer: Issuer) -> None:
    issuer.status = 502
    issuer.delay = 0.1
    keys = issuer.remote()
    results = in_threads(10, lambda: code_of(keys.current))
    assert results == ["ERR_JWKS_UNAVAILABLE"] * 10
    assert issuer.fetches == 1
    issuer.now += 29
    assert code_of(keys.current) == "ERR_JWKS_UNAVAILABLE"
    assert issuer.fetches == 1
    assert keys._retry_after() == 1
    issuer.now += 1
    assert code_of(keys.current) == "ERR_JWKS_UNAVAILABLE"
    assert issuer.fetches == 2


def test_never_verifies_with_keys_older_than_max_age(issuer: Issuer) -> None:
    keys = issuer.remote()
    token = issuer.token()
    verify(token, keys)
    issuer.status = 503
    issuer.now += 300
    assert code_of(lambda: verify(token, keys)) == "ERR_JWKS_UNAVAILABLE"


def test_refreshes_early_and_keeps_the_fresh_set_when_that_fails(issuer: Issuer) -> None:
    keys = issuer.remote()
    token = issuer.token()
    verify(token, keys)
    issuer.now += 240  # the last minute of the lifetime: from 300 - min(2 x 30, 150)
    issuer.status = 500
    verify(token, keys)  # this one request waits for the refresh, which fails: the set is still current
    assert issuer.fetches == 2
    verify(token, keys)  # the failure started the cool-down
    assert issuer.fetches == 2
    issuer.status = 200
    issuer.now += 30
    verify(token, keys)
    assert issuer.fetches == 3


def test_an_early_refresh_that_ends_after_max_age_fails_closed(issuer: Issuer) -> None:
    keys = issuer.remote()
    token = issuer.token()
    verify(token, keys)
    issuer.now += 299

    def late(url: str, timeout: float) -> FetchResponse:
        issuer.now += 5  # the refresh ends after the set has expired
        raise OSError("down")

    keys._fetch = late
    assert code_of(lambda: verify(token, keys)) == "ERR_JWKS_UNAVAILABLE"


def test_fetches_again_once_max_age_is_over(issuer: Issuer) -> None:
    keys = issuer.remote(max_age=60, cooldown=10)
    keys.current()
    issuer.now += 61
    keys.current()
    assert issuer.fetches == 2


def test_aborts_a_hanging_fetch_at_the_timeout() -> None:
    release = threading.Event()

    def hanging(url: str, timeout: float) -> FetchResponse:
        release.wait(10)
        return FetchResponse(200, {}, b"")

    keys = create_remote_jwk_set(URL, fetch=hanging, timeout=0.3)
    started = time.monotonic()
    with pytest.raises(LatticegateError) as caught:
        keys.current()
    release.set()
    assert caught.value.code == "ERR_JWKS_UNAVAILABLE"
    assert "did not arrive within" in str(caught.value)
    assert time.monotonic() - started < 2


def test_the_timeout_covers_a_body_that_trickles_in_forever() -> None:
    def trickle(url: str, timeout: float) -> FetchResponse:
        def body() -> Iterator[bytes]:
            while True:
                time.sleep(0.05)
                yield b" "

        return FetchResponse(200, {}, body())

    keys = create_remote_jwk_set(URL, fetch=trickle, timeout=0.4)
    started = time.monotonic()
    assert code_of(keys.current) == "ERR_JWKS_UNAVAILABLE"
    assert time.monotonic() - started < 2


def test_refuses_a_body_larger_than_the_cap_by_length_and_while_reading(issuer: Issuer) -> None:
    keys = issuer.remote()
    issuer.body = b" " * (MAX_JWKS_BYTES + 1)
    assert code_of(keys.current) == "ERR_JWKS_INVALID"
    read = 0

    def endless() -> Iterator[bytes]:
        nonlocal read
        while True:
            read += 16_384
            yield b" " * 16_384

    def streaming(url: str, timeout: float) -> FetchResponse:
        return FetchResponse(200, {}, endless())

    keys = create_remote_jwk_set(URL, fetch=streaming)
    assert code_of(keys.current) == "ERR_JWKS_INVALID"
    assert read <= MAX_JWKS_BYTES + 16_384, "reading stopped at the limit"

    def announced(url: str, timeout: float) -> FetchResponse:
        return FetchResponse(200, {"Content-Length": str(MAX_JWKS_BYTES + 1)}, endless())

    keys = create_remote_jwk_set(URL, fetch=announced)
    read = 0
    assert code_of(keys.current) == "ERR_JWKS_INVALID"
    assert read == 0, "a Content-Length over the limit is refused before reading"


def test_accepts_32_ml_dsa_87_keys_and_refuses_33(issuer: Issuer) -> None:
    issuer.keys = [jwk.generate("ML-DSA-87") for _ in range(32)]
    assert len(issuer.remote().current()["keys"]) == 32
    issuer.keys.append(jwk.generate("ML-DSA-87"))
    assert code_of(issuer.remote().current) == "ERR_JWKS_INVALID"


@pytest.mark.parametrize(
    "body",
    [b"not json", b"[]", b'"keys"', b'{"keys": {}}', b"{}", b'{"keys": [], "keys": []}', b"\xff\xfe"],
)
def test_refuses_what_is_not_a_json_object_with_a_keys_array(issuer: Issuer, body: bytes) -> None:
    issuer.body = body
    assert code_of(issuer.remote().current) == "ERR_JWKS_INVALID"


@pytest.mark.parametrize("status", [201, 204, 304, 404, 500, 502])
def test_refuses_an_answer_other_than_200(issuer: Issuer, status: int) -> None:
    issuer.status = status
    assert code_of(issuer.remote().current) == "ERR_JWKS_UNAVAILABLE"


@pytest.mark.parametrize("member", ["priv", "d", "k", "p", "q", "dp", "dq", "qi"])
def test_refuses_the_whole_set_when_an_entry_holds_private_material(issuer: Issuer, member: str) -> None:
    public = jwk.to_public(issuer.key)
    issuer.body = json.dumps({"keys": [public, {"kty": "oct", "kid": "x", member: "c2VjcmV0"}]}).encode()
    with pytest.raises(LatticegateError) as caught:
        issuer.remote().current()
    assert caught.value.code == "ERR_JWKS_INVALID"
    assert "c2VjcmV0" not in str(caught.value)


def test_skips_other_algorithms_and_refuses_a_set_without_an_ml_dsa_key(issuer: Issuer) -> None:
    rsa = {"kty": "RSA", "kid": "r", "alg": "RS256", "n": "sXch", "e": "AQAB"}
    issuer.body = json.dumps({"keys": [rsa, jwk.to_public(issuer.key)]}).encode()
    assert [k["kid"] for k in issuer.remote().current()["keys"]] == [issuer.key.kid]
    issuer.body = json.dumps({"keys": [rsa]}).encode()
    assert code_of(issuer.remote().current) == "ERR_JWKS_INVALID"
    issuer.body = b'{"keys": []}'
    assert code_of(issuer.remote().current) == "ERR_JWKS_INVALID"


def test_refuses_two_keys_with_one_kid(issuer: Issuer) -> None:
    a, b = jwk.to_public(issuer.key), jwk.to_public(jwk.generate())
    b["kid"] = a["kid"]
    issuer.body = json.dumps({"keys": [a, b]}).encode()
    assert code_of(issuer.remote().current) == "ERR_JWKS_INVALID"


def redirecting(location: str, document: bytes, seen: list[str]) -> Callable[[str, float], FetchResponse]:
    def fetch(url: str, timeout: float) -> FetchResponse:
        seen.append(url)
        if url == URL:
            return FetchResponse(302, {"Location": location}, b"")
        return FetchResponse(200, {}, document)

    return fetch


def test_refuses_redirects_unless_allowed_and_then_on_the_same_origin_only(issuer: Issuer) -> None:
    seen: list[str] = []
    same = "https://issuer.example/keys.json"
    keys = create_remote_jwk_set(URL, fetch=redirecting(same, issuer.document(), seen))
    assert code_of(keys.current) == "ERR_JWKS_UNAVAILABLE"
    assert seen == [URL]
    keys = create_remote_jwk_set(
        URL, fetch=redirecting("/keys.json", issuer.document(), seen), allow_redirects=True
    )
    assert keys.current()["keys"][0]["kid"] == issuer.key.kid
    for elsewhere in (
        "https://evil.example/keys.json",
        "http://issuer.example/keys.json",
        "https://issuer.example:8443/k",
    ):
        seen.clear()
        keys = create_remote_jwk_set(
            URL, fetch=redirecting(elsewhere, issuer.document(), seen), allow_redirects=True
        )
        assert code_of(keys.current) == "ERR_JWKS_UNAVAILABLE"
        assert seen == [URL]


def test_refuses_http_except_for_loopback_or_when_dangerously_allowed() -> None:
    for url in (
        "http://issuer.example/jwks.json",
        "ftp://issuer.example/jwks.json",
        "/jwks.json",
        "issuer.example",
    ):
        assert code_of(functools.partial(create_remote_jwk_set, url)) == "ERR_CONFIGURATION"
    for url in ("http://localhost/j", "http://127.0.0.1:8080/j", "http://127.9.9.9/j", "http://[::1]/j"):
        create_remote_jwk_set(url)
    create_remote_jwk_set("http://mesh.internal/j", dangerously_allow_http=True)


def test_refuses_unknown_options_and_durations_that_cannot_be_right() -> None:
    with pytest.raises(TypeError):
        create_remote_jwk_set(URL, cache_max_age=10)  # type: ignore[call-arg]
    for options in (
        {"max_age": 0},
        {"max_age": 86_401},
        {"max_age": 300_000},
        {"cooldown": 0.5},
        {"cooldown": 301},
        {"max_age": 20},
        {"timeout": 31},
        {"timeout": 0},
        {"allow_redirects": "yes"},
        {"fetch": "urllib"},
    ):
        assert code_of(functools.partial(create_remote_jwk_set, URL, **options)) == "ERR_CONFIGURATION"


def test_works_against_a_real_server_and_a_real_redirect_is_refused(issuer: Issuer) -> None:
    document = issuer.document()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/moved":
                self.send_response(301)
                self.send_header("Location", "/.well-known/jwks.json")
                self.end_headers()
                return
            accept = self.headers.get("Accept", "")
            self.send_response(200 if "application/jwk-set+json" in accept else 406)
            self.send_header("Content-Type", "application/jwk-set+json")
            self.send_header("Content-Length", str(len(document)))
            self.end_headers()
            self.wfile.write(document)

        def log_message(self, *args: Any) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        keys = create_remote_jwk_set(f"{base}/.well-known/jwks.json")
        assert verify(issuer.token(), keys).claims["sub"] == "alice"
        moved = create_remote_jwk_set(f"{base}/moved")
        assert code_of(moved.current) == "ERR_JWKS_UNAVAILABLE"
        allowed = create_remote_jwk_set(f"{base}/moved", allow_redirects=True)
        assert allowed.current()["keys"][0]["kid"] == issuer.key.kid
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)


def test_a_header_without_a_token_is_answered_without_the_keys(issuer: Issuer) -> None:
    """During an outage, a request without credentials still gets 401, not 503,
    and causes no fetch: the header is read before the keys are needed."""
    issuer.status = 502
    auth = create_authenticator(issuer=ISSUER, audience="api", keys=issuer.remote())
    outcome = auth.check([])
    assert isinstance(outcome, AuthFailure)
    assert (outcome.status, outcome.code) == (401, "ERR_BEARER_MISSING")
    assert issuer.fetches == 0
    outcome = auth.check([f"Bearer {issuer.token()}"])
    assert isinstance(outcome, AuthFailure)
    assert (outcome.status, outcome.code, outcome.headers["retry-after"]) == (
        503,
        "ERR_JWKS_UNAVAILABLE",
        "30",
    )


# -- the default client: one deadline, sockets shut at it, no proxy, its own TLS ------


class RawServer:
    """A TCP server on loopback that does what ``behave(conn)`` says with each
    connection, and records when the client closed its end."""

    def __init__(self, behave: Callable[[Any], None]) -> None:
        import socket

        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.closed_by_client = threading.Event()
        self.behave = behave
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        try:
            conn, _ = self.listener.accept()
        except OSError:
            return
        with conn:
            try:
                self.behave(conn)
            except OSError:
                self.closed_by_client.set()
                return
            # Wait for the client's side to go away.
            conn.settimeout(20)
            try:
                while conn.recv(1024):
                    pass
            except OSError:
                pass
            self.closed_by_client.set()

    def close(self) -> None:
        self.listener.close()


def drip(conn: Any) -> None:
    conn.recv(4096)
    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n")
    for _ in range(200):  # one byte every 0.1 s: each read is short, the whole is not
        conn.sendall(b" ")
        time.sleep(0.1)


def silent_after_request(conn: Any) -> None:
    conn.recv(4096)  # the request (or a TLS ClientHello), and then nothing


def ends_at_the_deadline(keys: Any, server: RawServer, timeout: float) -> None:
    started = time.monotonic()
    with pytest.raises(LatticegateError) as caught:
        keys.current()
    elapsed = time.monotonic() - started
    assert caught.value.code == "ERR_JWKS_UNAVAILABLE"
    assert "did not arrive within" in str(caught.value)
    assert elapsed < timeout + 0.5, f"{elapsed:.2f} s for a deadline of {timeout} s"
    keys._worker.join(2)
    assert not keys._worker.is_alive(), "the worker thread ended at the deadline"
    assert server.closed_by_client.wait(3), "the socket was closed at the deadline"


@pytest.mark.parametrize(
    ("scheme", "behave"),
    [("http", drip), ("http", silent_after_request), ("https", silent_after_request)],
    ids=["a body that drips one byte at a time", "no headers", "a stalled TLS handshake"],
)
def test_one_deadline_for_the_whole_exchange(scheme: str, behave: Callable[[Any], None]) -> None:
    server = RawServer(behave)
    try:
        keys = create_remote_jwk_set(f"{scheme}://127.0.0.1:{server.port}/jwks", timeout=1)
        ends_at_the_deadline(keys, server, 1)
    finally:
        server.close()


def test_no_new_fetch_while_an_earlier_one_is_still_alive() -> None:
    release = threading.Event()
    calls = 0
    clock = [0.0]

    def stuck(url: str, timeout: float) -> FetchResponse:
        nonlocal calls
        calls += 1
        release.wait(20)  # a fetch function that ignores its timeout
        return FetchResponse(503, {}, b"")

    keys = create_remote_jwk_set(URL, fetch=stuck, timeout=0.3, cooldown=1, now=lambda: clock[0])
    assert code_of(keys.current) == "ERR_JWKS_UNAVAILABLE"
    clock[0] += 2  # past the cool-down
    with pytest.raises(LatticegateError) as caught:
        keys.current()
    assert "has not ended yet" in str(caught.value)
    assert calls == 1, "no second worker while the first is alive"
    release.set()
    assert keys._worker is not None
    keys._worker.join(5)
    clock[0] += 2
    assert code_of(keys.current) == "ERR_JWKS_UNAVAILABLE"  # a new fetch (503 from the stub)
    assert calls == 2


def test_no_proxy_is_read(issuer: Issuer, monkeypatch: pytest.MonkeyPatch) -> None:
    """A proxy named in the environment is not used: the set is fetched
    directly (the proxy here does not exist)."""
    for name in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy", "ALL_PROXY"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    document = issuer.document()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Length", str(len(document)))
            self.end_headers()
            self.wfile.write(document)

        def log_message(self, *args: Any) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        keys = create_remote_jwk_set(f"http://localhost:{server.server_port}/jwks")
        assert keys.current()["keys"][0]["kid"] == issuer.key.kid
    finally:
        server.shutdown()
        server.server_close()


def test_the_tls_context_is_the_sets_own(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    """Turning off verification in the ssl module's defaults (a common
    workaround elsewhere in a process) changes nothing for the key set: a
    self-signed certificate is still refused."""
    import shutil
    import ssl
    import subprocess

    monkeypatch.setattr(ssl, "_create_default_https_context", ssl._create_unverified_context)
    keys = create_remote_jwk_set("https://127.0.0.1:1/jwks")
    assert keys._tls.verify_mode == ssl.CERT_REQUIRED
    assert keys._tls.check_hostname is True
    assert keys._tls.minimum_version == ssl.TLSVersion.TLSv1_3
    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip(
            "openssl is not installed: the handshake part of this test needs a self-signed certificate"
        )
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(
        [
            openssl,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-subj",
            "/CN=127.0.0.1",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    served = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    served.load_cert_chain(cert, key)

    def tls(conn: Any) -> None:
        with served.wrap_socket(conn, server_side=True) as wrapped:
            wrapped.recv(4096)

    server = RawServer(tls)
    try:
        keys = create_remote_jwk_set(f"https://127.0.0.1:{server.port}/jwks")
        with pytest.raises(LatticegateError) as caught:
            keys.current()
        assert caught.value.code == "ERR_JWKS_UNAVAILABLE"
        assert "CERTIFICATE_VERIFY_FAILED" in str(caught.value) or "certificate" in str(caught.value).lower()
    finally:
        server.close()


def test_a_waiter_whose_loop_is_closed_or_cancelled_holds_nobody_up(issuer: Issuer) -> None:
    keys = issuer.remote()
    gate = threading.Event()

    def slow(url: str, timeout: float) -> FetchResponse:
        gate.wait(5)
        return issuer.fetch(url, timeout)

    keys._fetch = slow
    owner_result: list[Any] = []
    owner = threading.Thread(target=lambda: owner_result.append(keys.current()))
    owner.start()
    while keys._inflight is None:
        time.sleep(0.01)

    async def join_then_close() -> None:
        task = asyncio.ensure_future(keys._snapshot_async())
        await asyncio.sleep(0.05)
        task.cancel()  # a cancelled waiter removes its wake-up
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(join_then_close())
    # A waiter on a loop that is then closed: its wake-up fails, and is ignored.
    assert keys._inflight.callbacks == [], "the cancelled waiter removed its wake-up"
    closed = asyncio.new_event_loop()
    pending = closed.create_task(keys._snapshot_async())
    closed.run_until_complete(asyncio.sleep(0.05))
    assert len(keys._inflight.callbacks) == 1
    closed.close()  # with the waiter still registered
    later: list[Any] = []

    async def wait_normally() -> None:
        later.append(await keys._snapshot_async())

    waiter = threading.Thread(target=lambda: asyncio.run(wait_normally()))
    waiter.start()
    time.sleep(0.05)
    gate.set()
    owner.join(5)
    waiter.join(5)
    assert owner_result and owner_result[0]["keys"][0]["kid"] == issuer.key.kid
    assert later and later[0].text
    del pending


# -- never stuck: cancellation, threads that cannot start, fork, a clock that goes back --


def answers(keys: Any, token: str) -> Any:
    """What a request gets: "alice", or the error's code."""
    try:
        return verify(token, keys).claims["sub"]
    except LatticegateError as error:
        return error.code


@pytest.mark.parametrize("refresh", [False, True])
def test_cancelling_the_request_that_fetches_does_not_stop_the_fetch(issuer: Issuer, refresh: bool) -> None:
    """The fetching request is cancelled while its job is still queued in a
    busy thread pool, where a cancelled job never runs."""
    keys = issuer.remote(timeout=2)
    if refresh:
        keys.current()
        issuer.keys = [jwk.generate()]
    token = issuer.token(issuer.keys[0])
    auth = create_authenticator(issuer=ISSUER, audience="api", keys=keys, typ="at+jwt")

    async def main() -> Any:
        loop = asyncio.get_running_loop()
        pool = concurrent.futures.ThreadPoolExecutor(1)
        loop.set_default_executor(pool)
        busy = threading.Event()
        blocker = loop.run_in_executor(None, busy.wait, 10)
        first = asyncio.create_task(auth.check_async([f"Bearer {token}"]))
        await asyncio.sleep(0.05)
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
        busy.set()
        await blocker
        return await asyncio.wait_for(auth.check_async([f"Bearer {token}"]), 5)

    assert isinstance(asyncio.run(main()), AuthResult)
    assert issuer.fetches == (2 if refresh else 1)
    assert keys._inflight is None


def test_the_end_of_an_event_loop_does_not_lose_a_queued_fetch(issuer: Issuer) -> None:
    """``asyncio.run`` cancels every task that is left when it ends; the set
    outlives it."""
    keys = issuer.remote(timeout=2)
    token = issuer.token()

    async def main() -> None:
        loop = asyncio.get_running_loop()
        loop.set_default_executor(concurrent.futures.ThreadPoolExecutor(1))
        loop.run_in_executor(None, time.sleep, 0.2)
        task = asyncio.create_task(keys.current_async())
        await asyncio.sleep(0.05)
        assert not task.done()

    asyncio.run(main())
    started = time.monotonic()
    assert answers(keys, token) == "alice"
    assert time.monotonic() - started < 2


@pytest.mark.parametrize("queued", [False, True])
def test_an_executor_that_refuses_the_job_is_a_failed_fetch(issuer: Issuer, queued: bool) -> None:
    """``queued``: the pool keeps the job though it could not start a thread
    for it, as ThreadPoolExecutor does; run later, the job does nothing."""
    keys = issuer.remote(cooldown=30)
    token = issuer.token()
    auth = create_authenticator(issuer=ISSUER, audience="api", keys=keys, typ="at+jwt")
    kept: list[Callable[[], object]] = []

    class Refusing(concurrent.futures.ThreadPoolExecutor):
        def submit(self, fn: Any, /, *args: Any, **kwargs: Any) -> Any:
            if queued:
                kept.append(functools.partial(fn, *args, **kwargs))
            raise RuntimeError("can't start new thread")

    async def main() -> Any:
        asyncio.get_running_loop().set_default_executor(Refusing(1))
        return await auth.check_async([f"Bearer {token}"])

    refused = asyncio.run(main())
    assert isinstance(refused, AuthFailure)
    assert (refused.status, refused.code) == (503, "ERR_JWKS_UNAVAILABLE")
    assert 1 <= int(refused.headers["retry-after"]) <= 30
    assert "thread" in str(refused.error)
    assert keys._inflight is None
    for job in kept:
        job()
    assert issuer.fetches == 0
    assert answers(keys, token) == "ERR_JWKS_UNAVAILABLE", "it counts toward the cool-down"
    issuer.now += 31
    assert answers(keys, token) == "alice"


def test_an_attempt_no_thread_took_on_ends_with_its_waiters(issuer: Issuer) -> None:
    keys = issuer.remote(timeout=0.05, cooldown=1)
    with keys._lock:
        attempt = keys._begin(issuer.now, unknown_kid=False)
    attempt.done.wait = lambda timeout: False
    assert answers(keys, issuer.token()) == "ERR_JWKS_UNAVAILABLE"
    assert keys._inflight is None
    issuer.now += 2
    assert answers(keys, issuer.token()) == "alice"


def test_a_thread_that_cannot_start_is_a_failed_fetch(
    issuer: Issuer, monkeypatch: pytest.MonkeyPatch
) -> None:
    keys = issuer.remote(cooldown=30)
    token = issuer.token()
    real = threading.Thread.start

    def start(self: threading.Thread) -> None:
        if self.name == "latticegate-jwks-fetch":
            raise RuntimeError("can't start new thread")
        real(self)

    monkeypatch.setattr(threading.Thread, "start", start)
    started = time.monotonic()
    with pytest.raises(LatticegateError, match="could not start a thread") as caught:
        verify(token, keys)
    assert caught.value.code == "ERR_JWKS_UNAVAILABLE"
    assert time.monotonic() - started < 2, "nothing waits for a thread that never ran"
    monkeypatch.undo()
    issuer.now += 31
    assert answers(keys, token) == "alice"


def test_an_interrupted_fetch_leaves_an_error_for_those_who_wait(issuer: Issuer) -> None:
    keys = issuer.remote()
    with keys._lock:
        attempt = keys._begin(issuer.now, unknown_kid=False)

    def interrupted() -> str:
        raise KeyboardInterrupt

    keys._download = interrupted
    with pytest.raises(KeyboardInterrupt):
        keys._run(attempt)
    del keys._download
    assert attempt.error is not None and attempt.error.code == "ERR_JWKS_UNAVAILABLE"
    assert answers(keys, issuer.token()) == "alice"


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs os.fork")
@pytest.mark.filterwarnings("ignore:.*fork.*:DeprecationWarning")
@pytest.mark.parametrize("locked", [False, True])
def test_a_child_forked_during_a_fetch_fetches_for_itself(issuer: Issuer, locked: bool) -> None:
    """A pre-fork server whose parent process has a fetch running (or, with
    ``locked``, whose other thread holds the set's lock) when it forks."""
    warm = issuer.remote()
    warm.current()
    keys = issuer.remote(timeout=5)
    token = issuer.token()
    fetching, release = threading.Event(), threading.Event()
    real = issuer.fetch

    def slow(url: str, timeout: float) -> FetchResponse:
        fetching.set()
        release.wait(20)
        return real(url, timeout)

    keys._fetch = slow
    result: list[Any] = []
    thread = threading.Thread(target=lambda: result.append(answers(keys, token)))
    thread.start()
    assert fetching.wait(5)
    holding, let_go = threading.Event(), threading.Event()

    def hold() -> None:
        with keys._lock, warm._lock:
            holding.set()
            let_go.wait(20)

    holder = threading.Thread(target=hold)
    if locked:
        holder.start()
        assert holding.wait(5)
    pid = os.fork()
    if pid == 0:  # the child: report by exit status, never return to pytest
        status = 1
        try:
            signal.alarm(4)  # a deadlock ends the child, and the test fails
            keys._fetch = real
            fetches = issuer.fetches
            cached = answers(warm, token) == "alice" and issuer.fetches == fetches
            status = 0 if cached and answers(keys, token) == "alice" else 2
        finally:
            os._exit(status)
    _, ended = os.waitpid(pid, 0)
    let_go.set()
    release.set()
    thread.join(10)
    if locked:
        holder.join(10)
    assert os.waitstatus_to_exitcode(ended) == 0
    assert result == ["alice"], "the parent's own fetch is untouched"


def test_a_clock_that_goes_back_makes_the_set_be_fetched_again(issuer: Issuer) -> None:
    keys = issuer.remote()
    old = issuer.token()
    assert answers(keys, old) == "alice"
    issuer.keys = [jwk.generate()]  # the issuer withdraws the key
    issuer.now -= 86_400
    assert answers(keys, old) == "ERR_JWT_KEY_NOT_FOUND"
    assert answers(keys, issuer.token(issuer.keys[0])) == "alice"


def test_a_failed_refresh_never_serves_a_set_from_the_future(issuer: Issuer) -> None:
    """The age is tested again after an early refresh that failed."""
    keys = issuer.remote(max_age=300, cooldown=30)
    keys.current()
    issuer.now += 250
    reported: list[LatticegateError] = []
    keys._on_error = reported.append

    def fails(url: str, timeout: float) -> FetchResponse:
        issuer.now -= 86_400
        return FetchResponse(500, {}, b"")

    keys._fetch = fails
    assert answers(keys, issuer.token()) == "ERR_JWKS_UNAVAILABLE"
    assert reported == [], "on_error hears a failure only while the cached set is current"


def test_the_cooldown_ends_within_one_cooldown_though_the_clock_goes_back(issuer: Issuer) -> None:
    keys = issuer.remote(cooldown=30)
    issuer.status = 500
    token = issuer.token()
    assert answers(keys, token) == "ERR_JWKS_UNAVAILABLE"
    issuer.status = 200
    issuer.now -= 86_400
    assert answers(keys, token) == "ERR_JWKS_UNAVAILABLE", "still one cool-down"
    issuer.now += 31
    assert answers(keys, token) == "alice"


@pytest.mark.parametrize(
    "url",
    [
        "https://[bad",
        "https://[::1]x/",
        "https://x[::1]/",
        "https://[::1]x:8443/",
        "https://[::1][::1]/",
        "https://user:hunter2@[::1]x/",
        "https://user:hunter2@[bad/",
        "https://h:99999/",
    ],
)
def test_a_url_that_cannot_be_parsed_is_a_configuration_error(url: str) -> None:
    with pytest.raises(LatticegateError) as caught:
        create_remote_jwk_set(url)
    assert caught.value.code == "ERR_CONFIGURATION"
    assert caught.value.__context__ is None and caught.value.__cause__ is None
    assert "hunter2" not in repr(caught.value)


def test_refuses_one_kid_under_two_algorithms(issuer: Issuer) -> None:
    keys = [dict(jwk.to_public(jwk.generate(name)), kid="same") for name in ("ML-DSA-44", "ML-DSA-65")]
    issuer.body = json.dumps({"keys": keys}).encode()
    with pytest.raises(LatticegateError, match='two keys with the kid "same"') as caught:
        issuer.remote().current()
    assert caught.value.code == "ERR_JWKS_INVALID"
