"""The adapter kit's request cases (vectors/adapter-cases/cases.json, exported
from the npm package's ``adapterCases``), sent to a real server on a loopback
socket, byte for byte, and every answer checked as the kit's ``checkAdapter``
and the Go module's ``internal/adaptercases`` check it: the status;
``WWW-Authenticate``, ``Cache-Control`` and ``Retry-After`` exactly; the body;
the code ``on_error`` received; that a refusal says nothing about why and
repeats nothing of the request; and, where a value was planted where the
adapter keeps its result, that the route saw the verified token instead, or
did not run.

The tokens are signed here, at test time, with keys made here: the file
stores how each is made, never a signed token (vectors/README.md).
"""

from __future__ import annotations

import base64
import http.client
import json
import os
import secrets
import socket
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from latticegate import LatticegateError, _core, create_authenticator, create_remote_jwk_set, jwk
from latticegate._util import mark_test_keys
from latticegate.auth import Authenticator, AuthResult
from latticegate.jwks import FetchResponse

FORMAT = "latticegate-adapter-cases/v1"
#: The number of cases of the kit: every runner checks that it ran this many.
KIT_CASES = 57
METHODS = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]


def cases_path() -> Path:
    configured = os.environ.get("LATTICEGATE_ADAPTER_CASES")
    if configured:
        return Path(configured)
    return Path(__file__).resolve().parents[3] / "vectors" / "adapter-cases" / "cases.json"


def load() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(cases_path().read_text(encoding="utf-8"))
    assert data["format"] == FORMAT, (
        f"{cases_path()} has format {data['format']!r}; this runner reads {FORMAT!r}"
    )
    assert len(data["cases"]) == KIT_CASES, (
        f"{cases_path()} has {len(data['cases'])} cases; the kit has {KIT_CASES}. Export it again with "
        "node packages/latticegate/scripts/export-adapter-cases.mjs"
    )
    return data


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


@dataclass
class Fixture:
    """The issuer's keys, its JWK Set behind a remote set whose clock and
    endpoint this runner controls, and what the route and the error hook saw."""

    file: dict[str, Any]
    keys: dict[str, jwk.PrivateJwk] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)
    now: float = field(default_factory=time.monotonic)
    down: bool = False
    codes: list[str] = field(default_factory=list)
    #: repr() of everything on_error received: it must show no credential.
    reported: list[str] = field(default_factory=list)
    planted: dict[str, Any] | None = None
    ran: bool = False
    seen: Any = None

    def __post_init__(self) -> None:
        for name, spec in self.file["keys"].items():
            self.keys[name] = jwk.generate(spec["algorithm"])
        published = [
            self.keys[name].public_jwk() for name, spec in self.file["keys"].items() if spec["published"]
        ]
        self.document = json.dumps(jwk.key_set(published)).encode()
        fixture = self.file["fixture"]
        self.remote = create_remote_jwk_set(fixture["jwksUri"], fetch=self.fetch, now=self.clock)
        # The one key set whose verifiers accept the cases' tokens, which carry
        # the test marker as the kit's do.
        mark_test_keys(self.remote)

    @property
    def path(self) -> str:
        return str(self.file["fixture"]["path"])

    @property
    def subject(self) -> str:
        return str(self.file["fixture"]["subject"])

    def clock(self) -> float:
        with self.lock:
            return self.now

    def fetch(self, url: str, timeout: float) -> FetchResponse:
        with self.lock:
            down = self.down
        if down:
            return FetchResponse(self.file["fixture"]["outage"]["jwksStatus"], {}, b"down")
        if url != self.file["fixture"]["jwksUri"]:
            raise RuntimeError(f"the fixture serves only {self.file['fixture']['jwksUri']}")
        return FetchResponse(200, {"content-type": "application/json"}, self.document)

    def on_error(self, error: LatticegateError, request: object) -> None:
        with self.lock:
            self.codes.append(error.code)
            self.reported += [repr(error), str(error), repr(request), str(request)]

    def authenticator(self) -> Authenticator[Any]:
        fixture = self.file["fixture"]
        return create_authenticator(
            issuer=fixture["issuer"],
            audience=[fixture["audience"]],
            keys=self.remote,
            scopes=list(fixture["scopes"]),
            on_error=self.on_error,
        )

    def saw(self, value: Any) -> dict[str, str] | None:
        """What the route does: records what it found where the adapter keeps
        its result, and answers {"user": sub}, or None (the route must answer
        500) when it found no verified token."""
        with self.lock:
            self.ran, self.seen = True, value
        if not isinstance(value, AuthResult):
            return None
        return {"user": value.claims["sub"]}

    def plant_value(self) -> dict[str, Any] | None:
        with self.lock:
            return self.planted

    # -- tokens ------------------------------------------------------------------

    def tokens(self) -> dict[str, str]:
        signed: dict[str, str] = {}
        now = int(time.time())

        def sign(token_id: str) -> str:
            if token_id in signed:
                return signed[token_id]
            spec = self.file["tokens"][token_id]
            if "from" in spec:
                token = sign(spec["from"])
                if spec["change"] == "signature-first-character":
                    dot = token.rindex(".")
                    first = "B" if token[dot + 1] == "A" else "A"
                    signed[token_id] = token[: dot + 1] + first + token[dot + 2 :]
                else:
                    # The claims changed after signing: the original's header and signature.
                    assert spec["change"] == "claims", spec["change"]
                    header_part, payload, signature_part = token.split(".")
                    original = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
                    changed = b64(json.dumps({**original, **spec["claims"]}).encode())
                    signed[token_id] = f"{header_part}.{changed}.{signature_part}"
                return signed[token_id]
            header: dict[str, Any] = {}
            for name, value in spec.get("header", {}).items():
                if isinstance(value, dict):
                    value = self.keys[value["keyIdOf"]].kid
                header[name] = value
            claims = dict(spec["claims"])
            claims["iat"] = now + spec["times"]["iat"]
            claims["exp"] = now + spec["times"]["exp"]
            if spec.get("jti"):
                claims["jti"] = b64(secrets.token_bytes(16))
            key = None
            if spec.get("signature") is None:
                key = self.keys[spec["key"]]
                header["alg"], header["kid"] = key.algorithm, key.kid
            signing_input = b64(json.dumps(header).encode()) + "." + b64(json.dumps(claims).encode())
            if key is None:
                signed[token_id] = signing_input + "." + spec["signature"]
            else:
                signature = _core.sign_signing_input(key, signing_input.encode())
                signed[token_id] = signing_input + "." + b64(signature)
            return signed[token_id]

        for token_id in self.file["tokens"]:
            sign(token_id)
        return signed


def resolve(raw: Any, tokens: dict[str, str]) -> str:
    if isinstance(raw, str):
        return raw
    out = []
    for part in raw:
        if isinstance(part, str):
            out.append(part)
        else:
            token = tokens[part["token"]]
            out.append(token[part.get("from", 0) : part.get("to", len(token))])
    return "".join(out)


@dataclass
class Answer:
    status: int
    headers: dict[str, str]
    body: bytes


def send(port: int, method: str, path: str, headers: list[tuple[str, str]], body: str | None) -> Answer:
    """One request as HTTP/1.1, byte for byte: two Authorization lines stay two
    lines; characters outside ASCII go as their UTF-8 bytes."""
    lines = [f"{method} {path} HTTP/1.1", f"Host: 127.0.0.1:{port}", "Connection: close"]
    lines += [f"{name}: {value}" for name, value in headers]
    payload = body.encode() if body is not None else b""
    if body is not None or method in ("POST", "PUT", "PATCH"):
        lines.append(f"Content-Length: {len(payload)}")
    raw = ("\r\n".join(lines) + "\r\n\r\n").encode() + payload
    with socket.create_connection(("127.0.0.1", port), timeout=30) as conn:
        conn.sendall(raw)
        response = http.client.HTTPResponse(conn, method=method)
        response.begin()
        data = response.read()
        found: dict[str, str] = {}
        for name, value in response.getheaders():
            key = name.lower()
            found[key] = f"{found[key]}, {value}" if key in found else value
        return Answer(response.status, found, data)


@dataclass
class Result:
    name: str
    problems: list[str]


def run_case(fixture: Fixture, port: int, case: dict[str, Any], tokens: dict[str, str]) -> list[str]:
    request = case["request"]
    path = resolve(request["path"], tokens)
    headers = [(name, resolve(value, tokens)) for name, value in request["headers"]]
    outage = fixture.file["fixture"]["outage"]
    with fixture.lock:
        fixture.codes, fixture.ran, fixture.seen, fixture.planted = [], False, None, request.get("plant")
        fixture.reported = []
        if case.get("outage"):
            # The cached set is past its lifetime, and the endpoint fails.
            fixture.down = True
            fixture.now += outage["advanceSeconds"]
    try:
        answer = send(port, request["method"], path, headers, request.get("body"))
    finally:
        with fixture.lock:
            if case.get("outage"):
                fixture.down = False
                fixture.now += outage["afterSeconds"]
    with fixture.lock:
        codes, ran, seen, reported = (
            list(fixture.codes),
            fixture.ran,
            fixture.seen,
            " ".join(fixture.reported),
        )
    problems = []
    if answer.status != case["status"]:
        problems.append(f"answered {answer.status}, expected {case['status']} (body {answer.body[:200]!r})")
    want = [] if case["code"] is None else [case["code"]]
    if codes != want:
        problems.append(f"on_error received {codes}, expected {want}")
    for name, value in case["headers"].items():
        actual = answer.headers.get(name)
        if value is None and actual is not None:
            problems.append(f"sent {name}: {actual}, which this answer must not have")
        if value is not None and actual != value:
            problems.append(f"sent {name}: {actual!r}, expected {value!r}")
    if case.get("checkBody"):
        try:
            body: Any = json.loads(answer.body) if answer.body else None
        except ValueError:
            body = answer.body.decode(errors="replace")
        if body != case["body"]:
            problems.append(f"answered the body {answer.body[:200]!r}, expected {case['body']!r}")
    if case["code"] is not None:
        everything = f"{answer.status} {answer.headers} {answer.body.decode(errors='replace')}".lower()
        for word in fixture.file["refusalMustNotContain"]:
            if word in everything:
                problems.append(f"the answer says why ({word!r}); a refusal must not")
        sent = [value for name, value in headers if name != "content-type"]
        if request.get("body") is not None:
            sent.append(request["body"])
        for value in sent:
            if any(value[i : i + 16].lower() in everything for i in range(0, len(value) - 15, 16)):
                problems.append("the answer repeats part of the request; a refusal must not echo the request")
                break
        # Nor may on_error's arguments show a credential: header values (the
        # token) and the path's query string, by the same 16-character windows.
        credentials = [value for name, value in headers if name == "authorization"]
        credentials += [path.partition("?")[2]] if "?" in path else []
        for value in credentials:
            if any(value[i : i + 16] in reported for i in range(0, len(value) - 15, 16)):
                problems.append(f"repr() of what on_error received shows a credential: {reported[:300]!r}")
                break
    if request.get("plant") is not None:
        if case["code"] is None and (
            not isinstance(seen, AuthResult) or seen.claims.get("sub") != fixture.subject
        ):
            problems.append(
                f"after a valid token, the route must see the verified token (sub {fixture.subject!r}), not {seen!r}"
            )
        if case["code"] is not None and ran:
            problems.append(f"the route ran after a refusal, with {seen!r}")
    return problems


def run_all(fixture: Fixture, port: int) -> list[Result]:
    tokens = fixture.tokens()
    return [Result(case["name"], run_case(fixture, port, case, tokens)) for case in fixture.file["cases"]]


@contextmanager
def serve_thread(start: Callable[[], int], stop: Callable[[], None]) -> Iterator[int]:
    port = start()
    try:
        yield port
    finally:
        stop()
