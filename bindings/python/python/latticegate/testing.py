"""**For tests only.** Test protected routes without a real identity
provider: a test issuer with a fresh in-memory ML-DSA key, the tokens your
tests need (valid ones and the usual failures), and the options of the
authenticator under test.

>>> from latticegate import create_authenticator
>>> from latticegate.testing import create_test_issuer
>>> issuer = create_test_issuer(audience="orders-api")
>>> auth = create_authenticator(**issuer.authenticator_options(), scopes=["orders:read"])
>>> token = issuer.token_for({"sub": "user-123", "scope": "orders:read"})
>>> expired = issuer.token_for({"sub": "user-123"}, expired=True)

What keeps it out of production, as in the other kits: it runs only while
a test runner is running tests (pytest, ``unittest``, Django's test runner:
see :func:`test_run` for exactly what is checked), and refuses otherwise
unless ``dangerously_allow_outside_tests=True``; its key
exists only in the memory of the process that made it; and every token it
makes carries ``latticegate_test_token: true``, which every verifier refuses
(``ERR_JWT_TEST_TOKEN``) unless it was built from this issuer's
``authenticator_options()``, even one that trusts the test issuer's key.
"""

from __future__ import annotations

import base64
import json
import secrets
import sys
import time
import types
import urllib.parse
from collections.abc import Mapping
from typing import Any, Never

from . import _core
from ._core import PrivateJwk
from ._util import ALGORITHMS, core_guard, epoch_seconds, int_option, mark_test_keys, reject_unknown, to_json
from .auth import Authenticator, create_authenticator
from .errors import argument_error, configuration_error
from .issuer import JWKS_HEADERS
from .jwks import FetchResponse, RemoteJwkSet, create_remote_jwk_set

__all__ = ["TestIssuer", "create_test_issuer", "test_run"]

DEFAULT_ISSUER = "https://issuer.test"
WRONG_AUDIENCE = "latticegate-test-wrong-audience"
_MARKER = _core.TEST_TOKEN_CLAIM
_FAULTS = ("expired", "wrong_audience", "wrong_issuer", "tampered", "classical")


#: The functions of the test runners that are on a thread's stack for as
#: long as they run tests: (the end of the file's path, the function's name).
_RUNNER_FRAMES: tuple[tuple[str, str], ...] = (
    ("/_pytest/main.py", "wrap_session"),  # pytest's session, collection included
    ("/unittest/main.py", "runTests"),  # python -m unittest, unittest.main()
    ("/unittest/case.py", "run"),  # a TestCase running (any runner built on unittest)
)


def test_run() -> str | None:
    """What shows that this process is running tests, or ``None``. Only the
    test runner's own state counts, never an environment variable (a
    deployment can inherit ``PYTEST_VERSION``) or a leftover (Django's
    ``mail.outbox`` exists wherever the locmem e-mail backend was used):

    - a thread of the process is inside pytest's session
      (``_pytest.main.wrap_session`` on its stack: collection and every test);
    - a thread is inside ``unittest.main`` (``TestProgram.runTests``) or a
      running ``unittest.TestCase``, which covers Django's test runner too;
    - Django's ``setup_test_environment()`` has run and its teardown has not
      (``django.test.utils._TestState.saved_data`` exists).
    """
    for top in sys._current_frames().values():
        frame: types.FrameType | None = top
        while frame is not None:
            code = frame.f_code
            path = code.co_filename.replace("\\", "/")
            for ending, name in _RUNNER_FRAMES:
                if code.co_name == name and path.endswith(ending):
                    return name
            frame = frame.f_back
    utils = sys.modules.get("django.test.utils")
    if utils is not None and hasattr(getattr(utils, "_TestState", None), "saved_data"):
        return "Django's test environment"
    return None


test_run.__test__ = False  # type: ignore[attr-defined]


def _refuse_outside_tests(allow: object) -> None:
    if not isinstance(allow, bool):
        raise configuration_error("dangerously_allow_outside_tests must be True or False")
    if not allow and test_run() is None:
        raise configuration_error(
            "latticegate.testing runs only in a test run, and this does not look like one: no pytest "
            "session, unittest run or Django test environment was found running in this process. Anything that trusts a test issuer "
            "accepts tokens that whoever runs this code can mint. Run it under your test runner; for a real "
            "issuer, use latticegate.create_issuer. Only if you really mean to run the test issuer outside "
            "tests, as an end-to-end test of a production build does, pass dangerously_allow_outside_tests=True"
        )


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _payload(token: str) -> tuple[str, dict[str, Any], str]:
    header, payload, signature = token.split(".")
    decoded = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    return header, dict(decoded), signature


def _encode(value: object) -> str:
    return _b64(to_json(value, "the token").encode())


class TestIssuer:
    """A test issuer. Make it with :func:`create_test_issuer`."""

    __test__ = False  # not a test class, for pytest

    def __init__(self, issuer: str, audience: str, algorithm: str) -> None:
        key = PrivateJwk.generate(algorithm)
        self.issuer = issuer
        self.audience = audience
        self.algorithm = algorithm
        self.key_id = key.kid
        self.jwks_uri = f"{issuer.rstrip('/')}/.well-known/jwks.json"
        self._base = _core.CoreIssuer(issuer, audience, key, [], [], None, True)
        self._other_audience = _core.CoreIssuer(issuer, WRONG_AUDIENCE, key, [], [], None, True)
        self._other_issuer = _core.CoreIssuer(
            f"{issuer.rstrip('/')}/wrong-issuer", audience, key, [], [], None, True
        )
        self._set_text = self._base.jwk_set()

    def __repr__(self) -> str:
        return f"TestIssuer(issuer={self.issuer!r}, audience={self.audience!r}, key_id={self.key_id!r})"

    def __reduce__(self) -> Never:
        raise argument_error("a TestIssuer cannot be pickled: its key exists only in this process")

    def token_for(
        self,
        claims: Mapping[str, Any],
        *,
        expires_in: int | None = None,
        current_time: Any = None,
        expired: bool = False,
        wrong_audience: bool = False,
        wrong_issuer: bool = False,
        tampered: bool = False,
        classical: bool = False,
        **unknown: Never,
    ) -> str:
        """A token for ``claims`` (``sub`` required), marked as a test token,
        or with one fault: ``expired`` (expired an hour ago, past any clock
        tolerance), ``wrong_audience``, ``wrong_issuer``, ``tampered`` (another
        ``sub`` under the original signature), ``classical`` (a header that
        names RS256, as a forger would write it; nothing signs with RS256)."""
        reject_unknown(
            unknown, {"expiresIn": "did you mean expires_in?"}, "TestIssuer.token_for", "ERR_INVALID_ARGUMENT"
        )
        faults = [
            name
            for name, on in zip(
                _FAULTS, (expired, wrong_audience, wrong_issuer, tampered, classical), strict=True
            )
            if on
        ]
        if len(faults) > 1:
            raise argument_error(
                f"{' and '.join(faults)} ask for {len(faults)} failures in one token; a verifier reports only "
                "the first, so ask for one per token"
            )
        if not isinstance(claims, Mapping):
            raise argument_error("claims must be a dict, such as {'sub': 'user-123'}")
        text = to_json(dict(claims), "claims")
        if expires_in is not None:
            int_option(expires_in, "expires_in (seconds)", 1, 86_400)
        issued_at = None if current_time is None else epoch_seconds(current_time, "current_time")
        if expired:
            lifetime = expires_in or 300
            issued_at = int(time.time()) - lifetime - 3600
        signer = (
            self._other_audience if wrong_audience else self._other_issuer if wrong_issuer else self._base
        )
        with core_guard():
            token = signer.sign_test_token(text, expires_in, issued_at)
        if tampered:
            header, payload, signature = _payload(token)
            sub = payload.get("sub") if isinstance(payload.get("sub"), str) else ""
            return f"{header}.{_encode({**payload, 'sub': f'{sub}-tampered'})}.{signature}"
        if classical:
            header, payload, _ = _payload(token)
            decoded = json.loads(base64.urlsafe_b64decode(header + "=" * (-len(header) % 4)))
            forged = {"alg": "RS256", "typ": "at+jwt", "kid": decoded.get("kid")}
            return f"{_encode(forged)}.{_encode(payload)}.{_b64(secrets.token_bytes(256))}"
        return token

    def jwks(self) -> dict[str, Any]:
        """The test issuer's public JWK Set."""
        return dict(json.loads(self._set_text))

    def fetch(self, url: str, timeout: float) -> FetchResponse:
        """A ``fetch`` for a remote JWK Set that serves this issuer's set at
        :attr:`jwks_uri`, and refuses everything else."""
        del timeout
        if url == self.jwks_uri:
            return FetchResponse(200, dict(JWKS_HEADERS), self._set_text.encode())
        parts = urllib.parse.urlsplit(url)
        raise configuration_error(
            f"the test issuer's fetch serves only GET {self.jwks_uri}, and was asked for "
            f"{parts.scheme}://{parts.netloc}{parts.path}. Configure the verifier under test with this issuer's "
            "authenticator_options()"
        )

    def remote_jwk_set(self) -> RemoteJwkSet:
        """A remote JWK Set of this issuer's keys, served by :meth:`fetch`:
        the one key source whose verifiers accept its test tokens."""
        keys = create_remote_jwk_set(self.jwks_uri, fetch=self.fetch)
        mark_test_keys(keys)
        return keys

    def authenticator_options(self) -> dict[str, Any]:
        """``issuer``, ``audience`` and ``keys`` for
        :func:`latticegate.create_authenticator` (and so for every framework
        adapter, which takes the authenticator)."""
        return {"issuer": self.issuer, "audience": self.audience, "keys": self.remote_jwk_set()}

    def authenticator(self, **options: Any) -> Authenticator[Any]:
        """``create_authenticator(**self.authenticator_options(), **options)``."""
        return create_authenticator(**self.authenticator_options(), **options)


def create_test_issuer(
    *,
    audience: str,
    issuer: str = DEFAULT_ISSUER,
    algorithm: str = "ML-DSA-65",
    dangerously_allow_outside_tests: bool = False,
    **unknown: Never,
) -> TestIssuer:
    """A test issuer with a fresh ML-DSA key that exists only in this
    process. Runs only in a test run (:func:`test_run`), or with
    ``dangerously_allow_outside_tests=True``; otherwise ``ERR_CONFIGURATION``."""
    reject_unknown(
        unknown,
        {"allow_outside_tests": "did you mean dangerously_allow_outside_tests?"},
        "create_test_issuer",
    )
    _refuse_outside_tests(dangerously_allow_outside_tests)
    parts = urllib.parse.urlsplit(issuer) if isinstance(issuer, str) else None
    if (
        parts is None
        or not parts.hostname
        or parts.username is not None
        or not (
            parts.scheme == "https"
            or (parts.scheme == "http" and parts.hostname in ("localhost", "127.0.0.1", "::1"))
        )
    ):
        raise configuration_error(
            'issuer must be an https URL (http only for localhost, 127.0.0.1 or [::1]), such as "https://id.example.com"'
        )
    if not isinstance(audience, str) or not audience:
        raise configuration_error('audience is required: the API the tokens are for, such as "orders-api"')
    if algorithm not in ALGORITHMS:
        raise configuration_error(f"algorithm must be one of {', '.join(ALGORITHMS)}")
    return TestIssuer(issuer, audience, algorithm)
