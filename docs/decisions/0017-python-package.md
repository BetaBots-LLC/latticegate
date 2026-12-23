---
title: "ADR 0017: A Python package on the Rust core, with abi3 wheels published by trusted publishing"
status: proposed
date: 2026-12-09
---

# ADR 0017: The Python package

## Context

Issue 40 asks for `pip install latticegate`: the token layer (`jwt.sign`,
`jwt.verify`, `jwk.generate`, the issuer, a cached remote JWK Set), FastAPI,
Django and Flask middleware, typed claims with Pydantic, and test helpers
that match `latticegate/testing`, built from the Rust core with wheels for
the common platforms, so that nothing is compiled on install. It asks for a
decision first on the name and layout on PyPI, the supported Python
versions, how wheels are built and published with provenance, and how the
Python API stays in step with the other languages.

What exists today (looked up on 2026-12-09):

- **PyO3 0.30.1** (crates.io, 2026-10-14; 0.30.0 failed to publish), Rust
  1.85 or later, the minimum this project supports. Its changelog drops
  Python 3.8 and adds "Support Python 3.15.0 final". The stable-ABI features
  are `abi3-py39` to `abi3-py315`, `abi3t` and `abi3t-py315`. PyO3's guide
  ("Features reference", "Building and distribution"): `abi3` targets the
  limited API of GIL-enabled builds and is *not* supported by the
  free-threaded builds; `abi3t` (PEP 803) is the stable ABI of Python 3.15
  and later for both the GIL-enabled and the free-threaded builds. A wheel
  built with `abi3-py311` runs on every CPython from 3.11 on. Since PyO3
  0.28 a module declares that it supports free-threaded Python unless it
  opts out, and the `extension-module` feature is deprecated (maturin 1.9.4
  and later set what it did).
- **maturin 1.16.0** (PyPI, 2026-10-29): builds PyO3 crates as wheels in
  the "mixed Rust/Python" layout, makes source distributions that carry the
  path dependencies, supports PyO3's `abi3t` features for 3.15, and
  attests its own releases (PEP 740).
- **CPython** (python.org release cycle, peps.python.org/api/release-cycle.json):
  3.10 reached its end of life on 2026-10-01; 3.11 (security fixes until
  2027-10), 3.12 (2028-10), 3.13 (2029-10), 3.14 (2030-10) and 3.15
  (released 2026-10-09, until 2031-10) are supported.
- **Frameworks** (PyPI, 2026-12-09): FastAPI 0.166.0 and Starlette 1.10.0
  (Python 3.11 or later), uvicorn 0.56.0 (3.11), Django 6.1.4 (3.12; Django
  5.2 LTS for 3.11), Flask 3.1.3 and Werkzeug 3.1.9 (3.9), Pydantic 2.14.4
  (3.10).
- **Building wheels in GitHub Actions**: `PyO3/maturin-action` v1.51.0 runs
  maturin with cross-compilation built in: manylinux and musllinux in the
  PyPA images or the `rust-cross` cross-compiling images (x86-64 and
  ARM64), macOS ARM64 and x86-64 from one runner, Windows x86-64; it
  advises `--compatibility pypi`, an explicit `manylinux` per target, and
  pinning both the action and maturin. `cibuildwheel` builds one wheel per
  Python version and platform and needs its own Rust set-up in every
  image; with one abi3 wheel per platform it adds nothing.
- **Publishing with provenance**: `pypa/gh-action-pypi-publish` v1.14.3
  uses PyPI's trusted publishing (the job's OpenID Connect identity, with
  `id-token: write` and no stored token) and, for trusted publishing, signs
  and uploads a PEP 740 attestation for every file by default (Sigstore,
  tied to the same identity). PyPI's "pending publishers" let a trusted
  publisher be configured for a project that does not exist yet: the first
  upload by that workflow creates the project. A pending publisher does not
  reserve the name, and is invalidated if someone else registers it first.
  The name `latticegate` is free on PyPI (its JSON API answers 404).

## Decision

1. **Name and layout.** The PyPI project and the import name are
   `latticegate`. The source is `bindings/python/`: a PyO3 crate outside
   the Cargo workspace with its own lockfile (as `bindings/wasm`), built by
   maturin in the mixed layout. The compiled module is private
   (`latticegate._core`, typed by `_core.pyi`); the public API is typed
   Python modules (`py.typed`). The version is the workspace version
   (`bindings/python/Cargo.toml`, which `pyproject.toml` takes;
   `scripts/check-release-version.py` checks it).
2. **Supported Pythons**: exactly the CPython versions that are not past
   their end of life, 3.11 to 3.15 today. CI tests the lowest and the
   highest on Linux, macOS and Windows; the floor moves with python.org's
   end-of-life dates, in a minor release. The wheels are `abi3` with
   `abi3-py311`: one wheel per platform (`cp311-abi3`) serves every
   supported version, so nothing is compiled on install on manylinux_2_28
   and musllinux_1_2 (x86-64 and ARM64), macOS (ARM64 and x86-64) and
   Windows (x86-64). An sdist is published too; it builds with Rust 1.85 or
   later. Free-threaded builds (3.14t, 3.15t) are not covered by `abi3`:
   pip builds them from the sdist (tried by hand on 3.15t on 2026-12-09:
   it builds, imports and signs and verifies). Until free-threaded Python
   is tested in CI the module declares that it needs the GIL
   (`gil_used = true`), so free-threaded Python re-enables the GIL when it
   imports it, with a warning; every Rust type is `Send + Sync` and the
   cache is guarded by locks, so declaring support, and `abi3t-py315`
   wheels for 3.15t and later, is a later change with tests.
3. **No second copy of the security logic.** JWS and JWK parsing,
   signature verification and claims validation are `latticegate-jose`'s;
   the reading of the `Authorization` header and the answer to each
   refusal (status, `WWW-Authenticate`, the error code) are
   `latticegate-tower`'s framework-neutral `AuthLayer::authenticate_values`
   and `Rejection`, as for every Rust adapter; the issuer's rules are
   `AccessTokenIssuer`'s. The wheel links `latticegate-jose`,
   `latticegate-tower` with default features off (no `fetch`, so no hyper,
   no rustls, no TLS library), `latticegate-mldsa` and their dependencies;
   `tokio` (features `time` and `rt`) is linked because `latticegate-tower`
   depends on it unconditionally, but no runtime is ever started: the
   binding never builds a `RemoteJwks`, and polls the layer's check once
   (with static keys it never waits). The binding adds no rule of its own:
   it passes the `Authorization` lines through and returns what the core
   answers, the JSON body included (`Rejection::response`), and the core
   reads a second `Bearer` credential after a comma (`Basic x, Bearer y`,
   and what a WSGI server makes of two `Authorization` lines) as
   `ERR_BEARER_MULTIPLE` and a value over 16,448 characters as
   `ERR_JWT_TOO_LARGE`, as the TypeScript and Go middleware do (issue 68).
   For what only Python has, it asks the core for the answer: the 503 when
   the Python cache has no keys (`Rejection::keys_unavailable`), the 401
   when a claims model refuses the claims, and the 500 of anything else
   (`server_error_response`). A verifier built from the
   test helpers' keys accepts test tokens through `TestIssuer::layer_builder`
   (feature `testing`, which adds no dependency): the only way the Rust
   layer offers.
4. **The remote JWK Set cache is Python, on the standard library**
   (`socket`, `ssl`, `http.client`), with the rules of the other kits:
   https only (http for loopback hosts, or with
   `dangerously_allow_http=True`), no redirects unless allowed and then on
   the same origin, 128 KiB counted while reading, 32 keys, a cool-down
   after a failure, never keys past `max_age`, an early refresh, one fetch
   at a time however many threads or coroutines wait, a refetch for an
   unknown `kid` at most once per cool-down. The fetched document is parsed
   and checked by the Rust core (a set with private key material is
   refused whole). **One deadline** (`timeout`, 5 s by default) bounds the
   whole exchange: the fetch runs in a worker thread on a connection of its
   own; before each blocking step (connect, TLS handshake, request,
   headers, each read of the body) the socket's timeout is set to the time
   left, and at the deadline the waiting thread shuts the socket down
   (through a second descriptor of it, which also wakes a read inside TLS),
   so the worker ends and the socket is closed. Name resolution cannot be
   interrupted: a worker stuck in it is left to end by itself, and while any
   earlier worker of a set is alive no new one starts (that request gets
   503), so a set never holds more than one thread or socket. **No proxy**
   is read (`HTTPS_PROXY`, the system's settings): the set is fetched
   directly, as `latticegate-tower` does; a `fetch(url, timeout)` function
   replaces the client for a proxy or a client of one's own (the size limit
   and the deadline apply to what it returns; it cannot be interrupted, so
   it must end by its timeout, and the cap of one worker applies to it).
   **TLS**: a context each set creates and holds
   (`ssl.create_default_context()`, certificate and host name verification,
   the system's store, TLS 1.3 at least, as `latticegate-tower`'s fetcher),
   so code that changes the `ssl` module's defaults (a common certificate
   workaround) changes nothing here. It is thread-safe; its async form runs
   the fetch in a worker thread, off the event loop, and its waiters are
   bounded by the same deadline and removed when cancelled. The fetch is not
   cancelled with the request that started it, a thread that cannot start is
   a failed fetch, and a forked child drops its parent's fetch and lock
   (`os.register_at_fork`, which takes no lock; a process ID check would need
   one). The clock is monotonic, as in Rust; with a `now` that goes back, a
   set of negative age is fetched again.
5. **The GIL is released** while keys are generated and while signatures
   are made or checked (`jwt.sign`, `jwt.verify`, the issuer, the
   authenticator's check). A `PrivateJwk` holds the seed in Rust memory
   (zeroized when collected), never shows it in `repr` or `str`, and
   refuses pickling and copying; `export_private_jwk()` is the one way out.
   Python cannot wipe the strings a key came from or was exported to; the
   README and `info().warnings` say so.
6. **The API** is the other languages' in Python idiom: `jwt.sign`,
   `jwt.verify` (and `verify_async`), `jwk.generate`, `load_private`,
   `to_public`, `thumbprint`, `key_set`, `create_issuer`,
   `create_remote_jwk_set`, `create_authenticator` (`check`, `check_async`,
   `authenticate`, `failure`), `LatticegateError` with `.code` (the same
   `ERR_*` codes), `info()`. Options are keyword arguments; an option that
   is not implemented is an `ERR_CONFIGURATION` naming what to use instead
   (and a type error for mypy). `claims=` takes a Pydantic model class
   (Pydantic is optional, imported only then) and returns an instance of
   it, validated in strict mode (the issuer decides the types: `"42"` is
   not `42`); a model that refuses the claims is `ERR_JWT_CLAIMS_REJECTED`
   (401), whose message names the places (each claim name shown as at most
   64 printable ASCII characters), never the values. A panic in the Rust
   core reaches Python as PyO3's `PanicException`, a `BaseException`: every
   public entry point turns it into `ERR_INTERNAL` (the authenticator
   answers 500), and panics unwind (`panic = "abort"` is never set), so a
   bug fails one call, not the process. Caller values out of range (times,
   lifetimes, tolerances) or that no UTF-8 text can hold are
   `LatticegateError`s with their code, never `OverflowError` or
   `UnicodeEncodeError`; a token with characters outside ASCII is
   `ERR_JWT_MALFORMED`. Private JWK text passed in is wrapped at once in an
   object whose `repr` hides it, so that the package's own frames show no
   key to an error reporter.
   The policy profiles (`policy.check`, `policy.token_budget`) are not
   bound yet: their options and answers are a surface of their own (the
   npm binding of them is the size of the token binding), and
   `algorithms=` covers what the authenticator needs from them.
7. **Frameworks**, as optional extras (`latticegate[fastapi]`,
   `[django]`, `[flask]`), imported only by their modules:
   `latticegate.fastapi.require_auth` (a dependency, recommended in the
   route's or router's `dependencies=[...]`, which FastAPI resolves before
   the route's parameters, so nothing of the route runs for a refused
   request) and `latticegate.asgi.AuthMiddleware` (FastAPI, Starlette, any
   ASGI application); `latticegate.django.require_auth` (a view decorator,
   which keeps async views and async class-based views async) and
   `AuthMiddleware` (path prefixes in settings); for Flask,
   `latticegate.wsgi.AuthMiddleware` (`app.wsgi_app = ...`, recommended for
   APIs: it refuses before Flask, its hooks and its extensions see the
   request), `require_auth` (a decorator) and `protect(blueprint, auth)`
   (`before_request`). The verified token is kept per request where no
   client and no other library puts anything: `scope["auth"]` in ASGI
   (`request.auth`, as Starlette's authentication does),
   `request.latticegate_auth` in Django (`request.auth` is Django REST
   framework's, which overwrites it), and the WSGI environ in Flask, read
   with `current_auth()` (not `g`, which outlives a request when an
   application context is pushed by hand). A value planted there by other
   code is replaced, or never reaches the route. `on_error` receives a
   `RequestInfo` (method and path, without the query string; the
   framework's request object only as an attribute left out of `repr`),
   so that logging it shows no credential. The documented limits: FastAPI
   parses a body the route declares before it resolves any dependency, so
   `require_auth` refuses after that parse (the ASGI middleware refuses
   before routing); Flask's `require_auth` and `protect` run after the
   application's own `before_request` hooks (the WSGI middleware before
   all of them). ASGI servers keep repeated header
   lines apart; WSGI servers (and Django's ASGI handler) join them with a
   comma: both "two `Authorization` headers" and "two credentials in one
   line" reach the core and are refused; a server that kept only one of
   two lines would hide the other from the application, which cannot see
   it: the server decides what reaches the application. Django's CSRF
   check: a request is exempt only if its bearer token was verified and it
   carries no ambient credential, no cookie named in
   `LATTICEGATE["AMBIENT_COOKIES"]` (default: the session cookie). The
   token is not ambient; the session cookie is, and a view may still
   identify the caller by it (`request.user`, Django REST framework's
   session authentication), so with one present Django's check applies as
   if the adapter were not there. The middleware marks a request it may
   exempt with `csrf_processing_done`, the mark `CsrfViewMiddleware` sets on
   a request it accepted (Django documents no per-request switch); the
   decorator's view is `csrf_exempt`, so that an anonymous request gets the
   adapter's 401, and with an ambient cookie it runs the installed CSRF
   middleware itself, as Django REST framework does (issue 68, and its
   security review).
   **Path prefixes** (`paths`, `PATHS`; changed after 0.2.0): the first
   release compared the raw path with `startswith`, and `//api/orders`,
   which gunicorn hands on and Werkzeug routes to `/api/orders`, passed
   without a token. Without the option, no path is compared: every request
   needs a token. With it, a request is protected when any reading of its
   path falls under a prefix (`latticegate/_paths.py`: slashes,
   backslashes, dot segments, percent-escapes decoded until stable, ASCII
   case). A needless 401 is accepted; a missed spelling is not.
8. **Test helpers**: `latticegate.testing.create_test_issuer` signs real
   tokens with a key that exists only in the test process, marked with
   `latticegate_test_token`, with the faults of the npm package (expired,
   wrong audience, wrong issuer, tampered, classical); it runs only while a
   test runner runs tests in the process, decided from the runner's own
   state, never from environment variables or leftovers a deployment can
   have (pytest's `wrap_session`, `unittest`'s `runTests` or a running
   `TestCase` on a thread's stack, or Django's test environment set up and
   not torn down), unless `dangerously_allow_outside_tests=True`;
   `authenticator_options()` gives the one key source whose verifiers
   accept its tokens.
9. **Building and publishing.** The test requirements are pinned with
   hashes (`requirements-dev.txt`, from `uv pip compile --generate-hashes`)
   and installed with `--require-hashes` everywhere the tests run; there a
   framework test that would be skipped fails (`LATTICEGATE_NO_SKIP=1`).
   CI (`py /` jobs) runs ruff, `mypy --strict`, rustfmt, clippy and
   cargo-deny, the panic test on a build with the `test-hooks` feature
   (never published), tests the built wheel on Linux, macOS and Windows
   with 3.11 and 3.15, and tests the Linux wheels, and a wheel built from
   the sdist, in clean containers without Rust. The release workflow builds
   seven wheels and the sdist with `PyO3/maturin-action` in jobs without
   credentials, each uploaded as an artifact of a fixed name; a checksum
   job, before any test job, checks that there are exactly the eight
   expected files (names and version) and records their SHA-256 sums. The
   test jobs install and test every wheel where it runs (the Linux ones in
   clean containers on x86-64 and ARM64, the macOS x86-64 one under Rosetta
   with an x86-64 Python, Windows on its runner) and build the sdist into a
   wheel and test it; they upload nothing. The `pypi` job, in the `release`
   environment, downloads the eight artifacts by name, refuses anything
   the recorded sums do not list or that does not match them, and
   publishes exactly those with `pypa/gh-action-pypi-publish`: trusted
   publishing and PEP 740 attestations, no token. A rehearsal (`workflow_dispatch`) builds and
   tests everything and publishes nothing. The project's trusted publisher
   is configured once on PyPI as a pending publisher, so that the first
   release is published by the workflow too (docs/releasing.md).
10. **Out of scope** (docs/parity.md): the token exchange, sessions,
    telemetry, the client fetch, SLH-DSA, ML-KEM, raw ML-DSA and the
    runtime's own primitives.

## Consequences

- A token, a JWK Set and a request get the same answers in Python as in
  Rust, TypeScript and Go: the adapter kit's 57 cases run against FastAPI
  (dependency and middleware), Starlette, Django (middleware and decorator,
  with `CsrfViewMiddleware`) and Flask (the WSGI middleware, decorator and
  blueprint) on real servers, and the token
  interop (`scripts/interop.sh`, step 4) adds Python as a fourth producer
  and verifier.
- A change to `latticegate-jose` or `latticegate-tower` reaches Python with
  the next wheel; the `py` CI area includes `crates/`.
- Seven wheels per release, each about 0.6 MB; an sdist of about 0.8 MB.
- Free-threaded Python and PyPy need the sdist and a Rust toolchain.
- The maintainer configures the pending publisher before the first release;
  until then, the name can be taken by someone else.

## Alternatives considered

- **A Python implementation** (as Go uses its standard library, ADR 0015):
  a fourth copy of every check, to keep in step with three others, on an
  ML-DSA that would depend on the OpenSSL each platform's Python links.
  Rejected: the Rust core is the one implementation the npm package
  already reuses.
- **Version-specific wheels**: five wheels per platform for nothing the
  limited API lacks. Rejected for abi3.
- **`cibuildwheel`**: see above.
- **The Rust remote JWK Set through the binding**: it needs a Tokio runtime
  and hyper with rustls in every wheel, and it could not use the
  application's own HTTP client or proxy settings. The Python cache is a
  few hundred lines with the same rules, checked by the same tests as the
  npm package's.
- **An API token for PyPI**: a stored secret that outlives the job.
  Rejected for trusted publishing.
