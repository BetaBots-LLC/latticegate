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
   pip builds them from the sdist. `abi3t-py315` wheels can cover 3.15t and
   later once there is demand; the module already declares
   free-threading support (every Rust type is `Send + Sync`, and the cache
   is guarded by locks), but that is not tested yet.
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
   (with static keys it never waits). The binding adds, in Rust, only what
   the adapter kit's 48 cases require beyond that core, as the TypeScript
   and Go middleware do: the JSON body of each answer; a second `Bearer`
   credential after a comma in one value (`Basic x, Bearer y`, and what a
   WSGI server makes of two `Authorization` lines) is `ERR_BEARER_MULTIPLE`
   where the Rust layer reads another scheme (docs/parity.md); a value over
   16,448 characters is `ERR_JWT_TOO_LARGE` before it is parsed; and the
   503 answer when the Python cache has no keys. A verifier built from the
   test helpers' keys accepts test tokens through `TestIssuer::layer_builder`
   (feature `testing`, which adds no dependency): the only way the Rust
   layer offers.
4. **The remote JWK Set cache is Python, on the standard library**
   (`urllib.request`), with the rules of the other kits: https only (http
   for loopback hosts, or with `dangerously_allow_http=True`), no redirects
   unless allowed and then on the same origin, 128 KiB and the time limit
   enforced while reading (a worker thread is abandoned, and its response
   closed, at the deadline), 32 keys, a cool-down after a failure, never
   keys past `max_age`, an early refresh, one fetch at a time however many
   threads or coroutines wait, a refetch for an unknown `kid` at most once
   per cool-down. The fetched document is parsed and checked by the Rust
   core (a set with private key material is refused whole). It is
   thread-safe; its async form runs the fetch in a worker thread, off the
   event loop. A `fetch(url, timeout)` function can replace the HTTP client.
   The clock is monotonic, as in Rust.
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
   it; a model that refuses the claims is `ERR_JWT_CLAIMS_REJECTED` (401).
   The policy profiles (`policy.check`, `policy.token_budget`) are not
   bound yet: their options and answers are a surface of their own (the
   npm binding of them is the size of the token binding), and
   `algorithms=` covers what the authenticator needs from them.
7. **Frameworks**, as optional extras (`latticegate[fastapi]`,
   `[django]`, `[flask]`), imported only by their modules:
   `latticegate.fastapi.require_auth` (a dependency) and
   `latticegate.asgi.AuthMiddleware` (FastAPI, Starlette, any ASGI
   application); `latticegate.django.require_auth` (a view decorator) and
   `AuthMiddleware` (path prefixes in settings); `latticegate.flask.require_auth`
   (a decorator) and `protect(blueprint, auth)` (`before_request`). The
   verified token goes where each framework's users look: `request.auth`
   (`scope["auth"]` in ASGI, as Starlette's authentication does; Django
   REST framework's name in Django), and `g.auth` in Flask. A value planted
   there by other code is replaced, or never reaches the route. Each
   refuses before the request body is read, with one documented exception:
   FastAPI parses a body the route declares before it runs the route's
   dependencies, so `require_auth` refuses after that parse; the ASGI
   middleware refuses before routing. ASGI servers keep repeated header
   lines apart; WSGI servers (and Django's ASGI handler) join them with a
   comma: both "two `Authorization` headers" and "two credentials in one
   line" reach the core and are refused.
8. **Test helpers**: `latticegate.testing.create_test_issuer` signs real
   tokens with a key that exists only in the test process, marked with
   `latticegate_test_token`, with the faults of the npm package (expired,
   wrong audience, wrong issuer, tampered, classical); it runs only in a
   test run (pytest, `python -m unittest`, Django's test runner) unless
   `dangerously_allow_outside_tests=True`; `authenticator_options()` gives
   the one key source whose verifiers accept its tokens.
9. **Building and publishing.** CI (`py /` jobs) runs ruff, `mypy
   --strict`, rustfmt, clippy and cargo-deny, tests the built wheel on
   Linux, macOS and Windows with 3.11 and 3.15, and tests the Linux wheels
   and the sdist in clean containers without Rust. The release workflow
   builds seven wheels and the sdist with `PyO3/maturin-action` in jobs
   without credentials, installs and tests every wheel where it runs, then
   publishes them from a job in the `release` environment with
   `pypa/gh-action-pypi-publish`: trusted publishing and PEP 740
   attestations, no token. A rehearsal (`workflow_dispatch`) builds and
   tests everything and publishes nothing. The project's trusted publisher
   is configured once on PyPI as a pending publisher, so that the first
   release is published by the workflow too (docs/releasing.md).
10. **Out of scope** (docs/parity.md): the token exchange, sessions,
    telemetry, the client fetch, SLH-DSA, ML-KEM, raw ML-DSA and the
    runtime's own primitives.

## Consequences

- A token, a JWK Set and a request get the same answers in Python as in
  Rust, TypeScript and Go: the adapter kit's 48 cases run against FastAPI
  (dependency and middleware), Starlette, Django (middleware and decorator)
  and Flask (decorator and blueprint) on real servers, and the token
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
