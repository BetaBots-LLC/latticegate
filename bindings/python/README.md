# latticegate

Post-quantum authentication for Python: ML-DSA signed JSON Web Tokens
(FIPS 204, as [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964) puts them
in JOSE), an access-token issuer with key rotation, a cached remote JWK Set,
and middleware for **FastAPI**, **Django** and **Flask** (and Starlette, or
any ASGI application). Every signature, key, token and header check is done
by the latticegate Rust core, the one the Rust crates, the command-line tool
and the npm package use, compiled into this package: the same checks, in the
same order, with the same error codes and the same answers.

> [!warning] Experimental and unaudited
> latticegate's ML-DSA implementation follows FIPS 204 and is tested against
> NIST ACVP, Wycheproof and C2SP CCTV vectors and against independent
> implementations, but it has **not** been independently audited and is
> **not** FIPS 140-3 validated, and there is **no timing guarantee**. Do not
> rely on it to protect production secrets yet. See
> [what this build does not protect against](#what-this-build-does-not-protect-against).

## Install

```sh
pip install latticegate                 # or: uv add latticegate
pip install "latticegate[fastapi]"      # with FastAPI; also [django], [flask], [pydantic]
```

Python 3.11 to 3.15 (CPython). Wheels for Linux (glibc and musl, x86-64 and
ARM64), macOS (Apple silicon and Intel) and Windows (x86-64) contain the
compiled core, so nothing is compiled when you install. The package itself
has no dependencies; the frameworks and Pydantic are optional and imported
only by the modules that use them.

## Protect a route

One authenticator per issuer and audience, made at start-up; it checks its
options at once and fetches the issuer's keys at the first request:

```python
from latticegate import create_authenticator

auth = create_authenticator(
    issuer="https://id.example.com",
    audience="orders-api",
    jwks_uri="https://id.example.com/.well-known/jwks.json",
    scopes=["orders:read"],
)
```

**FastAPI**: `require_auth` is a dependency. Put it in the route's (or the
router's) `dependencies=[...]`, which FastAPI resolves before the route's
own parameters, so nothing of the route runs for a refused request; declare
the same object again as a parameter to receive the token (FastAPI resolves
it once per request).

```python
from fastapi import Depends, FastAPI
from latticegate.fastapi import exception_handlers, require_auth

app = FastAPI(exception_handlers=exception_handlers)
protected = require_auth(auth)


@app.get("/api/orders", dependencies=[Depends(protected)])
def orders(token=Depends(protected)):
    return {"user": token.claims["sub"]}
```

A dependency that a route's parameters list *before* `Depends(protected)`
would run first, which is why the form above lists it in `dependencies`.

`dependencies=[...]` on the application itself covers only the routes FastAPI
adds to it. An application mounted under it (`app.mount("/sub", sub)`),
`/docs`, `/redoc` and `/openapi.json` answer without a token. To protect
those, use the middleware below. On a WebSocket route, `require_auth` refuses
by closing before the handshake is accepted (code 1008; the server answers
403), as the middleware does (not in 0.2.0, where `require_auth` fails on a
WebSocket route: use the middleware there).

FastAPI also parses a body the route declares before it resolves any
dependency. To refuse a request before any body is read, protect the
application (or a mounted sub-application) with the middleware, which runs
before routing; it also serves Starlette and any other ASGI application:

```python
from fastapi import FastAPI, Request
from latticegate.fastapi import AuthMiddleware

api = FastAPI()
api.add_middleware(AuthMiddleware, auth=auth)


@api.post("/orders")
def create_order(order: dict, request: Request):
    return {"user": request.auth.claims["sub"], "order": order}
```

**Django**: a view decorator; the verified token is
`request.latticegate_auth` (`request.auth` is Django REST framework's,
which sets it during its own authentication).

```python
from django.http import JsonResponse
from latticegate.django import require_auth


@require_auth(auth)
def orders(request):
    return JsonResponse({"user": request.latticegate_auth.claims["sub"]})
```

Or the middleware, for every request under the paths you list, before URL
resolution and before any other middleware's view hook:

```python no-run
# settings.py
MIDDLEWARE = ["latticegate.django.AuthMiddleware", ...]  # first: a refused request meets no other
LATTICEGATE = {"AUTHENTICATOR": "orders.auth.auth", "PATHS": ["/api/"]}
```

Leave `PATHS` out to protect every request. With it, latticegate decides as
[described below](#which-paths-are-protected).

CSRF: a request is exempt from Django's CSRF check only if its bearer token
was verified **and** it carries no ambient credential: no cookie named in
`LATTICEGATE["AMBIENT_COOKIES"]` (by default only the session cookie,
`settings.SESSION_COOKIE_NAME`). So an API client can `POST`, `PUT`,
`PATCH` and `DELETE` with its token alone, `CsrfViewMiddleware` on. The
token is not ambient: a browser never sends one by itself, so a page on
another site cannot make a request carry it. The session cookie is: the
browser sends it with a request from any site, and a view may identify the
caller by it (`request.user`, Django REST framework's session
authentication). With it present, Django's CSRF check applies exactly as if
latticegate were not there, valid token or not, so a page that sends both
sends the CSRF token too; otherwise another site could make the victim's
browser send their session cookie next to the attacker's own valid token.
List in `AMBIENT_COOKIES` every cookie your views identify a caller by
(`["sessionid", "remember_me"]`).

The middleware marks a request it verified that carries no ambient cookie
(`request.csrf_processing_done`, the mark `CsrfViewMiddleware` sets on a
request it accepted: Django documents no per-request switch), from any
position in `MIDDLEWARE`, since Django runs every middleware's request part
before the CSRF check. The decorator's view is `csrf_exempt`, so that a
request without a valid token gets the 401; after a verified token with an
ambient cookie it runs the CSRF middleware installed in `MIDDLEWARE` itself,
as Django REST framework's session authentication does, and answers with its
refusal (Django's 403). A request without a bearer token keeps Django's
check; one under a path you did not list too. A refused request (400, 401,
403, 503) is answered before any CSRF check.

**Flask**: the WSGI middleware refuses before Flask sees the request (no
`before_request` hook, extension or view runs, and no body is read); the
verified token is `current_auth()`.

```python
from flask import Flask
from latticegate.flask import AuthMiddleware, current_auth

app = Flask(__name__)
app.wsgi_app = AuthMiddleware(app.wsgi_app, auth=auth, paths=["/api/"])


@app.get("/api/orders")
def orders():
    return {"user": current_auth().claims["sub"]}
```

`@require_auth(auth)` on a view and `protect(blueprint, auth)` check inside
Flask instead, after the application's own `before_request` hooks (which,
as Flask-WTF's CSRF protection does, may read the body first).

The decorator goes below the route decorator, next to the function. Above
it, Flask has already registered the unprotected function, and the route
answers without a token:

```python no-run
@app.get("/api/orders")  # right: Flask registers the protected function
@require_auth(auth)
def orders(): ...


@require_auth(auth)  # WRONG: the route is open
@app.get("/api/orders")
def orders(): ...
```

### Which paths are protected

Without `paths` (WSGI) or `PATHS` (Django), every request needs a token.
With them, a request needs one when its path starts with a prefix you list.
`"/api/"` also covers `/api`. A list that is empty, or that holds a pattern
such as `"/api/*"`, is refused at start-up.

Servers and routers do not all read a path alike: gunicorn hands on
`//api/orders` as it was sent, and Werkzeug routes that to `/api/orders`. So
latticegate looks at every reading of the path: repeated or missing leading
slashes, backslashes, `.` and `..` segments, percent-escapes (decoded again
until nothing changes), and upper or lower case. If any reading falls under
a prefix, the request needs a token. The cost is a 401 for a public path that
only looks like a protected one, such as `/API/` next to `/api/`.

> [!note] Not in 0.2.0
> These rules are on `main` and come in 0.2.1. 0.2.0 compares the path as
> the server hands it over: behind gunicorn, `//api/orders` gets past
> `paths=["/api/"]`, and on waitress or Werkzeug's own server a request line
> without a leading slash gets past the middleware even without `paths`.
> With 0.2.0, read the token in every protected view (`current_auth()` in
> Flask), which fails for a request the middleware did not check.

What reaches a WSGI (or Django) application is the server's choice:
gunicorn, Werkzeug, waitress and Django's ASGI handler join repeated
`Authorization` lines with a comma, which latticegate refuses as two
credentials (`ERR_BEARER_MULTIPLE`). A server that kept only one of two
lines would hand the application `Bearer A` of `Bearer A` and `Bearer B`,
and nothing in the application can see that the other line existed: use
one that joins them, or keeps them apart (ASGI servers do).

Without a framework, `auth.check(authorization_lines)` returns the verified
token (an `AuthResult`) or the answer to send (an `AuthFailure`: `status`,
`headers`, `body`); `auth.check_async` is the same for async code.

## What a refused request gets

The answer never says why: the reason, with its stable code, goes to
`on_error=` (your logs). The table is the Rust core's, and every
latticegate middleware (Python, TypeScript, Go, Rust) answers the same
requests alike: the 57 request cases of the adapter kit run against each
framework here.

| Status | `WWW-Authenticate` | Body `error` | When |
| --- | --- | --- | --- |
| 401 | `Bearer` | `unauthorized` | no `Authorization` header, or another scheme (`ERR_BEARER_MISSING`) |
| 400 | `Bearer error="invalid_request"` | `invalid_request` | two headers or two credentials (`ERR_BEARER_MULTIPLE`), no token, whitespace or a character outside `b64token`, bytes that are not visible ASCII (`ERR_BEARER_MALFORMED`) |
| 401 | `Bearer error="invalid_token"` | `invalid_token` | a token that fails verification: forged, expired, another issuer, audience, key or `typ`, a classical algorithm (`ERR_JWT_*`), a test token |
| 403 | `Bearer error="insufficient_scope", scope="..."` | `insufficient_scope` | a valid token without a required scope (`ERR_INSUFFICIENT_SCOPE`) |
| 503 | none; `Retry-After` | `temporarily_unavailable` | the issuer's JWK Set cannot be fetched or used (`ERR_JWKS_*`) |

Every refusal has `Cache-Control: no-store` and the JSON body
`{"error": ..., "message": ...}`. The token is read from the `Authorization`
header only, never from the URL, a cookie or the body.

## Issue tokens

```python
import os
from latticegate import create_issuer

issuer = create_issuer(
    issuer="https://id.example.com",
    key=os.environ["ISSUER_PRIVATE_JWK"],  # the private JWK, from your secret manager
    audience="orders-api",
)
token = issuer.sign({"sub": "user-123", "scope": "orders:read"})
jwks = issuer.jwks()  # serve at /.well-known/jwks.json, with latticegate.JWKS_HEADERS
```

Tokens are RFC 9068 access tokens (`typ: "at+jwt"`) with `iss`, `aud`,
`iat`, `exp` (five minutes by default, at most a day) and a random `jti`,
which the issuer sets and refuses from the caller. To make a key without
printing it, into a new file only you can read (then move it into your
secret manager and delete the file):

```sh
python -c "import os, latticegate; fd = os.open('issuer.jwk', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600); os.write(fd, latticegate.jwk.generate().export_private_jwk().encode())"
```

Rotation: `create_issuer(..., next_keys=[...])` publishes the key you will
sign with next; once every verifier has it, sign with it and keep the old
public key in `previous_keys=[...]` until its last token has expired.

## Tokens and keys

```python
from latticegate import jwk, jwt

key = jwk.generate("ML-DSA-65")
token = jwt.sign({"iss": "https://id.example.com", "sub": "user-123", "aud": "orders-api"}, key)
verified = jwt.verify(
    token,
    jwk.to_public(key),
    algorithms=["ML-DSA-65"],
    issuer="https://id.example.com",
    audience="orders-api",
)
assert verified.claims["sub"] == "user-123"
```

`algorithms`, `issuer` and `audience` are required: they come from your
configuration, never from the token. An option `jwt.verify` does not
implement is an error, never ignored. Errors are `LatticegateError`s with a
stable `code` (`ERR_JWT_EXPIRED`, `ERR_JWT_SIGNATURE_INVALID`, ...; the
[error reference](https://latticegate.dev/docs/reference/errors) says what
each means and what to change). `jwt.verify` also takes a remote JWK Set
(`create_remote_jwk_set(url)`); `jwt.verify_async` fetches it off the
event loop. The set is fetched directly from the issuer, over TLS 1.3 with
the system's certificates and a TLS context of its own, within one deadline
for the whole exchange (5 s by default); no proxy setting is read: for a
proxy, pass your own client as `fetch=`.

A `PrivateJwk` holds secret material: it never shows it (`repr`, `str`),
and refuses pickling and copying; `key.export_private_jwk()` is the one way
out, for a secret manager. The Rust memory holding the seed is wiped when
the key is collected, but Python cannot wipe the strings a key came from or
was exported to. When a call that takes a private JWK fails, its own frames
hold the key text only in an object whose `repr` hides it, so error
reporters that print local variables do not show it; your own variables
(the string you read from the environment, for example) are yours to keep
out of such reports.

## Typed claims

Give a Pydantic model class (`pip install "latticegate[pydantic]"`); the
verified token's `claims` are then an instance of it, and a token whose
claims it refuses is answered 401 (`ERR_JWT_CLAIMS_REJECTED`):

```python
from pydantic import BaseModel


class OrderClaims(BaseModel):
    sub: str
    org_id: str


typed_auth = create_authenticator(
    issuer="https://id.example.com",
    audience="orders-api",
    jwks_uri="https://id.example.com/.well-known/jwks.json",
    claims=OrderClaims,
)
```

The model validates in strict mode (`"42"` is not `42`, `"yes"` is not
`True`): the issuer decides the types. A model may require and narrow the
claims the token decides (`sub`, `aud`, `exp`, `scope`, ...), never supply or
change them.

## Test your routes

`latticegate.testing` makes a test issuer with a key that exists only in
the test process, the tokens your tests need (valid ones, and expired,
wrong audience, wrong issuer, tampered and classical ones), and the options
of the authenticator under test. It refuses to run unless a test runner is
running tests in the process (a pytest session, a `unittest` run, Django's
test environment; environment variables do not count), and its tokens carry
`latticegate_test_token: true`, which every other verifier refuses.

```python
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from latticegate.fastapi import exception_handlers, require_auth
from latticegate.testing import create_test_issuer


def create_app(auth):
    app = FastAPI(exception_handlers=exception_handlers)

    protected = require_auth(auth)

    @app.get("/api/orders", dependencies=[Depends(protected)])
    def orders(token=Depends(protected)):
        return {"user": token.claims["sub"]}

    return app


def test_orders():
    issuer = create_test_issuer(audience="orders-api")
    client = TestClient(create_app(issuer.authenticator(scopes=["orders:read"])))
    token = issuer.token_for({"sub": "user-123", "scope": "orders:read"})
    answer = client.get("/api/orders", headers={"Authorization": f"Bearer {token}"})
    assert answer.json() == {"user": "user-123"}
    expired = issuer.token_for({"sub": "user-123", "scope": "orders:read"}, expired=True)
    assert client.get("/api/orders", headers={"Authorization": f"Bearer {expired}"}).status_code == 401
```

## What this build does not protect against

- Experimental and unaudited: the ML-DSA code has not been independently
  audited and is not FIPS 140-3 validated.
- No timing guarantee: the Rust core avoids secret-dependent branches,
  memory accesses and divisions at the source level, and the compiled code
  is checked for some targets only.
- Python cannot wipe the strings a private key came from or was exported
  to; any code in the same process can read them.
- Randomness comes from the operating system at each call, with no
  fallback.

`latticegate.info()` returns these, with the version and what does the work.

## What is in Python, and what is not

The token layer of the other kits: `jwt.sign`, `jwt.verify`,
`jwk.generate`, `to_public`, `thumbprint`, `key_set`, `create_issuer`,
`create_remote_jwk_set`, `create_authenticator`, the framework adapters and
`latticegate.testing`. Not in Python: the token exchange, sessions,
telemetry, the client fetch, the policy profiles, SLH-DSA, ML-KEM and raw
ML-DSA. The differences from the other languages are listed in
[docs/parity.md](https://github.com/BetaBots-LLC/latticegate/blob/main/docs/parity.md),
and the design in
[decision record 0017](https://github.com/BetaBots-LLC/latticegate/blob/main/docs/decisions/0017-python-package.md).

## Building from source

The source distribution builds with [maturin](https://www.maturin.rs) and
a Rust toolchain (1.85 or later): `pip install latticegate --no-binary
latticegate`. From a clone of the repository:

```sh
cd bindings/python
uv venv && uv pip install maturin
maturin develop --uv && uv run --no-project pytest
```

Free-threaded CPython builds (3.14t, 3.15t) are not covered by the wheels
(their stable ABI is new in 3.15); pip builds from the source distribution
there, and the module asks for the GIL (Python re-enables it on import,
with a warning) until free-threaded builds are tested in CI.

## Licence

Apache-2.0 OR MIT, at your option.
