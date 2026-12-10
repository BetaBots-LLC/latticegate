---
title: "ADR 0013: actix-web in a crate of its own, tonic as a feature of latticegate-tower, one core for both"
status: proposed
date: 2026-12-08
---

# ADR 0013: actix-web and tonic

## Context

`latticegate-tower` protects everything built on Tower: axum, hyper, and
tonic through its Tower layers. Two kinds of service were left out
(issue 30). actix-web has its own middleware trait (`Transform`), its own
HTTP types (on `http` 0.2, where the rest of the project is on `http` 1),
its own server and its own runtime. gRPC services usually check credentials
in a tonic interceptor, which reads metadata rather than headers and refuses
with a gRPC status rather than an HTTP answer.

[ADR 0005](0005-http-middleware-and-its-dependencies.md) confines the HTTP
stack, the async runtime and TLS to one crate, so that the token and
primitive crates stay free of them. Three questions had to be settled: how
the new adapters reach the existing checks without a second copy of them,
where they live, and what a synchronous interceptor can do with a key set
that is fetched asynchronously.

## Decision

### 1. One core: the checks are reachable without Tower types

The reading of the `Authorization` header, the verification, the mapping of
a refusal to an answer and the telemetry stay in `latticegate-tower`, once.
What was reachable only through `http::HeaderMap` or a Tower service became
a public, documented API of that crate, which all three adapters use:

- `AuthLayer::authenticate_values(lines)`: the values of the request's
  `Authorization` header lines as bytes, in the order they arrived, in; the
  `VerifiedToken` or the `Rejection` out. The same reading of the header
  (the parser that the fuzz target `bearer` drives, now over field values
  instead of a `HeaderMap`), the same checks in the same order, the same
  `on_reject` hook and telemetry. `authenticate(&HeaderMap)` and the Tower
  service call it.
- `Rejection::code()`: the stable error code of a refusal (`ERR_BEARER_*`,
  `ERR_JWT_*`, `ERR_INSUFFICIENT_SCOPE`, `ERR_JWKS_*`, the npm package's
  codes), until now private to the `telemetry` feature.
- `Rejection::response()`, `status()` and `www_authenticate()` (already
  public) remain the one HTTP mapping: the actix-web adapter copies the
  status, headers and (since issue 68) JSON body of `response()` into its
  own response type.
- With `tonic`: `Rejection::grpc_status()`, the one gRPC mapping.
- `MalformedCredentials::BinaryAuthorization` (the enum is
  `#[non_exhaustive]`): a gRPC request with `authorization-bin` metadata.

The cases every adapter must answer alike are in one place: since issue 68
the adapter kit's own, `vectors/adapter-cases/cases.json`, which
`crates/tower/tests/adapter_cases/` reads for the axum test, the tonic test
and the actix-web test (which includes it), each through its real
framework on a loopback socket, as the Go and Python tests read it.

### 2. actix-web: a crate of its own, `latticegate-actix`

actix-web brings its own HTTP stack and runtime, which ADR 0005 confines to
one crate; a feature of `latticegate-tower` would add them, and their
minimum Rust version (below), to every build of that crate with
`--all-features`. So `latticegate-actix` is a crate of its own: an
`AuthMiddleware` (`Transform`), its builder (the options of
`AuthLayerBuilder` under the same names, forwarded, plus `From<AuthLayer>`),
and an `Auth<C>` extractor. It depends on `latticegate-tower` with default
features off, and passes `fetch`, `testing`, `telemetry` and `dit` through.

What `latticegate-tower` pulls without features (`cargo tree -p
latticegate-tower -e normal`, 2026-12-08): `latticegate-jose` and the
primitives below it, `http` 1 and `bytes`, `tower-layer` and
`tower-service`, `futures-util` (with `futures-core`, `futures-task`,
`slab`), `arc-swap`, `pin-project-lite`, `tokio` with `time` and `rt`, and
`serde`/`serde_json`. No hyper, h2, rustls, aws-lc or axum.

What `latticegate-actix` pulls without features (`cargo tree -p
latticegate-actix -e normal`, with actix-web 4.22.0): 121 distinct
packages, the above plus actix-web's own stack (`actix-web`, `actix-http`,
`actix-server`, `actix-rt`, `actix-router`, `actix-codec`, `actix-service`,
`actix-utils`, `tokio` with `net`, `mio`, `socket2`, `http` 0.2, `time`).
No hyper, h2, rustls, aws-lc, axum or tonic; hyper and rustls come only with
`fetch`, the HTTPS client of `RemoteJwks`. Two versions of `http` are in the
tree (actix-web's 0.2 and the core's 1).

A crate for the core alone, so that actix-web users would not get Tower
types, was considered: it would spare them `tower-layer` and
`tower-service`, two crates of trait definitions without dependencies, and
nothing else, since the core's public types (`Rejection::response`,
`RemoteJwks`) are on `http` 1 anyway. Not worth another crate to publish
and version.

### 3. tonic: a feature `tonic` of `latticegate-tower`

tonic's server is a Tower service, which this crate already serves; an
interceptor needs only tonic's `Request`, `Status` and metadata types. The
feature depends on tonic 0.14 without default features (no transport, so no
hyper server, h2 or axum), which adds `tonic`, `base64`, `http-body`,
`http-body-util`, `percent-encoding`, `pin-project`, `sync_wrapper`,
`tokio-stream` and `tracing` (`cargo tree -p latticegate-tower -e normal
--features tonic`, compared with no feature). It provides:

- `GrpcAuthLayer` (`auth.grpc()`): the layer's own service, answering a
  refusal as a gRPC status (a trailers-only response) instead of an HTTP
  status. The recommended form.
- `AuthInterceptor` (`auth.interceptor()?`): a tonic interceptor.

Both read ASCII `authorization` metadata exactly as the layer reads the
header; any `authorization-bin` entry is refused as malformed
(`ERR_BEARER_MALFORMED`: a credential in a form the layer never reads, not a
second one; issue 68).
Refusals map to `UNAUTHENTICATED` (no, malformed or invalid credential),
`PERMISSION_DENIED` (missing scope) and `UNAVAILABLE` (key set unavailable,
with `retry-after` metadata). The error code goes in the ASCII metadata
entry `latticegate-error-code`, not in the status details:
`grpc-status-details-bin` carries a `google.rpc.Status` protobuf that
clients decode, which a bare code would break, and which this crate would
need a protobuf encoder to write. The status message is a fixed sentence per
kind of refusal that says what to do; it never carries the token, a claim
or a key ID.

### 4. A synchronous interceptor and an asynchronous key set

tonic calls an interceptor as `FnMut(Request<()>) -> Result<Request<()>,
Status>`: it cannot await. `RemoteJwks` fetches, joins fetches in
progress, refreshes early and refetches for an unknown key ID, all
asynchronously. Blocking inside the interceptor (`block_in_place`) would
stall a runtime worker and panics on a current-thread runtime; answering
from the cached set and refusing whenever a fetch is needed would refuse
valid tokens at start-up, at every expiry and at every key rotation. So:

- `auth.interceptor()` refuses a layer with a `RemoteJwks` with a
  `ConfigError` that names `auth.grpc()`; the interceptor is for keys held
  in memory (`key`, `key_set`, `verifier`), where verification never waits.
- `GrpcAuthLayer` is the form for a remote key set, and is documented as
  the recommended one.

The plain `AuthLayer` in front of a tonic server also works; its HTTP
answers are mapped by the client (400 becomes `INTERNAL`), without the error
code, and it does not see `authorization-bin`. A test shows it; the
documentation points to `auth.grpc()`.

### 5. Versions and minimum Rust versions

Current stable releases on 2026-12-08: actix-web 4.22.0 (Rust 1.89) and
tonic 0.14.9 (Rust 1.88).

- tonic: the feature requires 0.14.5 (Rust 1.75), so `latticegate-tower`
  keeps its minimum of 1.85 with `tonic`. The repository's lockfile, resolved
  for 1.85, holds 0.14.5; the tests also pass with 0.14.9.
- actix-web: every release that builds with Rust 1.85 (4.12.1 and earlier,
  with actix-http 3.11 and `time` 0.3.45) has open advisories:
  RUSTSEC-2026-0446, -0447, -0448, -0455, -0552, -0553 and -0554 (actix-web
  and actix-http: request smuggling, decompression and stack exhaustion) and
  RUSTSEC-2026-0009 (`time`). The fixed releases need Rust 1.88 (`time`
  0.3.47) and 1.89 (actix-web 4.18.2, actix-http 3.21.3). `latticegate-actix`
  therefore has its own minimum, **Rust 1.89**, requires actix-web 4.21 (the
  first that requires a fixed actix-http) and `time` 0.3.47 (a version floor
  only; actix-web asks for any 0.3), and is tested with actix-web 4.22.0. The
  other crates keep 1.85 (1.87 with `classical`); the MSRV job checks them
  without `latticegate-actix`, and `latticegate-actix` with 1.89.

## Consequences

- `latticegate-tower`'s public API grows (`authenticate_values`,
  `Rejection::code`, the `tonic` items, one `MalformedCredentials`
  variant); nothing is removed or changed.
- One more crate to publish; its first version is published by hand
  ([releasing.md](../releasing.md)).
- The workspace has two minimum Rust versions besides `classical`'s. A
  `cargo update` resolves for the lowest (1.85) and would bring `time` back
  to 0.3.45 but for the floor; `cargo deny check` fails on any such
  regression.
- The TypeScript adapters answer with a short JSON body; the Rust adapters,
  actix-web included, answer with an empty one, as `AuthLayer` does
  ([parity.md](../parity.md)).

## Alternatives considered

- **actix-web as a feature of `latticegate-tower`.** Rejected: features are
  additive, so `--all-features` builds (docs.rs, CI, any dependent that
  turns it on) would carry a second HTTP server stack and a minimum of Rust
  1.89 into the Tower crate.
- **tonic in a crate of its own.** Rejected: the interceptor and the gRPC
  answers are a few hundred lines over the same Tower types; the
  dependency they need is small and behind a feature.
- **An interceptor that fetches in the background and answers from the
  cache.** Rejected (section 4).
- **The error code in `grpc-status-details-bin`.** Rejected (section 3).
