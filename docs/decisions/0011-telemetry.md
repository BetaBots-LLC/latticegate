---
title: "ADR 0011: Telemetry — OpenTelemetry signals without a dependency in TypeScript, the metrics and tracing facades behind a feature in Rust"
status: proposed
date: 2026-12-08
---

# ADR 0011: Telemetry for every verification

## Context

A team moving its services to post-quantum tokens needs to see what they
accept: how many requests still arrive with a classical token, why
requests are refused, how often the issuer's key set is fetched, how long
verification takes (issue 35). Until now the only hook was `onError` /
`on_reject`, which reports refusals one at a time and leaves counting,
labelling and exporting to each application, and which carries the error
message (written for logs, it quotes values from the token).

Telemetry is also an attack surface. A label built from the request lets a
client choose a time series (the `alg` header of a refused token is
whatever the client wrote), and a label built from the token, a claim, a
key or an error message carries data out of the service into dashboards
that many more people read.

Five questions had to be settled: the dependencies, the signals and their
names, what may be an attribute, what a telemetry failure may do, and the
cost for an application that does not use it.

## Decision

### 1. TypeScript: an option, no dependency

`createAuthenticator` (and so every adapter's `requireAuth`) and
`createRemoteJwkSet` take an optional `telemetry: { meter, tracer }`. The
package does not depend on `@opentelemetry/api`: it describes the methods
it calls (`createCounter`, `createHistogram`, `add`, `record`, `startSpan`,
`setAttribute`, `setStatus`, `end`) with structural types, which a `Meter`
and a `Tracer` of `@opentelemetry/api` satisfy. A type test and a run-time
test against the real API and SDK (`@opentelemetry/api` 1.10.0,
`@opentelemetry/sdk-metrics` and `@opentelemetry/sdk-trace` 3.1.2, development
dependencies only) prove it. The option is checked when the authenticator is
created, as every option is (`ERR_CONFIGURATION`). With `jwksUri`, the
authenticator passes the option on to the key set it makes.

The token exchange (`latticegate/exchange`, `exchange` in Rust) has no
`telemetry` option yet. What it verifies is an identity provider's
classical token, whose verifications must not be counted in
`latticegate.verifications` (the share of classical tokens at the door
would then include the exchange's traffic), so it needs instruments of
its own (an exchange counter by outcome and preset), designed in both
languages; its `onExchange` and `onError` hooks report every exchange in
the meantime. Its provider key set records nothing either.

### 2. Rust: the `metrics` and `tracing` facades, behind a feature

A new feature of `latticegate-tower`, `telemetry`, off by default, adds two
optional dependencies: `metrics` 0.25 (with `rapidhash`, and
`portable-atomic` on 32-bit targets) and `tracing` 0.1.44 (with
`tracing-core`; without default features, so without its proc macros).
They are facades: nothing is recorded until the application installs a
`metrics` recorder or a `tracing` subscriber, and the exporter (Prometheus,
OpenTelemetry through `tracing-opentelemetry` or an OpenTelemetry `metrics`
exporter) is the application's choice. The `opentelemetry` crate itself was
not chosen: it would tie every user of this crate to one version of its
API, while the facades leave the exporter, and its version, to the
application (the OpenTelemetry exporters for both facades exist). Both crates need at most Rust 1.85, the
workspace's minimum (`metrics` 0.25 declares exactly 1.85); licences MIT
or MIT/Apache-2.0, allowed by `deny.toml`. This changes the dependency set
that [ADR 0005](0005-http-middleware-and-its-dependencies.md) decided for
`latticegate-tower`, only behind the feature; `latticegate-jose` and
everything below it are unchanged.

Every `AuthLayer` and `RemoteJwks` records when the feature is on (the
facades have no per-object switch). For `latticegate-jose`'s migration
verifier, which no layer uses because it accepts classical tokens,
`telemetry::verify(&verifier, token)` records the same signals, so a
migration counts its classical tokens as accepted and classical.

No floating point is needed: the histogram is recorded as a `Duration`,
which the `metrics` facade converts to seconds; the workspace's
`float_arithmetic = "deny"` stands, with no exception.

### 3. The signals and their names

The same names and meanings in both languages, following the OpenTelemetry
naming conventions (dotted lower-case namespaces, `error.type` for the
reason of a failure, UCUM units):

- `latticegate.verifications`, a counter (`{verification}`): one per
  request the middleware authenticates, by
  `latticegate.verification.outcome` (`accepted`, `refused`, `unavailable`,
  `error`), `latticegate.algorithm.name`, `latticegate.algorithm.class`
  and, unless accepted, `error.type`;
- `latticegate.verification.duration`, a histogram (`s`), by outcome,
  algorithm name and class;
- `latticegate.jwks.fetches`, a counter (`{fetch}`), by
  `latticegate.jwks.fetch.outcome` (`fetched`, `failed`, `refused`),
  `latticegate.jwks.fetch.reason` (`load`, `refresh`, `unknown_kid`) and,
  unless fetched, `error.type`;
- the spans `latticegate.verify` and `latticegate.jwks.fetch`, of kind
  internal, with the same attributes, ended with the status `ERROR` (no
  message) unless the verification was accepted or the fetch fetched.

Cache hits are not counted (one per request, the counter of verifications
already says it); there is no "not modified" outcome because the key
cache sends no conditional requests. They are listed once, in
[docs/telemetry.json](../telemetry.json); the tests of both languages
compare what they record with it, and the reference page
([docs/telemetry.md](../telemetry.md)) is generated from it. They are API
([versioning.md](../versioning.md)).

### 4. Attributes: closed sets only

Every attribute value is one of the constants listed: never the token or a
part of it, a claim value, a `kid`, a `jti`, a subject, a key, a URL or an
error message. The algorithm of a refused token comes from its header,
which the client wrote: it is read without verifying, from at most 4,096
characters, and mapped to its exact name if it is one of 20 names this
project knows (the ML-DSA algorithms, the classical JOSE algorithms, HMAC,
`none`), or `other`; its class follows from the name. The error type is
the stable `ERR_*` code (the Rust crate maps its errors to the npm
package's codes, as the WebAssembly binding does) or `_OTHER`. The bound on
attribute sets is therefore the product of the sets, whatever the traffic:
2,772 for `latticegate.verifications`, 84 for the histogram, 27 for the
fetches. A test in each language sends ten thousand made-up `alg` values
and checks that they all become `other`; another plants the token, its
parts, every claim, the `kid`, the key, the URL with a query and the
`Authorization` header, and searches everything the exporter (TypeScript)
or a recording recorder and subscriber (Rust) received.

The issuer and the audience are not attributes: they are configuration,
the same for every verification of one authenticator, they would make the
bound depend on configuration, and the place to name a service is the
OpenTelemetry resource (`service.name`), or in TypeScript a `Meter` per
authenticator.

### 5. Never in the request path

Whatever the meter, a span or an exporter throws is caught in TypeScript; in
Rust a panic of the recorder or the subscriber is caught (`catch_unwind`;
not with `panic = "abort"`). A test in each language checks that every
request gets the same answer with a failing telemetry backend as without
one.

### 6. The cost without it

In Rust, without the feature, the probes are empty types whose methods do
nothing, and the crate's dependencies are unchanged. In TypeScript the code
is loaded by `latticegate/auth` (and so every adapter) and
`latticegate/jwks`, whether the option is used or not, since the factory
must check it synchronously. `scripts/size.mjs`: `latticegate/auth` grows
from 59,477 to 72,264 bytes of JavaScript (+12,787; gzip -9: 17,953 to
21,230, +3,277), about 1% of what an application that imports it loads
(the WebAssembly module alone is 319,633 bytes gzip). The root entry,
`latticegate/exchange`, `latticegate/client`, `latticegate/issuer` and
`latticegate/session` do not load it, and a test keeps `dist/telemetry.js`
under 3,600 bytes gzip.

## Consequences

- The instrument and attribute names, units and values are API: a change is
  a breaking change, and a new value of a closed set (a new error code, a
  new algorithm name) is a minor release that raises the documented bound.
- Applications get a dashboard of their migration without code of their
  own, and the share of classical tokens is one query
  ([Watch a migration](../recipes/watch-a-migration.md)).
- Two lists must stay equal; the shared data file and the two tests that
  read it make a drift fail CI.
- The `metrics` facade has no UCUM annotation units: Rust describes the
  counters as `count` and the histogram as `seconds`
  ([parity.md](../parity.md#telemetry-the-telemetry-option-and-the-telemetry-feature)).

## Alternatives considered

- **A dependency on `@opentelemetry/api`** (optional peer). Rejected: one
  more package for every install, a version range to keep current, and the
  types used are six methods.
- **Labels with the raw `alg`, or with the issuer.** Rejected: an
  unbounded label set, chosen by clients.
- **Logs instead of metrics.** `onError` / `on_reject` remain for logs;
  counting and aggregating them is the job this feature does once.
- **The `opentelemetry` crate directly in Rust.** Rejected, see 2.
