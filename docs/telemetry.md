---
title: Telemetry
status: living document
date: 2026-12-08
---

# Telemetry: metrics and spans of every verification

The middleware can report what it accepts and refuses, as OpenTelemetry
metrics and spans: how many requests still arrive with a classical token
during a migration, why requests are refused, how long verification takes,
how often the issuer's key set is fetched. It is off unless you turn it on,
and the names below are the same in both languages. From 0.2.0 (not in
0.1.1).

| | TypeScript (`latticegate`) | Rust (`latticegate-tower`) |
| --- | --- | --- |
| Turn it on | the `telemetry` option: `{ meter, tracer }` from `@opentelemetry/api`, on `createAuthenticator`, every adapter's `requireAuth`, and `createRemoteJwkSet` | the `telemetry` feature: every `AuthLayer` and `RemoteJwks` records through the [`metrics`](https://docs.rs/metrics) and [`tracing`](https://docs.rs/tracing) facades |
| Dependencies added | none: the option takes any object with the methods it calls | `metrics` and `tracing`, optional, behind the feature ([ADR 0011](decisions/0011-telemetry.md)) |
| Exporting | your OpenTelemetry SDK (`@opentelemetry/sdk-metrics`, `@opentelemetry/sdk-trace`, an OTLP or Prometheus exporter) | a `metrics` recorder (an OpenTelemetry or Prometheus exporter) and a `tracing` subscriber (`tracing-opentelemetry`) |
| The migration verifier | none (the package verifies ML-DSA only) | `telemetry::verify(&verifier, token)` records `latticegate-jose`'s migration verifier the same way |

```ts
import { metrics, trace } from "@opentelemetry/api";
import { requireAuth } from "latticegate/hono";

app.use("/api/*", requireAuth({
  issuer, audience: "orders-api", jwksUri,
  telemetry: { meter: metrics.getMeter("latticegate"), tracer: trace.getTracer("latticegate") },
}));
```

```toml
latticegate-tower = { version = "0.2", features = ["fetch", "telemetry"] }
```

## What is recorded

These names, units and values are API ([versioning.md](versioning.md)): a
change is a breaking change. They are listed once, in
[telemetry.json](telemetry.json), which the tests of both implementations
compare with what they record, and from which the tables below are generated
(a test fails when they differ).

<!-- telemetry:table:start -->
| Instrument | Kind | Unit (Rust `metrics`) | Description | Attributes | Attribute sets, at most |
| --- | --- | --- | --- | --- | ---: |
| `latticegate.verifications` | counter | `{verification}` (`count`) | Token verifications, one per request the middleware authenticates, by outcome, algorithm, algorithm class and the error code of a refusal | `latticegate.verification.outcome`, `latticegate.algorithm.name`, `latticegate.algorithm.class`, `error.type` (unless accepted) | 2,772 |
| `latticegate.verification.duration` | histogram | `s` (`seconds`) | Time to authenticate a request, waiting for the issuer's keys included | `latticegate.verification.outcome`, `latticegate.algorithm.name`, `latticegate.algorithm.class` | 84 |
| `latticegate.jwks.fetches` | counter | `{fetch}` (`count`) | Fetches of the issuer's JWK Set, by outcome and by what caused them | `latticegate.jwks.fetch.outcome`, `latticegate.jwks.fetch.reason`, `error.type` (unless fetched) | 27 |

| Span | Kind | Attributes | Error status |
| --- | --- | --- | --- |
| `latticegate.verify` | internal | `latticegate.verification.outcome`, `latticegate.algorithm.name`, `latticegate.algorithm.class`, `error.type` (unless accepted) | unless accepted |
| `latticegate.jwks.fetch` | internal | `latticegate.jwks.fetch.outcome`, `latticegate.jwks.fetch.reason`, `error.type` (unless fetched) | unless fetched |

| Attribute | Meaning | Values |
| --- | --- | --- |
| `latticegate.verification.outcome` | How the request was answered: accepted (passed on), refused (400, 401 or 403), unavailable (503, the issuer's keys could not be had) or error (500, a broken configuration; TypeScript only). | `accepted`, `refused`, `unavailable`, `error` |
| `latticegate.algorithm.name` | The token's alg: of the verified token, or read without verifying from a refused token's header. Exactly one of the names listed; any other value, a header that cannot be read and no token at all are other. | `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `ES256`, `ES384`, `ES512`, `ES256K`, `EdDSA`, `Ed25519`, `Ed448`, `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `HS256`, `HS384`, `HS512`, `none`, `other` |
| `latticegate.algorithm.class` | The class of latticegate.algorithm.name: post-quantum (ML-DSA), classical (quantum-vulnerable: ECDSA, EdDSA, RSA), symmetric (HMAC), none (alg none) or unknown (other). | `post-quantum`, `classical`, `symmetric`, `none`, `unknown` |
| `error.type` | The stable error code of a refusal (ERR_*, the same string in Rust and TypeScript), or _OTHER for a code outside this list. Absent when the outcome is accepted or fetched. | `ERR_BEARER_MISSING`, `ERR_BEARER_MULTIPLE`, `ERR_BEARER_MALFORMED`, `ERR_JWT_TOO_LARGE`, `ERR_JWT_MALFORMED`, `ERR_JWT_ALGORITHM_NOT_ALLOWED`, `ERR_JWT_CRITICAL_HEADER`, `ERR_JWT_UNENCODED_PAYLOAD`, `ERR_JWT_TYPE_MISMATCH`, `ERR_JWT_INVALID_CLAIM`, `ERR_JWT_MISSING_CLAIM`, `ERR_JWT_UNKNOWN_ISSUER`, `ERR_JWT_KEY_NOT_FOUND`, `ERR_JWT_AMBIGUOUS_KEY`, `ERR_JWT_SIGNATURE_INVALID`, `ERR_JWT_EXPIRED`, `ERR_JWT_NOT_YET_VALID`, `ERR_JWT_ISSUED_IN_FUTURE`, `ERR_JWT_AUDIENCE_MISMATCH`, `ERR_JWT_CLAIMS_REJECTED`, `ERR_JWT_TEST_TOKEN`, `ERR_INSUFFICIENT_SCOPE`, `ERR_JWKS_UNAVAILABLE`, `ERR_JWKS_INVALID`, `ERR_JWK_INVALID`, `ERR_CONFIGURATION`, `ERR_PROFILE_INVALID`, `ERR_UNKNOWN_PROFILE`, `ERR_WASM_LOAD`, `ERR_RANDOM_SOURCE`, `ERR_INTERNAL`, `_OTHER` |
| `latticegate.jwks.fetch.outcome` | How a fetch of the JWK Set ended: fetched (a valid set, now in use), failed (no usable answer: network, timeout, status, redirect) or refused (an answer that is not a usable JWK Set). | `fetched`, `failed`, `refused` |
| `latticegate.jwks.fetch.reason` | What caused the fetch: load (no current set cached: the first request, or the set expired), refresh (the early refresh near the end of the cache lifetime) or unknown_kid (a token named a key the set does not have, as after a rotation). | `load`, `refresh`, `unknown_kid` |

`latticegate.jwks.fetches` and `latticegate.jwks.fetch` take only `ERR_JWKS_UNAVAILABLE` and `ERR_JWKS_INVALID` as `error.type`. The histogram's advised bucket boundaries, in seconds: 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5.
<!-- telemetry:table:end -->

`error.type` is the OpenTelemetry attribute for the reason an operation
failed; its values here are the stable error codes of the
[error reference](errors.md), the same strings in Rust and TypeScript. A
span is ended with the status `ERROR` (and no message) when the
verification or the fetch did not succeed, and its status is left unset
otherwise; in Rust that is the field `otel.status_code = "error"`, which
`tracing-opentelemetry` turns into the span's status. The spans have no
events and no links.

## What never appears

The attributes are the security-relevant part of this feature: whatever a
client sends must not become a label, or it could leak into dashboards and
logs, or create a new time series with every request.

- **Only values from the closed sets above.** Never the token or any part of
  it, a claim value, the subject, a `jti`, a `kid`, a key, the JWK Set URL
  (which may carry an API key in its query), or an error message. The error
  messages, which name what to fix, go to `onError` / `on_reject`, never to
  telemetry.
- **The algorithm of a refused token is attacker-controlled.** It is read
  from the token's header without verifying (either base64 alphabet, UTF-8
  JSON, at most 4,096 characters), only to label the refusal, and mapped to
  the closed set: its exact name if it is one of the names listed, `other`
  for anything else. A client cannot create a new value by sending tokens:
  ten thousand made-up `alg` values (random text, control characters,
  Unicode, 20,000-character strings, near misses such as `ml-dsa-65`, object
  property names such as `__proto__`, values that are not strings) all count
  as `other`, which a test in each language checks.
- **No issuer and no audience.** They are configuration, the same for every
  verification of one authenticator, so as attributes they would say
  nothing new, and the bound below would depend on configuration. Name the
  service with your OpenTelemetry resource (`service.name`), or, in
  TypeScript, give each authenticator its own `Meter` (its instrumentation
  scope).

**The cardinality bound** is the product of the closed sets, whatever the
traffic: at most 4 × 21 × 33 = 2,772 attribute sets for
`latticegate.verifications` (outcome, algorithm name, `error.type` or none;
the class follows from the name), 4 × 21 = 84 for the histogram, 3 × 3 × 3 =
27 for `latticegate.jwks.fetches`. In practice far fewer: the outcome follows
from the error code, and an attacker's tokens all land in the few sets of
`other`.

## Never in the request path

Recording cannot change an answer. In TypeScript, whatever the meter, the
tracer, a span or an exporter throws is caught and ignored. In Rust, a
`metrics` recorder or `tracing` subscriber that panics is caught too (unless
the binary is built with `panic = "abort"`). Tests check it: in TypeScript with a
meter, a tracer, a span and an exporter that throw on every call, in Rust
with a recorder and a subscriber that panic on every call; every request
gets the same answer as without them. Without the
option (TypeScript) or the feature (Rust) nothing is recorded and nothing is
added to the request path; the package's size cost is in
[ADR 0011](decisions/0011-telemetry.md).

## Reading it

- **The share of classical tokens over time**, the number to watch during a
  migration, is `latticegate.verifications` with
  `latticegate.algorithm.class = "classical"` over all of them:
  [Watch a migration](recipes/watch-a-migration.md) has the query in PromQL
  and in SQL.
- **Why requests are refused:** `latticegate.verifications` by `error.type`.
  A rise of `ERR_JWT_KEY_NOT_FOUND` with `latticegate.jwks.fetches` of
  reason `unknown_kid` and outcome `fetched` is a key rotation being picked
  up; with outcome `failed`, the issuer is unreachable.
- **Is the issuer's key set healthy:** `latticegate.jwks.fetches` by outcome;
  outcome `refused` means the issuer serves a set this service will not use
  ([errors.md](errors.md#err_jwks_invalid)).

Exporters translate the names for their backend: Prometheus, for example,
receives `latticegate_verifications_total` with the label
`latticegate_algorithm_class` (dots become underscores, a counter gets
`_total`, a unit in braces is dropped).

## Differences between the languages

[parity.md](parity.md#telemetry-the-telemetry-option-and-the-telemetry-feature) lists them: the outcome `error` (an
answer of 500) exists in TypeScript only; Rust's units are the `metrics`
facade's (`count`, `seconds`), the UCUM units above are TypeScript's and the
OpenTelemetry names'; histogram buckets are advised by the TypeScript
instrument and configured in the Rust exporter.
