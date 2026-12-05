---
title: "ADR 0005: HTTP middleware lives in its own crate, and its HTTPS client is optional"
status: accepted
date: 2026-12-05
---

# ADR 0005: HTTP middleware lives in its own crate, and its HTTPS client is optional

## Context

Verifying a token is one function call. Protecting a service takes more:
reading the `Authorization` header the way RFC 6750 and RFC 9110 require,
answering 400, 401, 403 or 503 without leaking why, and keeping the issuer's
JWK Set fresh. The last part is where applications go wrong. The first
version of this project's own example fetched the JWK Set once per concurrent
request, did not rate-limit failed fetches and had no timeout; a review found
all three.

That code belongs in the library, once, with tests. It needs dependencies the
token and primitive crates must not have: an async runtime, an HTTP client and
a TLS stack.

## Decision

- **A separate crate, `latticegate-tower`**, holds the Tower layer, the axum
  extractor and the remote JWK Set cache. `latticegate-jose` and everything
  below it stay free of HTTP, async runtimes and TLS. The npm package does the
  same with subpath exports (`latticegate/jwks`, `latticegate/auth` and the
  framework adapters), which load no framework code from the root export.
- **Without features the crate has no HTTP client and no TLS library.** The
  fetch and the clock are traits; applications can supply their own client.
- **The built-in client is behind the `fetch` feature**: hyper (HTTP/1.1
  client only) over rustls with the aws-lc-rs provider, TLS 1.3 only. This is
  the stack that offers the X25519MLKEM768 hybrid key exchange first by
  default, checked against rustls 0.23.48 and against live handshakes, not
  assumed. A JWK Set fetched over a connection an attacker can later decrypt
  is still public data, so this is about consistency with what the project
  recommends, not a confidentiality requirement.
- **One reference behaviour in both languages**: https only (plain http for
  loopback, or by an option whose name says it is dangerous); one fetch shared
  by every waiting request; a cache lifetime (5 minutes, at most a day) with
  an early refresh near its end that never makes other requests wait; at most
  one refetch per cool-down (30 seconds) for an unknown key ID, with failed
  attempts counted and a successful routine refresh not counted, so that a
  key rotation is picked up at once; a timeout (5 seconds); limits on body
  size and key count; no redirects unless allowed, and then only on the same
  origin; a set that contains private or symmetric key material refused as a
  whole; a refused or failed refetch never replaces a set that is still
  current; a panic in a fetch counts as a failed attempt; fail closed, with no
  grace period for an expired set.
- **Access tokens only, by default.** The middleware requires the `typ`
  header `at+jwt` (RFC 9068; RFC 8725, Section 3.11), so that an ID token or
  another JWT from the same issuer is not accepted as an access token. The
  issuer helper of the npm package issues tokens that way. Another type, or
  none, is an explicit option.
- **Post-quantum only at the door.** The layer refuses to build with a
  classical algorithm in its allow-list. Accepting classical tokens during a
  migration remains possible, deliberately, through `latticegate-jose`'s
  migration verifier.

## Consequences

- aws-lc-rs brings C and assembly code into builds that enable `fetch`. That
  code is transport security for a public document; it is not used to verify
  tokens, and the primitives' rule against `unsafe` and against dependencies
  is unchanged. The dependency policy (`deny.toml`) covers the new packages.
- The gateway planned in the [roadmap](../roadmap.md) builds on this crate's
  layer and key-set cache instead of growing its own.
- Two implementations of the same behaviour (Rust and TypeScript) can drift.
  Each has the same adversarial tests (concurrent cold start, forged key-ID
  floods, rotation, hanging and failing fetches), and a change to one is
  expected to come with the same change to the other.

## Alternatives considered

- **Put the layer in `latticegate-jose` behind a feature.** Rejected: features
  are additive across a dependency graph, so one crate enabling it would pull
  an async runtime into every user of the token crate.
- **reqwest as the client.** Rejected for weight: it enables far more than one
  GET needs, and its TLS defaults are chosen for general use, not for this
  project's.
- **No built-in client.** Rejected: the five-minute start would begin with
  "first, write an HTTP client", and each application would choose its own
  TLS settings.
