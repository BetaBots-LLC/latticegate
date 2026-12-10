---
title: "ADR 0015: A Go module in this repository, on the standard library, sharing the vectors and the request cases"
status: proposed
date: 2026-12-09
---

# ADR 0015: The Go module

## Context

[ADR 0001](0001-rust-as-the-implementation-language.md) decided that Go
users get a native Go module rather than cgo bindings to the Rust core: Go
services avoid cgo for cryptography, and Go's standard library has its own
ML-KEM and ML-DSA. Issue 41 asks for that module (the token layer, the
issuer, a cached remote JWK Set, `net/http` middleware and the policy
profiles) and for a decision first on the minimum Go version, where the
module lives, and how it shares test vectors and request cases with the
other languages.

What the standard library has (read from the package documentation and
the release notes at go.dev, and tried with Go 1.26.0 and 1.27.5 on
2026-12-09):

- **`crypto/mlkem`**, since Go 1.24: ML-KEM-768 and ML-KEM-1024 (no
  ML-KEM-512), keys from the 64-byte seed. Not used here: the Go module has
  no ML-KEM API.
- **`crypto/mldsa`**, since **Go 1.27** (August 2026). Go 1.26 has the
  implementation only under `crypto/internal`, which cannot be imported;
  that is why `interop/go` reports every ML-DSA operation as not supported.
  The package is part of the standard library proper: no `GOEXPERIMENT`,
  covered by the Go 1 compatibility promise like the rest. It offers
  ML-DSA-44, -65 and -87 (`MLDSA44()`, ...); `NewPrivateKey(params, seed)`
  from exactly the 32-byte seed, and `PrivateKey.Bytes()` returns the seed,
  so ADR 0004's "the seed is the private key" holds with no conversion;
  `Sign` is hedged (randomness from the module's own DRBG; the `io.Reader`
  argument is ignored) and `SignDeterministic` is deterministic; an
  `Options.Context` of up to 255 bytes; external μ for signing through
  `crypto.MLDSAMu` (RFC 9881), but no public verification of μ;
  `NewPublicKey` accepts every encoding of the right length (FIPS 204,
  Algorithm 23 checks nothing else); keys are safe for concurrent use.
  With the FIPS 140-3 Go Cryptographic Module v1.0.0 selected
  (`GOFIPS140=v1.0.0`), its constructors and `Verify` return errors; the
  module needs v1.26.0 or later of that module, or the default.
- **`encoding/json/v2`** and **`encoding/json/jsontext`** are new in Go
  1.27 and refuse duplicate names and invalid UTF-8 by default, but a build
  with `GOEXPERIMENT=nojsonv2` removes them, and their nesting limit and
  number rules are not latticegate-jose's.

The installed `crypto/mldsa` reproduces RFC 9964, Appendix A byte for byte
(deterministic signatures over the examples' signing inputs), which the
module's tests check.

## Decision

### 1. In this repository, directory `go/`

The module is `github.com/BetaBots-LLC/latticegate/go`, in `go/`. The root
package is `latticegate` (keys, JWKs, JWS and JWT signing, the
`Verifier`); what an application may not need is a sub-package:
`middleware`, `issuer`, `jwks`, `policy` and `latticegatetest`. One
repository keeps the shared vectors and request cases next to every
implementation that must pass them, and a change to a rule changes all
three kits in one pull request.

Releases are tags `go/vX.Y.Z` (the form Go requires for a module in a
sub-directory) with the version of everything else, pushed by the
maintainer at a release ([releasing.md](../releasing.md#the-go-module)).
No version string lives in Go source: the module's version is its tag.

The minimum Go version is **1.27.0**, the first with `crypto/mldsa`;
`go.mod` says `go 1.27.0`, and an older `go` command fetches a newer
toolchain by itself (`GOTOOLCHAIN=auto`, the default). CI tests 1.27.0 and
the current release.

### 2. The standard library only

`go/go.mod` has no `require`, and nothing uses cgo. The policy profiles are
TOML, which the standard library cannot read: `scripts/build-go-policy.py`
copies `crates/policy/profiles/*.toml` to `go/policy/profiles.json`, which
the `policy` package embeds, and CI fails when the copy is out of date
(`--check`). The script refuses a member it does not know, so that a new
kind of rule cannot be ignored silently. `go/policy` implements the
decision engine of `crates/policy/src/engine.rs` (`decide_algorithm`, rule
for rule) over a hand-written registry of the 42 algorithms of
`crates/policy/src/registry.rs`; its tests compare every decision with the
generated table of `docs/profiles.md`, for every profile and algorithm, as
the npm package's `test/policy.test.ts` does.

Adapters for chi, gin and echo are a few lines each (chi and echo take
`net/http` middleware as it is). They live in a second module,
`go/examples`, whose `go.mod` requires those frameworks, so that the main
module stays without dependencies; its tests run the request cases (below)
against each adapter.

### 3. Scope

In Go: ML-DSA-44, -65 and -87 tokens and AKP JWKs (RFC 9964: thumbprints,
JWK Sets), `Sign`, `SignJWS` and `VerifyJWS`, the `Verifier`, the
access-token issuer with its JWK Set and key rotation, the cached remote JWK
Set, `net/http` middleware with the verified token in the request's context,
the test helper (`latticegatetest`, the counterpart of
`latticegate/testing`), and the policy profiles' dated decisions.

Not in Go: the token exchange, classical verification during a migration,
sessions, telemetry, SLH-DSA, ML-KEM APIs, custom TOML profiles, token size
budgets, and the public adapter kit (the cases run against the Go adapters
in this repository's tests, as the Rust adapters' do).
[parity.md](../parity.md#go-the-same-behaviour-on-the-standard-library)
lists them.

### 4. One strict JSON reader

`encoding/json` (v1) accepts a member name twice (the last wins), replaces
invalid UTF-8 and lone surrogate escapes with U+FFFD, and matches struct
fields without regard to case; each lets the Go module read a token
differently from the Rust core. Token headers, claims, JWKs and JWK Sets are
therefore read by `go/internal/strictjson`, written by hand, which follows
`crates/jose/src/json.rs` (serde_json underneath): a name twice in one
object is refused at every depth; invalid UTF-8 and escapes of lone
surrogates are refused; nothing but whitespace may follow the value; arrays
and objects nest at most 127 levels; numbers follow RFC 8259 and one that
overflows a float64 is refused; names compare exactly after escapes are
resolved. Its tests run the inputs of the Rust reader's tests, and an
integer claim is read as serde_json's `as_i64` reads it (`-0` and `1.0` are
not integers). `encoding/json/v2` is not used for this: a build tag can
remove it, and its rules are not the core's.

The verified claims are handed out as a map from that reader. For a struct,
the `Payload` bytes are there to decode, and the documentation recommends
`encoding/json/v2`, whose name matching is exact.

### 5. The request cases as data

The adapter kit's cases are TypeScript (`adapterCases` in
`packages/latticegate/src/testing.ts`). `packages/latticegate/scripts/export-adapter-cases.mjs`
writes them once to `vectors/adapter-cases/cases.json`, the file other
languages read, and CI fails when the kit and the file drift (`--check`).
No signed token is stored: secret scanners read compact JWTs as leaked
credentials (`scripts/check-no-token-fixtures.py`), so each token is stored
as the key that signs it (made at test time), its header members and claims,
times as offsets, and the changes made to it after signing; a header value
or path that holds a token is a list of text and token parts. The format,
which a Python package can read with its standard library, is in
[vectors/README.md](../../vectors/README.md#adapter-cases).

The Go middleware's tests send every case, byte for byte, to a real
`net/http` server on a loopback socket (two `Authorization` lines arrive as
two), and check status, headers, body, the code `OnError` received, that a
refusal says nothing about why and repeats nothing of the request, and that
a value planted in the request context before the middleware is replaced or
never reaches the route.

### 6. Interop

`scripts/interop.sh` gains a step in which tokens and JWKs cross between Go
(`interop/go-tokens`, on the module itself), Rust (latticegate-jose,
`interop/src/tokens.rs`) and TypeScript (the built npm package,
`interop/node/tokens.mjs`) in every direction: each emits keys, a JWK Set,
valid tokens and nineteen mutations of each (a flipped signature, a changed
payload, a switched `alg`, `none`, an unknown `kid`, five parts, padding, an
over-long token, and tokens signed with an expired, early, unknown-issuer,
other-audience, `JWT`-typed, duplicated-claim, string-`exp`, `exp`-less,
`crit` or `b64: false` header or payload); each other implementation must
import the keys, derive the same public keys and thumbprints, accept the
valid tokens with the claims as signed, and refuse each mutation with the
producer's error code.

### 7. Fuzzing

Native Go fuzz tests (`go test -fuzz`) for the strict JSON reader
(`FuzzParse`), compact JWS parsing and every check of the verifier
(`FuzzVerify`), JWK and JWK Set parsing (`FuzzParseJWK`) and the
`Authorization` header parser (`FuzzBearerToken`), seeded from the shared
cases; CI runs each for a short time on every change to the module.

## Consequences

- Go services get the same tokens, keys, answers and error codes as the
  Rust and TypeScript kits, with nothing to vendor and no cgo.
- Three implementations of the token checks must stay in step. The shared
  cases, the token interop and the decisions table of `docs/profiles.md`
  catch a drift; `docs/parity.md` lists the deliberate differences.
- Go cannot wipe a seed from memory when a key is no longer used:
  `crypto/mldsa` holds it, and the garbage collector may have copied it. A
  `PrivateKey` never prints or marshals its seed by accident; that is what
  the module can promise.
- The examples module has third-party dependencies (chi, gin, echo), which
  Dependabot watches; it is not published.

## Alternatives considered

- **A repository of its own** (`latticegate-go`): a shorter import path, but
  the vectors and cases would be copied or fetched, and a rule changed in
  one repository would reach the other later.
- **cgo bindings to the Rust core**: ADR 0001 rejected them.
- **Cloudflare circl's ML-DSA** for Go 1.26: a dependency, where Go 1.27's
  standard library has ML-DSA.
- **`encoding/json/v2` as the strict reader**: removed by
  `GOEXPERIMENT=nojsonv2`, and its limits are not the core's.
- **A Go TOML reader** for the profiles: a dependency, or a parser to
  maintain; the generated JSON is checked in CI instead.
