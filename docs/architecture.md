---
title: Architecture
status: living document
date: 2026-12-04
---

# Architecture

latticegate is built in layers. Each layer can be used on its own, each has a
smaller audit surface than the one above it, and nothing above the primitives
depends on *which* implementation of the primitives is in use.

```mermaid
flowchart TB
    subgraph L3["Layer 3 — Gateway (planned)"]
        GW["PQC-first reverse proxy:<br/>hybrid TLS by default, token verification<br/>and exchange, negotiated-algorithm telemetry"]
    end
    subgraph L2["Layer 2 — Migration toolkit"]
        JOSE["latticegate-jose<br/>JWT / JWS / JWK (RFC 9964)"]
        POLICY["Policy profiles<br/>cnsa2 · nist-default · pq-web · compat"]
        CLI["latticegate CLI<br/>keys, tokens, size budgets"]
        NPM["npm package (WebAssembly)<br/>browser · Node.js · edge"]
    end
    subgraph L1["Layer 1 — Algorithm-agile core"]
        CORE["latticegate<br/>runtime-selected algorithms, hybrids,<br/>key encodings, backend selection"]
    end
    subgraph L0["Layer 0 — Primitives (safe, no_std Rust)"]
        MLKEM["latticegate-mlkem<br/>FIPS 203"]
        MLDSA["latticegate-mldsa<br/>FIPS 204"]
        KECCAK["latticegate-keccak<br/>FIPS 202"]
        CT["latticegate-ct<br/>constant-time helpers"]
        RNG["latticegate-rng<br/>random source trait"]
    end
    VALIDATED["Third-party backends<br/>AWS-LC (feature aws-lc) · platform providers (planned)"]

    GW --> JOSE & POLICY & CORE
    CLI --> JOSE & POLICY & CORE
    NPM --> JOSE & CORE
    JOSE --> CORE
    CORE --> MLKEM & MLDSA
    CORE -.-> VALIDATED
    MLKEM --> KECCAK & CT & RNG
    MLDSA --> KECCAK & CT & RNG
```

## Layer 0: primitives

| Crate | What it is | Dependencies |
| --- | --- | --- |
| [`latticegate-keccak`](../crates/keccak) | SHA-3 and SHAKE (FIPS 202) | `zeroize` |
| [`latticegate-ct`](../crates/ct) | `Choice`, constant-time comparison and selection, declassification markers | none |
| [`latticegate-rng`](../crates/rng) | `SecureRandom` trait; `SystemRandom` backed by the operating system | `getrandom` (optional) |
| [`latticegate-mlkem`](../crates/mlkem) | ML-KEM-512, -768, -1024 (FIPS 203) | the three above, `zeroize` |
| [`latticegate-mldsa`](../crates/mldsa) | ML-DSA-44, -65, -87 (FIPS 204), pure, pre-hash and external-μ | the three above, `zeroize` |
| [`latticegate-ct-grind`](../crates/ct-grind) | Valgrind requests for constant-time taint tests; test tooling only | none |
| [`latticegate-dit`](../crates/dit) | A guard that sets the AArch64 `DIT` bit (data-independent timing) around an operation and restores it; linked only with the `dit` feature ([ADR 0007](decisions/0007-data-independent-timing-on-aarch64.md)) | none |

Rules that hold for every primitive crate:

- `no_std`, no allocation, **no `unsafe`** (forbidden by a workspace lint).
  Two small crates hold the inline assembly the others may not: the
  test-only `latticegate-ct-grind`, and `latticegate-dit`, which the
  primitives call only when built with the optional `dit` feature.
- Written from the standards, with each function naming the algorithm it
  implements.
- No operation whose timing or memory access pattern depends on secret data,
  checked on compiled binaries
  ([ADR 0003](decisions/0003-constant-time-strategy.md)).
- The private key is the seed
  ([ADR 0004](decisions/0004-seed-only-private-keys.md)).
- Derandomized and internal entry points exist only behind the `hazmat`
  feature, for known-answer tests.

Each parameter set is its own module with its own key types
(`mlkem768::DecapsulationKey`, `mldsa65::SigningKey`, …), so a key for one
parameter set cannot be passed where another is expected.

## Layer 1: the algorithm-agile core

Applications that take their algorithms from configuration cannot name a type
per parameter set. The `latticegate` crate provides:

- **Runtime-selected algorithms**: `SigningKey::generate(MlDsa65)` and
  friends, over the typed primitives.
- **Hybrid key establishment** as specified, not improvised: each hybrid is an
  entry in a registry that records its byte order, labels and key formats,
  because those differ between standards.
- **Key encodings**: raw, PKCS#8 and SubjectPublicKeyInfo, PEM.
- **The backend seam**
  ([ADR 0002](decisions/0002-first-party-primitives-with-a-backend-seam.md)):
  the first-party primitives by default; AWS-LC through `aws-lc-rs` with the
  `aws-lc` feature ([ADR 0016](decisions/0016-a-second-backend-aws-lc.md));
  platform providers later; one per build, reported at run time.

## Layer 2: the migration toolkit

- **Tokens** ([`latticegate-jose`](../crates/jose)): ML-DSA signatures for
  JWS and JWT and the `AKP` key type, as standardized in RFC 9964; JWK Sets;
  a verifier that requires an explicit list of acceptable algorithms per
  issuer.
- **Policy profiles** ([`crates/policy/profiles/`](../crates/policy/profiles),
  described in [profiles.md](profiles.md)): named, versioned data
  files that say which algorithms may be used for what, and until when. The
  same file drives the Rust API, the command-line tool, the npm package and,
  later, the gateway. Dates are data: when a regulator changes a deadline,
  the profile changes, not the code.
- **Size budgets**: post-quantum signatures are large enough to break
  cookies, header limits and proxies. The toolkit computes the worst-case
  size of a token under a profile and compares it with the limits of common
  servers before production does.
- **Command-line tool and npm package**: the same operations for people and
  for JavaScript runtimes.

## Layer 3: the gateway (planned)

A reverse proxy that makes the post-quantum configuration the default one:
hybrid TLS without configuration, verification of post-quantum tokens at the
edge and exchange for compact internal credentials, a "post-quantum required"
switch, and a record of every connection that negotiated something weaker.
It is an integration of the layers above with an existing TLS stack, not a new
cryptographic project. See the [roadmap](roadmap.md).

## Testing and assurance

| Evidence | Where |
| --- | --- |
| NIST ACVP, Wycheproof and C2SP CCTV vectors, pinned and reproducible | [`vectors/`](../vectors), `scripts/fetch-vectors.sh` |
| Requirement-by-requirement conformance tables | `CONFORMANCE.md` in each primitive crate |
| Differential tests against independent implementations | [`interop/`](../interop) |
| Constant-time checks on binaries, with controls | [`tools/ct-valgrind/`](../tools/ct-valgrind), `scripts/ct-valgrind.sh` |
| What is and is not claimed | [compliance.md](compliance.md), [threat-model.md](threat-model.md) |
