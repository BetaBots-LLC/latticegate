---
title: "ADR 0016: A second backend, AWS-LC through aws-lc-rs"
status: proposed
date: 2026-12-09
---

# ADR 0016: A second backend: AWS-LC through `aws-lc-rs`

## Context

[ADR 0002](0002-first-party-primitives-with-a-backend-seam.md) keeps the
first-party ML-KEM and ML-DSA behind a backend seam so that an
independently developed implementation can take their place, and lists
`aws-lc` as the planned second backend. Issue
[#39](https://github.com/BetaBots-LLC/latticegate/issues/39) asks for it:
selected at build time, reported by `backend::active()` with its own name
and maturity, and usable by `latticegate-jose` and `latticegate-tower`
without changes to their API.

**Who it is for.** Deployments that want ML-DSA and ML-KEM from an
implementation with its own review history, maintained by a large team and
widely deployed, rather than from this project's unaudited first-party
code. AWS-LC takes its ML-KEM from mlkem-native and its ML-DSA from
mldsa-native (the PQ Code Package projects; AWS-LC's
`crypto/fipsmodule/ml_kem/README.md` and `ml_dsa/README.md`: "It is
imported from mlkem-native" / "mldsa-native"). It is also the starting point
for a deployment that works toward a FIPS 140-3 validated module, which
this backend does not provide by itself (below).

## Facts

Established on 2026-12-09 from the source of `aws-lc-rs` 1.19.0 and
`aws-lc-sys` 0.47.0 as published on crates.io (the versions in
`Cargo.lock`), the `aws/aws-lc-rs` and `aws/aws-lc` repositories, and
earlier research ([G2](../research/G2-fips-boundary-of-chosen-backends.md)).

| Question | Finding | Source |
| --- | --- | --- |
| Current version | `aws-lc-rs` 1.19.0 (released 2026-10-28, the newest on crates.io on 2026-12-09), with `aws-lc-sys` 0.47.0, whose bundled `include/openssl/base.h` says `AWSLC_VERSION_NUMBER_STRING "5.12.0"`. `aws_lc_rs::awslc_version()` reports it at run time. | crates.io; GitHub releases API; the crate sources |
| ML-DSA API | Stable since 1.18.0 in `aws_lc_rs::signature`: `PqdsaKeyPair` with `ML_DSA_44_SIGNING` … `ML_DSA_87_SIGNING`, verification through `ML_DSA_44` … `ML_DSA_87` and `ParsedPublicKey`. `unstable::signature` is a deprecated alias ("The ML-DSA signature APIs have been stabilized"). | `src/pqdsa/`, `src/unstable/signature.rs` |
| ML-KEM API | Stable in `aws_lc_rs::kem`: `ML_KEM_512`, `ML_KEM_768`, `ML_KEM_1024`, `DecapsulationKey`, `EncapsulationKey`. | `src/kem.rs` |
| ML-DSA seeds | `PqdsaKeyPair::from_seed` takes the 32-byte ξ ("Per FIPS 204, the same seed always produces the same key pair"). There is no seed accessor in 1.19.0: `to_pkcs8v1` "currently serializes the seed", so the seed is read from that PKCS#8. A `seed()` accessor was merged upstream on 2026-12-08 (aws-lc-rs PR #1343) and is not released. | `src/pqdsa/key_pair.rs`; PR #1343 |
| ML-KEM seeds | **None.** `DecapsulationKey::new` takes the expanded key only and "does not fully validate key material integrity"; there is no constructor from the 64-byte `d‖z` and no seed export. PR #1313 "Support ML-KEM private key import from seeds" was closed unmerged on 2026-11-18; the maintainer: "These formats are not fully supported on the FIPS 4.x branch. We will land this after cutting to the FIPS 5 branch (which should be soon)." | `src/kem.rs`; PR #1313 |
| Public keys | ML-DSA public keys import raw or as SubjectPublicKeyInfo; ML-KEM `EncapsulationKey::new` checks only the length. | `src/pqdsa.rs`, `src/kem.rs` |
| Encapsulation-key check | AWS-LC makes the FIPS 203 Section 7.2 modulus check inside every encapsulation (mlkem-native `mlk_kem_check_pk`, called by `mlk_kem_enc_derand`), not on import. | `crypto/fipsmodule/ml_kem/mlkem/kem.c` |
| Decapsulation | A ciphertext of the wrong length fails (`pkey_kem_decapsulate`: `ciphertext_len != kem->ciphertext_len`); every decapsulation checks the decapsulation key (`mlk_kem_check_sk`, the Section 7.3 hash check); a modified ciphertext of the right length gives the implicit-rejection secret. | `crypto/fipsmodule/evp/p_kem.c`, `ml_kem/mlkem/kem.c` |
| Expanded ML-DSA keys | The import validates the ranges of s1 and s2 and that t0 and tr agree with ρ, s1 and s2 (mldsa-native `mld_sign_pk_from_sk`), the checks the first-party import makes. | `crypto/fipsmodule/ml_dsa/mldsa/sign.c` |
| Signing | Pure ML-DSA, empty context, hedged: "Signing and verification use the "pure" ML-DSA mode with an empty context string. The pre-hash (HashML-DSA) mode is not supported, and neither is the "external mu" variant". mldsa-native draws rnd with `mld_randombytes` for every signature; no deterministic mode and no injected randomness through the Rust API. | `src/signature.rs` module documentation; `ml_dsa/mldsa/sign.c` |
| Zeroization | `kem::SharedSecret`, `kem::Ciphertext`, the encoding buffers and `pkcs8::Document` zeroize on drop; AWS-LC frees key memory with `OPENSSL_free`, which "cleanses the buffer before releasing it" (comment in `crypto/fipsmodule/kem/kem.c`). `PqdsaKeyPair` is `Clone` (a reference count) and its `Debug` prints the algorithm only. | the crate sources |
| `no_std` | Not supported: "Our implementation requires the `std` library." | `src/lib.rs` |
| MSRV | `rust-version = "1.71.0"` for `aws-lc-rs` 1.19.0 and `aws-lc-sys` 0.47.0, below this workspace's 1.85. | the crates' `Cargo.toml` |
| Build requirements | "Consuming projects will need a C/C++ compiler to build." Non-FIPS builds: "CMake is never required", "Bindgen is never required (pre-generated bindings are provided)", "Go is never required". FIPS builds "Require CMake, Go, and potentially bindgen". Windows x86 and x86-64 need NASM, or, on x86-64, the crate's prebuilt NASM objects (`AWS_LC_SYS_PREBUILT_NASM=1`, or the `prebuilt-nasm` feature, which `rustls` turns on). | aws-lc-rs `README.md` |

### What AWS says about validation

This project makes no validation claim for any build, with or without
this backend. What AWS's own documentation says, attributed:

- The `fips` feature of `aws-lc-rs` (which this project does not turn on)
  "provides bindings to the latest version of the AWS-LC-FIPS module that
  has completed FIPS validation testing by an accredited lab and has been
  submitted to NIST for certification … Currently, aws-lc-fips-sys binds to
  AWS-LC-FIPS 4.x" (aws-lc-rs 1.19.0 `README.md`).
- AWS-LC's [FIPS.md](https://github.com/aws/aws-lc/blob/main/crypto/fipsmodule/FIPS.md)
  (commit `5f092fe`, 2026-12-04, read 2026-12-09): "NIST has awarded the FIPS
  module of AWS-LC the following validation certificates as a Federal
  Information Processing Standards (FIPS) 140-3, level 1, cryptographic
  module", among them "AWS-LC-FIPS v4.0 (dynamic library): certificate
  [#5595](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5595)"
  and "AWS-LC-FIPS v4.0 (static library): certificate
  [#5596](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5596)";
  "AWS-LC 5 Cryptographic Module" (dynamic and static) is listed under
  "Modules in Process". FIPS.md does not list the algorithms each
  certificate covers.
- **Whether ML-KEM and ML-DSA are inside a validated boundary: not
  established from a primary source on 2026-12-09.** The NIST certificate
  pages returned HTTP 503 that day. [G2](../research/G2-fips-boundary-of-chosen-backends.md)
  records, from those pages and the security policies read on 2026-12-04,
  that #5595 and #5596 (validated 2026-11-19) list ML-KEM and ML-DSA for
  "AWS-LC FIPS 4.0.0" built from one pinned commit on Amazon Linux 2023
  only, while `aws-lc-rs` 1.19.0 with `fips` builds AWS-LC FIPS 4.2.0.
- The `aws-lc` feature of this crate builds the **non-FIPS** `aws-lc-sys`
  (AWS-LC 5.12.0), not an AWS-LC-FIPS branch. If an application turns on
  `aws-lc-rs`'s `fips` feature itself, Cargo's feature unification makes
  this backend run on `aws-lc-fips-sys`; this project still claims nothing
  about that build.
- Timing and side channels: AWS's AWS-LC documentation read here
  (`PQREADME.md`, the `ml_kem` and `ml_dsa` READMEs, FIPS.md) makes no
  statement about ML-KEM or ML-DSA timing. This project makes none about
  AWS-LC either.

## Decision

1. **Opt-in at build time; the default does not change.** The Cargo
   feature `aws-lc` of `latticegate` selects AWS-LC for ML-DSA and ML-KEM.
   Without it everything is as before. One build has one backend: with
   `aws-lc`, the first-party ML-DSA and ML-KEM key types are not compiled
   into `latticegate`, so no operation of either family can reach them.
   `backend::active()` reports the name `aws-lc`, `version()` (AWS-LC's
   version as `aws-lc-rs` reports it) and the maturity `ThirdParty`, whose
   label is "third-party — not reviewed by this project" (the wording
   [docs/compliance.md](../compliance.md) uses for another project's code,
   ADR 0014). `is_audited()` and `is_validated()` stay `false`: this project
   makes neither claim. `refused()` lists what the backend refuses;
   `latticegate info` prints all of it.

2. **No silent fallback.** An operation AWS-LC cannot perform exactly as
   this crate's API defines it is refused with the new
   `Error::NotSupportedByBackend`, whose message names the capability and
   says to build without `aws-lc`. The first-party primitives never do
   AWS-LC's work. Code that handles no secret and makes no signature
   decision stays in this crate under either backend: PKCS#8,
   SubjectPublicKeyInfo and PEM encoding and parsing, JWK thumbprints, the
   external-μ hash of public values (`VerifyingKey::mu_hasher`, for a signer
   that accepts μ), reading the seed of an AWS-LC key back out of the
   PKCS#8 that `aws-lc-rs` writes, and the constant-time byte comparisons of
   the PKCS#8 `both` check and of the import's pairwise-consistency test.
   The table:

   | Operation | `native` | `aws-lc` |
   | --- | --- | --- |
   | ML-DSA `SigningKey::generate` | first-party | AWS-LC (`PqdsaKeyPair::generate`); the seed is read back from AWS-LC's seed-form PKCS#8 |
   | ML-DSA `generate_with_rng` | first-party | ξ drawn from `rng`, expanded by AWS-LC (`from_seed`): the same key as `native` for the same `rng` output |
   | ML-DSA `from_seed`, `to_seed`, PKCS#8 seed form | first-party | AWS-LC; the seed is kept |
   | ML-DSA `from_expanded_bytes`, PKCS#8 expanded form | first-party | AWS-LC, with the same checks |
   | ML-DSA PKCS#8 `both` form | first-party | AWS-LC expands the seed; this crate compares |
   | `sign` (pure, empty context, hedged) | first-party | AWS-LC, with its own randomness |
   | `sign` or `verify` with a non-empty context | first-party | **refused** |
   | a context over 255 bytes | `ContextTooLong` / `InvalidSignature` | the same |
   | `sign_with_rng` | first-party | **refused** (AWS-LC takes no randomness) |
   | `sign_prehashed*`, `verify_prehashed` (HashML-DSA) | first-party | **refused** (a weak pre-hash is still `WeakPreHash` first) |
   | `sign_mu*`, `verify_mu` (external μ) | first-party | **refused** |
   | `mu_hasher` | first-party | first-party (a hash of public values) |
   | `VerifyingKey::from_bytes`, `verify` (empty context) | first-party | AWS-LC |
   | ML-KEM `generate`, `generate_with_rng`, `from_seed`, `to_seed`, PKCS#8 seed and `both` forms | first-party | **refused** (no seeds in `aws-lc-rs`: below) |
   | ML-KEM `from_expanded_bytes`, PKCS#8 expanded form | first-party (and a stricter range check on ŝ) | AWS-LC: the Section 7.2 check of the embedded `ek`, the Section 7.3 hash check and a pairwise-consistency test, with AWS-LC's randomness |
   | ML-KEM `from_expanded_bytes_with_rng` | first-party | **refused** |
   | `EncapsulationKey::from_bytes` | first-party | AWS-LC; one encapsulation at import runs its Section 7.2 check |
   | `encapsulate`, `decapsulate` | first-party | AWS-LC |
   | `encapsulate_with_rng` | first-party | **refused** |
   | SLH-DSA (`slh-dsa` feature) | first-party | **refused** (`aws-lc-rs` has no SLH-DSA) |
   | X-Wing (`hybrid` feature) | first-party | **refused** (its key is a seed expanded into an ML-KEM-768 key pair) |
   | X25519MLKEM768 (`hybrid` feature) | first-party, X25519 from `x25519-dalek` | **refused** for now: building it on AWS-LC needs X25519 from AWS-LC too (`aws_lc_rs::agreement`), so that one algorithm does not mix two backends; that is follow-up work |
   | the `dit` feature | DIT around first-party operations | DIT around every AWS-LC operation on secret data |

   The ML-KEM import accepts what FIPS 203 Section 7.3 accepts, so it
   accepts the keys with a coefficient of ŝ at or above q that the
   first-party import refuses (a difference the interop harness already
   documented for AWS-LC).

3. **Seed-only keys stay seed-only (ADR 0004).** For ML-DSA they do: the key
   a user holds, stores and exports is ξ under either backend, and keys are
   interchangeable (`tests/aws_lc.rs` checks byte-for-byte agreement of the
   public and expanded keys and that signatures cross). **For ML-KEM this is
   a finding:** `aws-lc-rs` 1.19.0 can neither create an ML-KEM key from its
   seed nor export one, so with `aws-lc` no ML-KEM private key is created or
   stored, and the seed operations are refused rather than replaced by
   expanded keys. Options, with their costs:

   1. *Wait for `aws-lc-rs` to ship `DecapsulationKey::from_seed`* (PR
      #1313, deferred to the AWS-LC FIPS 5 branch). No cost to this design;
      until then an `aws-lc` build cannot generate ML-KEM keys. **Taken for
      now.**
   2. *Call AWS-LC's C API for seed key generation* (the experimental
      `EVP_PKEY_keygen_deterministic`) through `aws-lc-sys`. Cost: `unsafe`
      FFI in a new crate (the workspace forbids `unsafe`; it would be a third
      exception after `latticegate-ct-grind` and `latticegate-dit`), an
      experimental interface, and its own review.
   3. *Expand the seed with `latticegate-mlkem` and import the expanded key
      into AWS-LC.* Cost: the first-party code performs the secret key
      generation, which decision 2 rules out, and one key would span two
      backends.
   4. *Store expanded ML-KEM keys in `aws-lc` builds.* Cost: breaks ADR 0004;
      such keys cannot travel in the seed-only formats (JOSE and COSE
      `AKP`, HPKE, the composite schemes).
   5. *Leave ML-KEM on the first-party backend in an `aws-lc` build.* Cost:
      `backend::active()` would have to report per algorithm family (an API
      change), and a deployment that chose AWS-LC would get first-party
      ML-KEM.

4. **Feature plumbing.** `aws-lc` passes through `latticegate-jose`,
   `latticegate-tower`, `latticegate-actix` and `latticegate-cli` as `dit`
   does, with no change to their public API. `latticegate-jose`, which uses
   `latticegate-mldsa` directly, gains an optional dependency on
   `latticegate` that only `aws-lc` turns on; its `jws::sign_with_rng`,
   `AccessTokenIssuer::sign_with_rng` and the like return
   `Error::Configuration` with the backend's message, because AWS-LC takes
   no signing randomness. The CLI reports a refusal as exit status 2 with
   `error.code` `not-supported-by-backend`, and reads the message of `sign`
   and `verify` into memory (up to 1 GiB), since AWS-LC has no external μ
   to stream through. The feature needs `std`, as all these crates already
   do. **It is not in the released binaries, the npm package or the
   WebAssembly build:** AWS-LC needs a C compiler (and NASM on Windows) and
   cannot be built for `wasm32-unknown-unknown` with its assembly; the
   release binary grows (see the README); and which backend the released
   binaries use is a product decision for later.

5. **`--all-features` selects AWS-LC.** Cargo features only add, so a build
   with every feature has `aws-lc`, and CI's `--all-features` steps (lint,
   test, docs, MSRV) build and test the AWS-LC backend, with every
   refusal asserted. The first-party backend is tested by its own step in
   the same CI job: `cargo test` of `latticegate`, `latticegate-jose`,
   `latticegate-tower` and `latticegate-cli` with every feature but
   `aws-lc` (`scripts/ci-features.sh`), and by the existing default-feature
   step. The interop job runs `scripts/interop.sh` twice, once per backend
   (`LATTICEGATE_INTEROP_BACKEND`).

6. **Dependencies and MSRV.** `aws-lc-rs` 1.19, the version
   `latticegate-tower`'s `fetch` feature already brings in through rustls:
   one copy in `Cargo.lock`. `cargo deny check` passes with the existing
   policy (ISC, Apache-2.0, MIT). The backend's MSRV, 1.71, is below the
   workspace's 1.85, so the MSRV lines stay true; CI checks
   `--features aws-lc` with 1.85. No primitive crate gains a dependency
   (rule 2): `aws-lc-rs` is a dependency of `crates/latticegate` only.

## Consequences

- A deployment can move ML-DSA (and ML-KEM encapsulation, and decapsulation
  with imported expanded keys) to AWS-LC with one feature, keep its ML-DSA
  keys, and go back. Tokens and signatures cross in both directions.
- What changes for a user who switches is listed in the README of
  `latticegate` (build requirements, the table above, speed and size).
- CI builds AWS-LC from source on every platform it tests, which costs
  build time.
- The project now carries a second implementation to keep up with:
  `aws-lc-rs` releases, and the refusals to revisit when `aws-lc-rs` adds
  ML-KEM seeds, contexts, HashML-DSA or external μ.

## Revisit when

- `aws-lc-rs` releases ML-KEM seed import and export (PR #1313 or its
  successor): ML-KEM key generation and seeds move to AWS-LC, and this
  record's finding closes.
- `aws-lc-rs` exposes contexts, HashML-DSA or external μ for ML-DSA, or an
  injectable random source: the corresponding refusals are replaced.
- A deployment needs X25519MLKEM768 on AWS-LC.
- The release binaries' backend is decided.
