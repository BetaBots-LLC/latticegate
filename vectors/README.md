---
title: Test vectors
status: vendored
---

# Test vectors

Third-party known-answer and negative test vectors, vendored at pinned upstream
commits so that the test suite is reproducible offline. Nothing in this
directory is linked into a published crate; it is read by test harnesses only.

> [!important] Do not edit these files
> They are byte-for-byte copies of upstream. To update, change the pins below,
> re-run `scripts/fetch-vectors.sh`, and review the diff. A test that starts
> failing after an update is a finding, not a nuisance: investigate it before
> touching the test.

## Sources and pins

| Directory | Upstream | Pinned commit | Licence |
| --- | --- | --- | --- |
| `acvp/` | [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server) `gen-val/json-files/` | `c719d09ba78c58c8a2083f0967c23fafb2e088bc` | NIST software licence (public domain, US Government work) |
| `wycheproof/` | [C2SP/wycheproof](https://github.com/C2SP/wycheproof) `testvectors_v1/` | `c0cfeee0654850a5f407628a00381e6e685227cd` | Apache-2.0 (see `wycheproof/LICENSE`) |
| `cctv/` | [C2SP/CCTV](https://github.com/C2SP/CCTV) `ML-KEM/`, `ML-DSA/` | `b88c4b206254ac543df240097e0f1fcc6a664821` | CC0 1.0 for the vectors (see the READMEs) |

The same pins are recorded in machine-readable form in [`PINS.txt`](PINS.txt).

## What each set covers

### NIST ACVP (`acvp/`)

The `internalProjection.json` file of each algorithm directory, which holds the
inputs together with the expected outputs.

| Directory | Used by | Covers |
| --- | --- | --- |
| `SHA3-224-2.0`, `SHA3-256-2.0`, `SHA3-384-2.0`, `SHA3-512-2.0` | `latticegate-keccak` | Functional (AFT), Monte Carlo (MCT) and large-data (LDT) tests |
| `SHAKE-128-1.0`, `SHAKE-256-1.0`, `SHAKE-128-FIPS202`, `SHAKE-256-FIPS202` | `latticegate-keccak` | Functional, Monte Carlo and variable-output (VOT) tests |
| `ML-KEM-keyGen-FIPS203` | `latticegate-mlkem` | Key generation from the seeds `d`, `z` for all three parameter sets |
| `ML-KEM-encapDecap-FIPS203` | `latticegate-mlkem` | Encapsulation with fixed `m`, decapsulation including modified ciphertexts (implicit rejection), and the encapsulation-key and decapsulation-key input checks of FIPS 203 Section 7 |
| `ML-KEM-encapDecap-FIPS203-tr1` | `latticegate-mlkem` | The same four functions, with the group property `keyFormat`: decapsulation from the seed `d`, `z` (`"seed"`) and from the expanded `dk` (`"expanded"`). The expanded groups add ciphertexts for a key whose error vector was sampled with an enlarged `η`, so that decryption returns the wrong `m'` (`m' mismatch`, implicit rejection) |
| `ML-DSA-keyGen-FIPS204` | `latticegate-mldsa` | Key generation from the seed `ξ` for all three parameter sets |
| `ML-DSA-sigGen-FIPS204` | `latticegate-mldsa` | Signing: deterministic and hedged, external (pure and pre-hash) and internal interfaces, including external `μ` |
| `ML-DSA-sigGen-FIPS204-tr1` | `latticegate-mldsa` | The same 24 kinds of signing group, each once with the private key given as the seed `ξ` (`keyFormat: "seed"`) and once in the expanded encoding; every case carries the seed, the expanded key and the public key |
| `ML-DSA-sigVer-FIPS204` | `latticegate-mldsa` | Verification of valid signatures and of signatures with a modified message, commitment hash, response `z`, or hint |

A `-tr1` directory is a later test revision against the same standard. Its
new property is the private-key format, `seed` or `expanded`; upstream
publishes `-tr1` sets for ML-KEM encapDecap and ML-DSA sigGen only, so
keyGen and sigVer have no such revision. In `ML-KEM-encapDecap-FIPS203-tr1`
at the pinned commit, the cases labelled "decrypt pass decapsulation fail"
hold unmodified ciphertexts with the non-rejecting shared secret: the
upstream case generator has no branch for that label (see
`crates/mlkem/tests/acvp.rs`).

Only byte-aligned SHA-3 and SHAKE cases are run: the crate exposes a
byte-oriented interface, which is a registration option of the ACVP SHA-3
specification.

### Wycheproof (`wycheproof/`)

Edge-case and negative vectors: boundary conditions, many-iteration signing
cases, invalid hint encodings, infinity-norm violations, wrong lengths,
non-reduced encapsulation keys (`ModulusOverflow`), and ciphertexts that are
only rejected by a full-length comparison (`Strcmp`).

### C2SP CCTV (`cctv/`)

* `ML-KEM/intermediate/` — every intermediate value of key generation,
  encapsulation and decapsulation, for debugging step by step.
* `ML-KEM/modulus/` — encapsulation keys with one coefficient outside
  `[0, q)`, for every position and every out-of-range value. The upstream
  `.txt.gz` files are kept next to their decompressed copies.
* `ML-KEM/strcmp/` — ciphertexts that defeat an early-terminating comparison
  in decapsulation.
* `ML-KEM/unluckysample/` — seeds for which matrix sampling needs far more XOF
  output than usual.
* `ML-KEM/README.md` and `ML-DSA/accumulated/README.md` — the expected digests
  of the *accumulated* tests: thousands to millions of deterministic
  key-generation, encapsulation and signing runs whose outputs are hashed
  together and compared with a single published digest, plus an exhaustive
  sweep of the ML-DSA field operations over every element of the field.
