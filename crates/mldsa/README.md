# latticegate-mldsa

ML-DSA, the Module-Lattice-Based Digital Signature Algorithm of
[FIPS 204](https://doi.org/10.6028/NIST.FIPS.204) (2024-08-13), in safe,
allocation-free, `no_std` Rust: ML-DSA-44, ML-DSA-65 and ML-DSA-87, with pure
ML-DSA, HashML-DSA (pre-hash) and the external-μ interface.

> [!warning] Status: unaudited
> This crate implements FIPS 204 and is tested against the NIST ACVP sample
> vectors, the C2SP Wycheproof vectors and the C2SP CCTV vectors at the
> commits pinned in [`vectors/PINS.txt`](https://github.com/BetaBots-LLC/latticegate/blob/main/vectors/PINS.txt). It has not
> been reviewed by a third party and it is **not FIPS 140-3 validated**; it
> holds no CAVP certificate. If you need validated cryptography today, see
> [docs/compliance.md](https://latticegate.dev/docs/concepts/compliance).

## Usage

```rust
use latticegate_mldsa::{mldsa65, Error, SystemRandom};

fn main() -> Result<(), Error> {
    let mut rng = SystemRandom;

    // Key generation (FIPS 204, Algorithm 1) with a pairwise consistency test.
    let signing_key = mldsa65::SigningKey::generate(&mut rng)?;
    let verifying_key = signing_key.verifying_key();

    // Hedged signing (Algorithm 2): fresh randomness for every signature.
    // The second argument is the context string (at most 255 bytes).
    let signature = signing_key.sign(&mut rng, b"message", b"my-protocol v1")?;
    verifying_key.verify(b"message", b"my-protocol v1", &signature)?;

    // Keys: store the 32-byte seed (the compact, preferred format) ...
    let seed = signing_key.to_seed().expect("generated keys keep their seed");
    let restored = mldsa65::SigningKey::from_seed(&seed);
    // ... and publish the encoded verifying key.
    let public: [u8; mldsa65::VERIFYING_KEY_LEN] = verifying_key.to_bytes();
    let imported = mldsa65::VerifyingKey::from_bytes(&public)?;
    assert_eq!(imported, restored.verifying_key());
    Ok(())
}
```

### Other interfaces

| Need | API | FIPS 204 |
| --- | --- | --- |
| Sign a digest computed elsewhere (HashML-DSA) | `sign_prehashed(rng, PreHash::Sha2_512, &digest, ctx)`, `verify_prehashed`; a function weaker than the parameter set is refused ([below](#hashml-dsa-the-pre-hash-must-be-as-strong-as-the-parameter-set)) | Algorithms 4, 5; Section 5.4 |
| Stream a large message, or compute μ in another process | `verifying_key.mu_hasher(ctx)?` → `update` → `finalize`, then `sign_mu(rng, &mu)` / `verify_mu(&mu, sig)` | Algorithm 7 line 6, NIST FAQ of 2025-03-19 |
| Import a private key in the expanded FIPS 204 encoding | `SigningKey::from_expanded_bytes` (strictly validated), `to_expanded_bytes` | Algorithms 24, 25 |
| Known-answer tests | `sign_deterministic`, `sign_internal`, `sign_mu_internal`, `verify_internal`, and `sign_prehashed_unchecked`, `verify_prehashed_unchecked`, behind the `hazmat` feature | Section 6 |

The three modules `mldsa44`, `mldsa65` and `mldsa87` have identical APIs.
ML-DSA-87 is the parameter set of the CNSA 2.0 suite; FIPS 204 recommends no
default, and ML-DSA-65 is a common general-purpose choice.

| | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
| --- | --- | --- | --- |
| Security category | 2 | 3 | 5 |
| Verifying key | 1312 B | 1952 B | 2592 B |
| Expanded signing key | 2560 B | 4032 B | 4896 B |
| Seed | 32 B | 32 B | 32 B |
| Signature | 2420 B | 3309 B | 4627 B |

### HashML-DSA: the pre-hash must be as strong as the parameter set

FIPS 204, Section 5.4: "In order to maintain the same level of security
strength when the content is hashed at the application level or using
HashML-DSA, the digest that is signed needs to be generated using an
approved hash function or XOF (e.g., from FIPS 180 or FIPS 202) that
provides at least λ bits of classical security strength against both
collision and second preimage attacks." `sign_prehashed` and
`verify_prehashed` refuse any other pairing with `Error::PreHashTooWeak`:
signing before it draws randomness, verification before it looks at the
signature. Verification refuses too because a signature over a weaker
digest is only as strong as that digest: a collision in the pre-hash would
stand in for a forgery, so the verifier fails closed.

| `PreHash` | Strength (bits) | ML-DSA-44 (λ = 128) | ML-DSA-65 (λ = 192) | ML-DSA-87 (λ = 256) |
| --- | --- | --- | --- | --- |
| `Sha2_224`, `Sha2_512_224`, `Sha3_224` | 112 | refused | refused | refused |
| `Sha2_256`, `Sha2_512_256`, `Sha3_256`, `Shake128` | 128 | yes | refused | refused |
| `Sha2_384`, `Sha3_384` | 192 | yes | yes | refused |
| `Sha2_512`, `Sha3_512`, `Shake256` | 256 | yes | yes | yes |

SHA2-512, SHA3-512 and SHAKE256 suit every parameter set. The strength is
`PreHash::security_strength()`: half the digest length for SHA-2 and SHA-3,
and for SHAKE128 and SHAKE256 at the output lengths HashML-DSA uses (32
and 64 bytes) 128 and 256 bits. `prehash.is_adequate_for(mldsa65::LAMBDA)`
makes the same check in advance, for a configuration that should fail at
start-up. `tests/properties.rs` (`weak_prehash_functions_are_refused`)
checks this table for every function and every parameter set.

With the `hazmat` feature only, `sign_prehashed_unchecked` and
`verify_prehashed_unchecked` accept every pairing. They exist for the NIST
ACVP vectors, which pair every function with every parameter set, and for
interoperability tests against implementations that accept weak pairings;
a signature they make over a weak pre-hash is refused by `verify_prehashed`.
Releases 0.1.0 and 0.1.1 accepted every pairing in `sign_prehashed` and
`verify_prehashed`.

### Features

- `getrandom` (default): re-exports `SystemRandom`, which asks the operating
  system for every random byte and keeps no generator state in the process.
- `hazmat`: test-only access to the derandomised internal functions, and to
  pre-hash signing and verification without the strength check
  (`*_prehashed_unchecked`). FIPS 204, Section 6 says the internal functions
  "should not be made available to applications"; never enable it in
  production. Deterministic signing in particular "should not be
  used on platforms where side-channel attacks are a concern" (Section 3.4).
  Cargo unifies features across a dependency graph, so any crate that enables
  `hazmat` enables it for the whole application; check `cargo tree -e
  features` if that matters to you.
- `dit`: on AArch64, sets the `DIT` bit (data-independent timing) around every
  operation on secret data (key generation, key import and export, signing)
  and restores it afterwards, through
  [`latticegate-dit`](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/dit),
  which holds the inline assembly; this crate stays free of `unsafe`. It acts
  when the build targets a processor with `dit` (every Apple silicon Mac
  target); for detection at run time elsewhere, also enable
  `latticegate-dit`'s `std` feature, which the `dit` feature of
  `latticegate-jose` does for you. It does nothing on other architectures,
  and verification never takes the guard. One hardening measure, not a claim
  of constant-time behaviour
  ([ADR 0007](https://latticegate.dev/docs/project/decisions/0007-data-independent-timing-on-aarch64)).
  Since 0.1.1.

The crate builds with `--no-default-features` for `thumbv7em-none-eabihf` and
`wasm32-unknown-unknown`. It never allocates; note the stack and object sizes
below before targeting a small device.

**Browsers (`wasm32-unknown-unknown`).** With the default `getrandom`
feature, the build fails inside `getrandom` 0.4 unless the final application
enables that crate's `wasm_js` backend (which uses `crypto.getRandomValues`):
add `getrandom = { version = "0.4", features = ["wasm_js"] }` to the
application's own dependencies. `getrandom` recommends that libraries never
enable it, so this crate does not. Alternatively build with
`--no-default-features` and pass your own `SecureRandom`.

## Security notes

### What the implementation does

- **Hedged signing.** Every random value (ξ, and rnd for each signature)
  comes from the caller's `SecureRandom`; a failure is returned as
  `Error::Random`, never replaced by predictable data. The crate cannot judge
  the source: `SecureRandom` is an ordinary trait, so a source that returns
  constant bytes makes `sign` deterministic (all-zero bytes give exactly the
  hazmat `sign_deterministic` signatures) and a source the caller controls
  chooses rnd. The `hazmat` feature gates the derandomised entry points, not
  the randomness of what callers pass in.
- **Strict parsing.** Public keys and signatures must have the exact length.
  The hint encoding is decoded with all three malformed-input checks of
  Algorithm 21 (repeated or decreasing indices, counts above ω, non-zero
  padding), which strong unforgeability depends on. Verification compares the
  whole commitment hash.
- **Validated key import.** `from_expanded_bytes` checks everything the
  expanded encoding allows: s1 and s2 coefficients within [−η, η], and t0 and
  tr consistent with ρ, s1 and s2 (FIPS 204 itself only warns that skDecode
  "should only be run on inputs that come from trusted sources"). The private
  seed K cannot be checked: a key with a corrupted K is accepted, keeps its
  verifying key and still signs correctly, with a different signing PRF key.
  The 32-byte seed format has no such gap.
- **Pairwise consistency test** on every key pair `generate` creates (FIPS
  140-3 IG 10.3.A): it signs a fixed message and verifies the signature
  against a fresh decoding of the encoded public key, so that a fault in the
  cached expansion is caught. This makes `generate` about 3.5 to 4 times as
  costly as `from_seed` (see Performance). Keys loaded with `from_seed` or
  `from_expanded_bytes` are not re-tested.
- **Secret data decides nothing through control flow or addresses.** In key
  generation and signing there is no branch, loop bound, table index or
  memory address that depends on secret data, and no division or remainder
  on it at all: the field arithmetic is built from multiplications, shifts and
  additions only (see `src/field.rs`), and the divisions of Decompose and
  Power2Round are multiply-and-shift or shifts whose exactness is tested over
  the whole input range. Norm checks never form the sign or absolute value of
  a coefficient (an earlier `|x| ≥ b` formulation compiled to a branch on the
  sign of every secret coefficient on RISC-V; review finding SC-1). Selections
  go through `latticegate-ct`.
- **The compiled code is checked**, for the targets and optimisation levels
  below, with Rust 1.96 (rerun the tools after a compiler upgrade):
  - `scripts/asm-scan.py` compiles the library for `aarch64-apple-darwin`,
    `x86_64-unknown-linux-gnu`, `thumbv7em-none-eabihf`,
    `riscv32imac-unknown-none-elf` and `riscv64gc-unknown-linux-gnu`, with and
    without `hazmat`, at opt-levels 3, s, z and 1. It finds no division
    instruction or soft-division call at opt-level 3 (the release profile),
    and no branch on a sign bit at any level. At opt-levels 1, s and z,
    LLVM's slice-iterator code divides public slice lengths by constant chunk
    sizes (for example in `from_expanded_bytes`); the scan lists those
    functions. Positive controls compiled with the same flags must be
    detected, or the scan fails: a division on every target, and the pre-SC-1
    norm check on RISC-V (elsewhere it compiles to a conditional move or
    instruction, which is not a branch).
  - `tools/ct-valgrind` runs key generation, `generate` with its consistency
    test, signing and key import under Valgrind memcheck with every secret
    marked undefined. Opt-levels 3, 1, s and z are clean on linux/arm64 and
    on linux/amd64 (the latter under emulation on 2026-12-05; CI runs both
    natively on every change). Levels 1, s and z reported the `DECLASSIFY:`
    sites until `latticegate-ct`'s Valgrind declassify was fixed to read its
    value back from memory (review finding SC-4).

  Neither is a proof. They look for known failure modes (divisions, sign
  branches) and for taint reaching a branch or address on the inputs run.
- **Values deliberately disclosed** (each marked `DECLASSIFY:` in the source,
  with its justification): the accept/reject pattern of the private-key
  sampler RejBoundedPoly; the challenge hash c̃ of every signing attempt; one
  bit per signing attempt for each of the two rejection tests of Algorithm 7
  (never which coefficient, which bound, or for line 28 whether ct0 or the
  hint failed); the result of a key-import validation; and the outputs (public
  key, accepted hint, signature, verification result). The number of signing
  attempts is therefore visible through timing, as in every unmasked
  implementation.
- **Destruction of intermediates.** Signing keys, seeds, the signing loop's
  working memory (including every rejected candidate), sampler buffers, ρ″, μ
  and rnd are zeroized when they go out of scope; so is the verification
  working memory, which FIPS 204 notes can be sensitive for bearer tokens.
  Zeroization cannot reach copies the compiler makes, so the crate also
  overwrites the dead stack its own secret computations leave (`src/scrub.rs`):
  key objects are built in place, the key constructors and `to_seed` /
  `to_expanded_bytes` clear the frame that held the copy Rust makes when
  returning by value, and every SHAKE256 call on a secret input (ξ, ρ′,
  K ‖ rnd ‖ μ, ρ″ ‖ κ) clears the frames below it, including the plain-text
  sponge copy that `latticegate-keccak`'s by-value `finalize` leaves (review
  findings SC-2 and SC-3). `tools/stack-residue` checks the result: no copy
  of ξ, K, ρ′, packed s1 or t0, rnd, K ‖ rnd or ρ″ remains in dead stack after
  any constructor or signature, at opt-levels 0, 1, 2, 3, s and z
  (aarch64-apple-darwin). Before the fix it found up to five copies of K per
  key import.
- **Verification is variable-time** by design: it handles only public data.

### What it does not protect against

- **Compiler and hardware.** Source-level discipline is not a guarantee:
  neither Rust nor LLVM promises to preserve it, and the binary checks cover
  specific targets, optimisation levels and compiler versions only
  ([ADR 0003](https://latticegate.dev/docs/project/decisions/0003-constant-time-strategy)). This crate
  is not described as constant-time, and certainly not as guaranteed
  constant-time. The properties are stated for optimised builds without
  debug assertions: the dev and test profiles add `debug_assert!` and
  overflow checks on secret values, whose (never taken) branches a taint
  checker reports.
- **Power and electromagnetic analysis, fault injection, Rowhammer.** Not in
  scope. Published attacks recover ML-DSA keys from the physical leakage of
  rejected signing attempts and from skipped rejection tests; hedged signing
  and the pairwise consistency test do not stop them. Use masked hardware or
  an HSM where these threats apply.
- **Microarchitectural effects** beyond branches and addresses: data-dependent
  prefetchers, frequency scaling, speculative execution, variable-latency
  multipliers on some embedded cores. Data-independent timing modes (Arm DIT)
  are not enabled by this crate.
- **WebAssembly.** The engine recompiles the code; no timing property of the
  source carries over.
- **Copies the library cannot reach.** The stack scrubbing above is a
  measured mitigation, not a guarantee: Rust does not specify stack layout,
  and the scrubbed areas are sized for the frames measured with Rust 1.96. It
  does not reach the caller's own copies (a `SigningKey` that the caller
  moves leaves its old location unwiped), frames that are still live,
  registers, swap or core dumps. Keep long-lived keys in one place (for
  example boxed) and protect process memory. Debug builds keep more
  temporaries; the constructors scrub a larger area when debug assertions
  are on.

### Caller responsibilities

- Use an approved random bit generator of sufficient strength (FIPS 204,
  Section 3.6.1: at least 192 bits for ML-DSA-65, 256 for ML-DSA-87, 128 —
  192 recommended — for ML-DSA-44) if FIPS 204 conformance matters to you.
  Never pass a constant, counter-based or caller-seeded `SecureRandom` to
  `generate` or the signing functions outside of tests.
- Treat the seed exactly like the private key, and derive seeds only from
  `generate` or an approved RBG: `from_seed` is not a key-derivation
  function.
- For HashML-DSA, compute the digest in a validated module if FIPS 204
  conformance matters to you (Section 5.4: it "must be computed within a
  FIPS 140-validated cryptographic module"); its strength is checked for you
  (`Error::PreHashTooWeak`, [above](#hashml-dsa-the-pre-hash-must-be-as-strong-as-the-parameter-set)).
  Use one key for either pure or pre-hash signatures, and make the
  signature identifier say which.
- For external μ (`sign_mu`), μ is 64 opaque bytes: the crate cannot check
  that it was formed with this key's tr, for pure rather than pre-hash
  ML-DSA, or from the intended message. Whoever forms μ must do that, and a
  service that signs μ values on request must enforce "one key, one variant"
  itself.
- Bind context strings and identities in your protocol (Sections 3.5, 5.4).
  Message, context and digest are all byte slices: keep their order straight
  at the call site.

### Memory footprint

Key objects cache the expanded matrix Â (FIPS 204, Section 3.6.3 permits it),
which makes signing and verification fast but the objects large:

| | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
| --- | --- | --- | --- |
| `SigningKey` | 36 804 B | 60 420 B | 96 740 B |
| `VerifyingKey` | 21 888 B | 38 912 B | 68 224 B |

(Measured on a 64-bit target by `tests/properties.rs`, `key_object_sizes`.)

Peak stack per operation, in KiB, measured by `tools/stack-residue` on
aarch64-apple-darwin with Rust 1.96. The figures exclude the caller's own
slot for the returned key object (add the `SigningKey` size above for the
constructors):

| Operation | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 | ML-DSA-87, opt-level 0 |
| --- | --- | --- | --- | --- |
| `generate` (with the consistency test) | 85 | 132 | 205 | 327 |
| `from_seed` | 63 | 95 | 140 | 175 |
| `from_expanded_bytes` | 75 | 113 | 165 | 287 |
| `sign`, `sign_mu` | 42 | 55 | 70 | 71 |
| `VerifyingKey::from_bytes` | 10 | 12 | 14 | 84 |
| `verify_mu` | 23 | 29 | 36 | 48 |

What a caller has to provide is more than these peaks: the key object it
receives, and whatever its own code does with it. `tests/stack_usage.rs`
measures that directly, as the smallest thread stack on which each operation
completes. Continuous integration prints it on every change, for every
platform it tests. In KiB, from the run of 2026-12-07 (Rust 1.96; Windows
reserves stacks in steps of 64 KiB):

| | x86-64 Windows | x86-64 Linux | AArch64 Linux | AArch64 macOS |
| --- | --- | --- | --- | --- |
| **Test profile** (optimised, debug assertions) | | | | |
| ML-DSA-44 `generate` | 132 | 164 | 164 | 148 |
| ML-DSA-65 `generate` | 260 | 256 | 260 | 228 |
| ML-DSA-87 `generate` | 388 | 396 | 404 | 388 |
| The example under [Usage](#usage) | 388 | 416 | 436 | 388 |
| **Unoptimised** | | | | |
| ML-DSA-44 `generate` | 260 | 248 | 248 | 228 |
| ML-DSA-65 `generate` | 388 | 392 | 396 | 372 |
| ML-DSA-87 `generate` | 580 | 612 | 616 | 596 |
| The example under [Usage](#usage) | 772 | 752 | 756 | 724 |

Every operation of every parameter set runs on a 512 KiB thread
(`tests/stack_budget.rs`, under the workspace test profile). For optimised
builds, give threads that create ML-DSA-87 keys at least 512 KiB, and 1 MiB
in unoptimised builds; 1 MiB is also the default stack of
`wasm32-unknown-unknown`. Frame sizes differ between targets and these
figures are not measured on microcontrollers: measure on the target.

**Unoptimised builds, and Windows.** Linux and macOS give the main thread
8 MiB. Windows gives every thread 1 MiB, the main thread included. The
example under [Usage](#usage) (ML-DSA-65, two key pairs alive at once) needs
724 to 772 KiB in an unoptimised build such as `cargo run` without
`--release` (772 KiB on Windows), about 405 KiB with `opt-level = 1` and
about 390 KiB in a release build, so it fits a Windows main thread as it is:
continuous integration runs it there, unoptimised. Most of what an
unoptimised build needs is in the calling code, not in this crate: without
optimisation, Rust keeps a key that comes back through `?` three times on
the caller's stack.

If your own code holds several ML-DSA-87 keys on one stack in an unoptimised
build, or runs on a thread you made smaller than 1 MiB, do one of these:

```toml
# Cargo.toml of your application: optimise development builds a little.
[profile.dev]
opt-level = 1
```

or build with `--release`, or create keys on a thread you gave a larger stack
(`std::thread::Builder::new().stack_size(4 << 20)`). Optimising only this
crate (`[profile.dev.package.latticegate-mldsa]`) helps little: the entry
points are generic over the random source, so their code is compiled as part
of your crate, and the copies described above are in your code.

Two earlier states, for the record. Before review finding ROB-1 was fixed,
ML-DSA-87 `generate` and `from_expanded_bytes` needed about 650 KiB in
release builds. Before
[issue 54](https://github.com/BetaBots-LLC/latticegate/issues/54) was fixed,
unoptimised builds zero-initialised key objects through several temporary
copies, and builds with debug assertions overwrote one key size more of
stack than they used: ML-DSA-87 `generate` then needed 1044 KiB unoptimised
and 468 KiB under the test profile (on aarch64-apple-darwin; more than
512 KiB on Windows), the usage example 996 KiB unoptimised, and the example
overflowed the main thread of a Windows program.

As a guide, ML-DSA-87 key generation needs about 300 KiB including the key
object itself, more than many `thumbv7em` parts have, and without an MPU
stack guard an overflow corrupts memory silently instead of faulting.

### Performance

Median wall-clock times on an Apple M2 Ultra, release build, 1 KiB message
(`tests/timings.rs`; run it with `--release --ignored --nocapture`):

| Operation | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
| --- | --- | --- | --- |
| `generate` (with the consistency test) | 356 µs | 557 µs | 685 µs |
| `from_seed` | 89 µs | 148 µs | 201 µs |
| `from_expanded_bytes` (with validation) | 81 µs | 129 µs | 193 µs |
| `sign`, median (slowest of 1 500) | 190 µs (3.2 ms) | 312 µs (2.3 ms) | 354 µs (4.1 ms) |
| `verify` | 33 µs | 44 µs | 59 µs |
| `VerifyingKey::from_bytes` | 56 µs | 63 µs | 104 µs |

Signing time varies with the number of rejected attempts (FIPS 204, Appendix
C); the slowest signature shows the tail.

## Testing

All of the following are release-blocking, and every vector test asserts the
exact number of cases it ran, per file and per category.

| Suite | Cases |
| --- | --- |
| NIST ACVP keyGen (`tests/acvp.rs`) | 75: public and expanded private key |
| NIST ACVP sigGen | 360 in 24 groups: deterministic and hedged; external pure, external pre-hash with all 12 hash functions, internal with message, internal with external μ. The pre-hash groups pair every function with every parameter set, so they run through the `hazmat` `*_prehashed_unchecked` functions, and the default API must give the same bytes for each adequate pairing and refuse the others |
| NIST ACVP sigGen, test revision `FIPS204-tr1` | 720 in 48 groups: the same 24 kinds of group, each once with the private key given as the 32-byte seed and once in the expanded encoding; every seed also expanded and compared with the case's keys |
| NIST ACVP sigVer | 180 in 12 groups, honouring `testPassed` (pre-hash groups as for sigGen: the same verdict from the default API for each adequate pairing, a refusal for the others) |
| Wycheproof (`tests/wycheproof.rs`) | 9 files, 1 138 cases: every group and flag, including invalid private keys, wrong lengths, invalid contexts, invalid hint encodings and infinity-norm violations |
| C2SP CCTV accumulated (`tests/cctv_accumulated.rs`) | 100 and 10 000 iterations per parameter set; 60 000 000 per set with `--ignored` (last run: see CONFORMANCE.md) |
| C2SP CCTV exhaustive field operations (`src/rounding.rs`) | every r in [0, q) through mod±, Power2Round, HighBits, LowBits and UseHint |
| Rejection-path coverage (`src/coverage_tests.rs`) | z, r0, ct0 (ML-DSA-44; unreachable for 65 and 87, with proof) and hint-weight rejections each exercised |
| Properties (`tests/properties.rs`) | every byte of a signature modified, malformed hints, wrong lengths, 256-byte contexts, hedged signatures differ, failing random source, seed and expanded imports agree, streaming μ; every pre-hash function with every parameter set: each weak pairing refused by signing and verification, each adequate one accepted, the unchecked variants accepting all |
| Robustness (`tests/robustness_fuzz.rs`) | arbitrary bytes of every length into every parser and verifier; every single-bit flip of a signature, public key and expanded private key; 200 000 random and structured forgeries per set; misuse hazards pinned |
| Encoding boundaries (`tests/encoding_boundaries.rs`) | all-zero and all-0xff keys, seeds and signatures; hints with exactly ω and ω + 1 indices; z at both ends of its encoding |
| Message representative (`tests/message_representative.rs`) | μ re-derived from the text of FIPS 204 for pure and pre-hash signing, contexts of 0, 1, 254 and 255 bytes |
| Secret types (`tests/secret_types.rs`) | `SigningKey` is not `Clone`, `Copy`, `PartialEq` or `Hash`, has drop glue, and does not print key bytes |
| Stack budget (`tests/stack_budget.rs`) | every operation of every parameter set on a 512 KiB thread (1 MiB on Windows) |
| Arithmetic (unit tests) | reduction exact on all 2^27 inputs, Decompose quotient exact on all of [0, q), norm checks exact on all of [0, q) for every bound used, NTT against its definition and schoolbook multiplication, zetas against FIPS 204 Appendix B |

```sh
cargo test -p latticegate-mldsa --all-features
cargo test -p latticegate-mldsa --all-features --release -- --ignored   # hours
```

Checks that are not `cargo test` targets, all in this crate's directory:

| Tool | What it checks |
| --- | --- |
| `scripts/asm-scan.py` | division instructions and sign-bit branches in the compiled library, five targets, four optimisation levels |
| `tools/ct-valgrind/run.sh` | Valgrind taint checks of key generation, signing and import (needs Docker) |
| `tools/stack-residue` | peak stack per operation, and secrets left in dead stack |
| `tools/xcheck` | byte-for-byte differential test against `fips204` and `libcrux-ml-dsa` |
| `tools/no-hazmat` | the derandomised entry points and the unchecked pre-hash functions do not exist without the `hazmat` feature (compile-fail tests; with `--features hazmat` they must fail) |

The mapping from each normative requirement of FIPS 204 to the code that
enforces it and the test that checks it is in
[CONFORMANCE.md](CONFORMANCE.md).

## Implementation notes

- **Arithmetic** keeps every coefficient in canonical form [0, q). Reduction
  uses 2^23 ≡ 2^13 − 1 (mod q) to fold wide values and an exact
  multiply-and-shift quotient to finish, so it contains no comparison,
  conditional subtraction or division. The reasoning, and why Montgomery
  reduction was not chosen, is in `src/field.rs`.
- **Loops** are not bounded (FIPS 204, Appendix C: implementations "should not
  bound" them).
- **Structure.** One generic implementation (`src/scheme.rs`, parameterised by
  the parameter set and const generics k and ℓ) is instantiated three times
  by a macro (`src/api.rs`). Every function that implements a numbered
  algorithm of FIPS 204 names it in its documentation.

## Licence

Apache-2.0 OR MIT.
