# latticegate-mlkem

ML-KEM, the module-lattice-based key-encapsulation mechanism of
[FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) (published 2024-08-13), for
ML-KEM-512, ML-KEM-768 and ML-KEM-1024, in safe, allocation-free, `no_std`
Rust.

> [!warning] Status: unaudited
> This crate implements FIPS 203 and is tested against the NIST ACVP sample
> vectors, the C2SP Wycheproof and CCTV vectors, and accumulated known-answer
> runs cross-checked against Go and OpenSSL. It has **not** been
> independently audited, and it is **not** a FIPS 140-3 validated module.
> Do not describe a product that uses it as "FIPS validated", "FIPS
> certified" or "FIPS compliant".

## Usage

```rust
use latticegate_mlkem::{Error, SystemRandom, mlkem768};

fn main() -> Result<(), Error> {
    let mut rng = SystemRandom;

    // Receiver: generate a key pair (runs a pairwise-consistency self-test).
    let dk = mlkem768::DecapsulationKey::generate(&mut rng)?;
    let ek_bytes: [u8; mlkem768::ENCAPSULATION_KEY_LEN] = dk.encapsulation_key().to_bytes();

    // Sender: import the key (FIPS 203 Section 7.2 checks) and encapsulate.
    let ek = mlkem768::EncapsulationKey::from_bytes(&ek_bytes)?;
    let (ciphertext, sender_secret) = ek.encapsulate(&mut rng)?;

    // Receiver: decapsulate. Never fails; a modified ciphertext yields an
    // unrelated secret (implicit rejection).
    let receiver_secret = dk.decapsulate(&ciphertext);
    assert!(receiver_secret.ct_eq(&sender_secret).declassify());

    // Store the private key as its 64-byte seed, with its parameter set.
    let seed = dk.to_seed().expect("generated keys keep their seed");
    let restored = mlkem768::DecapsulationKey::from_seed(&seed);
    assert_eq!(restored.encapsulation_key().to_bytes(), ek_bytes);
    Ok(())
}
```

| | ML-KEM-512 | ML-KEM-768 | ML-KEM-1024 |
|---|---|---|---|
| Module | `mlkem512` | `mlkem768` | `mlkem1024` |
| Security category | 1 | 3 | 5 |
| Encapsulation key | 800 B | 1184 B | 1568 B |
| Decapsulation key (expanded) | 1632 B | 2400 B | 3168 B |
| Seed (`d‖z`) | 64 B | 64 B | 64 B |
| Ciphertext | 768 B | 1088 B | 1568 B |
| Shared secret | 32 B | 32 B | 32 B |
| Required RNG strength | 128 bits | 192 bits | 256 bits |
| `DecapsulationKey` in memory | 4258 B | 7842 B | 12 450 B |
| `EncapsulationKey` in memory | 3136 B | 6208 B | 10 304 B |

NIST "recommends using ML-KEM-768 as the default parameter set" (FIPS 203,
Section 8). ML-KEM-1024 is the CNSA 2.0 parameter set.

### API

Each parameter-set module provides:

* `DecapsulationKey` (secret): `generate`, `from_seed`, `from_seed_slice`,
  `to_seed`, `from_expanded_bytes`, `from_expanded_bytes_expecting`,
  `to_expanded_bytes`, `encapsulation_key`, `check_key_pair`,
  `decapsulate`, `decapsulate_slice`.
* `EncapsulationKey` (public): `from_bytes`, `to_bytes`, `encapsulate`, and
  with the test-only `hazmat` feature `encapsulate_deterministic`.
* `ENCAPSULATION_KEY_LEN`, `DECAPSULATION_KEY_LEN`, `CIPHERTEXT_LEN`.

The crate root provides `SharedSecret`, `Error`, `SEED_LEN`,
`SHARED_SECRET_LEN`, and re-exports `SecureRandom`, `RandomError`, `Choice`
and (feature `getrandom`) `SystemRandom`.

Things to know when calling it:

* **`from_seed` is for seeds this crate produced.** It is FIPS 203's internal
  key-generation function (Algorithm 16). FIPS 203 Section 3.3 allows
  re-expanding a stored seed from `generate`/`to_seed`; it does not allow an
  application to choose `d` and `z`. A predictable seed gives a predictable
  key, and `from_seed` runs no pairwise-consistency test. For a seed from
  anywhere else, call `check_key_pair` (the optional key pair check of FIPS
  203 Section 7.1) before first use. An expanded key from elsewhere is
  checked by `from_expanded_bytes` itself (below).
* **Seeds carry no parameter set.** The same 64 bytes expand to an unrelated
  valid key under another parameter set; store the set with the seed.
* **An ML-KEM-1024 ciphertext and encapsulation key are both
  `[u8; 1568]`.** Passing one for the other compiles; decapsulating an
  encapsulation key returns the implicit-rejection key, not an error.
* **Expanded-key import is stricter than FIPS 203 Section 7.3.** Besides the
  standard's length and hash checks, `from_expanded_bytes` rejects an
  embedded encapsulation key that fails the Section 7.2 modulus check, any
  coefficient of `ŝ` encoded as `≥ q`, and a secret part that does not
  belong to the public part (the relation check, next section). Keys from
  key generation always pass; some inputs that Section 7.3 accepts are
  refused. Its answer depends on the secret part once the public part has
  been altered: store an expanded key only with integrity protection, or
  import it with `from_expanded_bytes_expecting` (next section).
* **Exported secrets are `zeroize::Zeroizing` arrays.** `to_seed` and
  `to_expanded_bytes` wipe their result on drop, but `Zeroizing` implements
  `Clone` and a variable-time `==`; compare exported secrets with
  `latticegate_ct::eq_bytes` and do not clone them.

### Expanded-key import

FIPS 203 Section 7.3 checks an expanded key `dk_PKE‖ek‖H(ek)‖z` only for
its length and for `H(ek)`, and says that "this checking process does not
guarantee that dk is a properly produced output of ML-KEM.KeyGen". Its
optional key pair check (Section 7.1) adds a pairwise-consistency test, one
encapsulation and decapsulation, which "can detect certain corruptions" but
is a single random trial: a key whose secret part does not belong to its
public part still decrypts some messages correctly. Of the 36 such keys in
the NIST ACVP `FIPS203-tr1` vectors (`m' mismatch`), 21 pass one trial in 22%
to 50% of runs (measured over 4000 trials each; the other 15 never did).

`from_expanded_bytes` checks the relation itself instead. K-PKE.KeyGen
(Algorithm 13) samples `s` and `e` with every coefficient in `[−η1, η1]`
(Algorithm 8, line 5) and sets `t̂ = Â ∘ ŝ + ê`. The import recomputes
`Â` from `ρ`, then `s = NTT⁻¹(ŝ)` and `e = NTT⁻¹(t̂ − Â ∘ ŝ)`, and refuses the
key unless every coefficient of both lies in `[−η1, η1]`. The answer depends
on the bytes alone (no randomness), and it is computed without a branch or
memory index on secret data and disclosed as one bit
(`src/kpke.rs`, `key_relation`).

| | ML-KEM-512 (`k = 2`, `η1 = 3`) | ML-KEM-768 (`k = 3`, `η1 = 2`) | ML-KEM-1024 (`k = 4`, `η1 = 2`) |
| --- | --- | --- | --- |
| A key from KeyGen | always accepted | always accepted | always accepted |
| The ACVP `m' mismatch` keys (`e` sampled with `η` 157 to 503) | all 12 refused | all 12 refused | all 12 refused |
| One stored coefficient of `ŝ` changed, by any amount | always refused | always refused | always refused |
| `ŝ` of random bytes: accepted with probability at most `((2η1+1)/q)^(256k)` | 2^-4553 | 2^-7203 | 2^-9604 |
| `ŝ` of another key, or `s` moved by ±1 in one coefficient (`e` must then absorb `Â·δ`) | refused (all tested) | refused (all tested) | refused (all tested) |
| One coefficient of `s` or of `e` at `±(η1 + 1)`, the rest of the key consistent | refused | refused | refused |
| A second secret that satisfies the relation: exists with probability at most `((4η1+1)²/q)^(256k)` (`Â` modelled as uniform; a union bound) | 2^-2201.6 | 2^-4117.3 | 2^-5489.7 |
| A key with every coefficient of `s` and `e` at `±η1`: accepted; it fails to decapsulate about one ciphertext in | 2^22.5 | 2^42.1 | 2^43.5 |
| Degenerate keys (`s = 0`, `e = 0`, the all-zero key): accepted. The check gives no assurance about the quality of a key, only that its two parts fit | accepted | accepted | accepted |

Why a changed coefficient is always refused: a change confined to one NTT
pair `ŝ[i][2ℓ], ŝ[i][2ℓ+1]` by `(a, b)` adds to `s[i]` the polynomial
`128⁻¹·(a + bX)·Σ_{j<128} γ_ℓ^{−j}·X^{2j}` (`γ_ℓ` the root of that pair's
factor, of order 256). Its 128 even (or odd) coefficients are distinct and
no two are negatives of each other, so at most `2η1` of them fit in
`[−2η1, 2η1]`; at least 122 coefficients of `s` leave the range. Why the
other numbers: a uniformly random `ŝ` gives a uniformly random `s`; a
secret `s + δ` with `δ` invertible (for example `±X^j`, one coefficient
moved by one) needs `e − Â·δ` small, and `Â·δ` is as random as `Â`; and a
second solution `(s', e')` makes `(s − s', e' − e)` a nonzero solution of
`Â·x = y` with every coefficient in `[−2η1, 2η1]`, of which there are at
most `(4η1+1)^(512k)` candidates, each a solution with probability
`q^(−256k)` for a uniform `Â`; summing over the candidates (a union bound)
gives the table's figure. That is rigorous for the `x` that are non-zero
in every NTT slot (then `Â·x` is uniform) and a heuristic for the rest. The failure rates follow the method of the Kyber team's
failure analysis (the exact distribution of one coefficient of the
decryption noise by convolution, compression errors modelled as for a
uniform input, a union bound over the 256 coefficients), run for keys at
the extremes of the range; for keys as KeyGen samples them the same
computation gives 2^-139.1, 2^-165.2 and 2^-175.2, within 0.4 bits of FIPS
203 Table 1's 2^-138.8, 2^-164.8 and 2^-174.8.

What this does not tell you: where the key came from, or whether it is a
good key. A key that someone else generated honestly, or built from any `s`
and `e` in the range (`s = 0` included), is accepted and is that party's
key. `z` has no check (any 32 bytes are a valid implicit-rejection value).
A key made from its seed (`from_seed`) is consistent by construction; seeds
remain the recommended form (ADR 0004). `check_key_pair` still runs the
pairwise-consistency test on demand: after this import, a check of the
implementation and the platform with the key.

**The answer depends on the secret part once the public part is altered.**
For a key from KeyGen the import always succeeds and says nothing. But
someone who can write a stored expanded key without reading it (a key kept
under encryption without integrity protection, for example: `ek` and
`H(ek)` are public, so the changes to make are known) can add `c·X^j` to
one polynomial of `t`, recompute `H(ek)`, and learn from whether the import
succeeds whether `e[i][j] + c` is in `[−η1, η1]`. On average 2.56, 2.31 and
2.31 imports per coefficient give all of `e` (about 1 300, 1 800 and
2 400), and `ŝ` follows. Before this check, the same write access turned
decapsulation into a decryption-failure oracle for someone who could also
learn whether decapsulations of their ciphertexts succeed; the import now
gives the answer more cheaply and without that access. ADR 0021 ("What the
check gives an attacker who can alter a stored key") has the comparison and
measurements. So:

* store an expanded key only with integrity protection (an AEAD or a MAC;
  encryption alone is not enough, and the hash check of Section 7.3 is no
  MAC, since anyone can recompute `H(ek)`), or store the seed;
* when you know the encapsulation key the private key must have, from a
  source the attacker cannot alter, import with
  `from_expanded_bytes_expecting(&expected, bytes)`. It compares the
  embedded encapsulation key with `expected` first, on public data, and
  refuses a mismatch (`Error::EncapsulationKeyMismatch`) before anything
  that depends on the secret part runs. What remains to an attacker is
  `ŝ` and `z`: a change of `ŝ` is refused whatever `ŝ` was (in one NTT
  pair always; in general unless a nonzero `x` with `x` and `Â·x` both in
  `[−2η1, 2η1]` exists, the second-solution bound above, a property of `ρ`
  rather than of the secret), and `z` changes only the implicit-rejection
  key.

### Features

| Feature | Default | Purpose |
|---|---|---|
| `getrandom` | yes | Re-exports `SystemRandom`, the operating-system RNG. |
| `hazmat` | no | **Test only.** Derandomised encapsulation (FIPS 203 Algorithm 17) for known-answer tests. FIPS 203 Section 3.3: such interfaces "should not be made available to applications other than for testing purposes". |
| `valgrind` | no | **Test only.** Lets `tests/ct_valgrind.rs` check binaries for secret-dependent branches under Valgrind. |
| `dit` | no | On AArch64, sets the `DIT` bit (data-independent timing) around every operation on secret data and restores it afterwards, through [`latticegate-dit`](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/dit), which holds the inline assembly; this crate stays free of `unsafe`. Acts when the build targets a processor with `dit` (every Apple silicon Mac target); for detection at run time elsewhere, also enable `latticegate-dit`'s `std` feature, which the `dit` feature of `latticegate` and `latticegate-jose` does for you. Does nothing on other architectures. One hardening measure, not a claim of constant-time behaviour ([ADR 0007](https://latticegate.dev/docs/project/decisions/0007-data-independent-timing-on-aarch64)). Since 0.1.1. |

Cargo unifies features across a build: one crate that lists
`latticegate-mlkem` with `features = ["hazmat"]` in its `[dependencies]`
exposes `encapsulate_deterministic` to every user of the crate in that build.
Enable `hazmat` only in `[dev-dependencies]`, and check it in CI (this prints
nothing when the feature is absent from the non-dev graph):

```sh
cargo tree --workspace -e features,no-dev -i latticegate-mlkem | grep 'feature "hazmat"' && exit 1
```

**Embedded targets** (`thumbv7em-none-eabihf` and similar): build with
`--no-default-features` and implement `SecureRandom` for the platform's
generator.

**Browsers** (`wasm32-unknown-unknown`): keep the default `getrandom`
feature and let the *application* (the final crate, not a library) enable
`getrandom`'s JavaScript backend, which uses `crypto.getRandomValues`:

```toml
[dependencies]
latticegate-mlkem = "0.2"
getrandom = { version = "0.4", features = ["wasm_js"] }
```

`getrandom` itself recommends against libraries enabling `wasm_js`, so this
crate does not. Without it, a default-features build for
`wasm32-unknown-unknown` stops with getrandom's "not supported by default"
error. Alternatively build with `--no-default-features` and supply your own
`SecureRandom`.

## Security notes

**What the code does.**

* *Input checks are types.* An `EncapsulationKey` exists only after the
  modulus check of FIPS 203 Section 7.2; a `DecapsulationKey` only after key
  generation or the checks of Section 7.3 (plus the three stricter checks
  above). Ciphertext lengths are fixed by the array type, or checked by
  `decapsulate_slice`.
* *Implicit rejection in constant time.* Decapsulation always computes
  `J(z‖c)` (straight into the output), compares the full re-encryption with
  the ciphertext, every byte, and overwrites the output with `K'` under a
  mask derived from that comparison. The comparison result exists only in a
  two-byte scratch array that is zeroized before the function returns
  (`src/ct_util.rs`), and is never returned. A test flips every byte of a
  ciphertext, for every parameter set, and checks the result against an
  independent computation of `J(z‖c')`.
* *No secret division.* Compression, message decoding and reduction use
  multiply-and-shift with constants proved exact by exhaustive tests; there is
  no `/` or `%` in the library. A release-binary scan for `udiv`/`sdiv`
  (AArch64) and `div`/`idiv` (x86-64) is part of the checks (see
  `CONFORMANCE.md`). Background: KyberSlash (ePrint 2024/1049).
* *No secret branches or indices.* Secret-dependent decisions are masked
  selects. Every deliberate disclosure is marked `DECLASSIFY:` in the source;
  there are six, listed in `CONFORMANCE.md`. `tests/ct_valgrind.rs` checks
  the compiled code under Valgrind memcheck with the secret inputs marked
  undefined, and is clean at opt-levels 3, 2, 1, `s` and `z` on
  aarch64-unknown-linux-gnu and x86_64-unknown-linux-gnu (rustc 1.96; the
  x86-64 runs execute under emulation in Docker).
* *Public data may be variable time*, and is: matrix expansion from `ρ`
  (SampleNTT, unbounded as FIPS 203 Appendix B recommends) and the
  encapsulation-key checks.
* *Randomness.* Every random value comes from the caller's `SecureRandom`;
  a failure is returned as `Error::RandomSource` and never replaced.
  `generate` runs the pairwise-consistency test of FIPS 140-3 IG 10.3.A.

**Destruction of secrets.** Decapsulation keys (including the seed) and
shared secrets are zeroized on drop and implement neither `Clone` nor a
revealing `Debug`; secret intermediates are held in `zeroize::Zeroizing`
buffers. `zeroize` only wipes a value where it is dropped, and a value that
is *moved* leaves its old copy behind undropped. The crate therefore:

* builds every key and shared secret in its final storage (in place), never
  in a local that is then returned or moved;
* hands results to the caller with `core::mem::replace`, which copies the
  value into the caller's slot and leaves an empty value behind whose drop
  wipes the working storage;
* puts a fresh hasher back into every Keccak variable that `finalize` moved
  out of, so that the moved-from state (which holds short secret inputs such
  as `d‖k`, `σ‖N` and `m‖H(ek)` in plaintext) is wiped where it lies.

`residue-probe/` checks this on the compiled binary: it runs every public
operation of all three parameter sets, drops the results in place, and scans
the dead stack for `d`, `z`, `σ`, `ŝ`, `s = NTT⁻¹(ŝ)`, `e`, `m`, `r`, `K`,
`K_bar`, the pairwise-consistency message and the first PRF output blocks,
with a planted copy as a positive control. The expanded-key import is
probed on an accepted key, on a key it refuses after computing `s` and `e`
(one coefficient of `e` moved out of range through `t̂`), and through
`from_expanded_bytes_expecting`. With rustc 1.96 it finds no copy at
opt-levels 3, 2, 1, `s` and `z`, on aarch64-apple-darwin,
aarch64-unknown-linux-gnu and x86_64-unknown-linux-gnu (the last run under
emulation in Docker); the `s` and `e` needles and the refused and expecting
imports were added on 2026-12-09 and have run on aarch64-apple-darwin only
(51 operations, no copy at any of the five levels). Before this design it
found copies after 33 of 39 operations on each of them.

What remains outside the crate's reach:

* at opt-level 0, one copy of `m‖H(ek)` per encapsulation: the by-value
  argument that `latticegate-keccak`'s `finalize(self)` receives (a fix
  belongs in that crate: finalize in place);
* copies the caller makes by moving a key or secret after receiving it (for
  example `Box::new(DecapsulationKey::generate(&mut rng)?)` moves it once);
  keep results where they land and pass them by reference;
* single secret-derived bits: the optimisation barrier of `latticegate-ct`
  passes each mask bit (a "below `q`" comparison, a message bit) through a
  stack slot it does not clear, so the last such bit of an operation can
  remain in dead stack (the implicit-rejection flag is the exception: it is
  kept in wiped storage);
* registers, the heap, swap, hibernation files and core dumps.

**Stack use.** The decoded keys cache the matrix `Â` (FIPS 203 Section 3.3
allows it), which makes them large, and every public operation needs room
for its result and its working storage. Peak stack use in release builds
(aarch64-apple-darwin, rustc 1.96, including the caller's slot for the
result), checked against budgets by `tests/stack_usage.rs`:

| Operation | ML-KEM-512 | ML-KEM-768 | ML-KEM-1024 |
|---|---|---|---|
| `generate` (with the self-test) | 21 KB | 33 KB | 48 KB |
| `from_seed` | 13 KB | 21 KB | 31 KB |
| `from_expanded_bytes` | 15 KB | 26 KB | 40 KB |
| `EncapsulationKey::from_bytes` | 8 KB | 15 KB | 23 KB |
| `encapsulate` | 7 KB | 8 KB | 10 KB |
| `decapsulate` | 8 KB | 9 KB | 10 KB |

Unoptimised (opt-level 0) builds need much more: about 134 KB for
ML-KEM-1024 `generate` and 119 KB for its `from_expanded_bytes`, which
exceeds some default thread stacks (for example musl's 128 KiB) when the
crate is called from C. On a microcontroller, check these figures against
the stack of the task that runs the key operations.

**What it does not promise.**

* Rust and LLVM give no constant-time guarantee; the optimisation barriers
  make branch reconstruction unlikely, not impossible. Valgrind evidence
  covers the targets, compiler and inputs it was run with (aarch64 and
  x86-64 Linux, rustc 1.96).
* On AArch64 the architecture guarantees data-independent timing of the
  multiplications used here only while `PSTATE.DIT` is set, and this crate
  does not set it (setting it needs an instruction that safe Rust cannot
  issue; it belongs in `latticegate-ct`).
* No protection against power or electromagnetic analysis, fault injection,
  speculative execution, frequency side channels (Hertzbleed), or the
  data-memory-dependent prefetchers of some Apple cores; no masking. In
  WebAssembly the engine's code generation is outside this crate's control.
* The random source's quality and security strength are the caller's
  responsibility. `SystemRandom` is the operating-system generator, not a
  validated DRBG.
* The shared secret is 32 bytes; derive further keys with an approved KDF
  (FIPS 203 Section 3.3; SP 800-108, SP 800-56C).
* No FIPS 140-3 self-tests (CASTs) run at load time; only the per-key
  pairwise-consistency test.

## Testing

```sh
CARGO_TARGET_DIR=target/mlkem cargo test -p latticegate-mlkem --all-features
CARGO_TARGET_DIR=target/mlkem cargo test -p latticegate-mlkem --all-features --release -- --ignored
CARGO_TARGET_DIR=target/mlkem-probe cargo run --release --manifest-path crates/mlkem/residue-probe/Cargo.toml
```

| Suite | Source | Cases |
|---|---|---|
| `tests/acvp.rs` | NIST ACVP-Server sample vectors (`internalProjection.json`) | 75 keyGen (each expanded key also imported); 75 encapsulation (each also decapsulated with its `dk`), 30 decapsulation, 30 + 30 key checks; the `ek` inside every `dk` compared. Test revision `FIPS203-tr1`: 75 encapsulation, 45 decapsulations from the seed `d‖z` and 45 from the expanded key (30 of the 90 implicitly rejected), the 36 `m' mismatch` keys refused by the import, each pinned by `tcId`, 30 + 30 key checks |
| `src/tests_import.rs` | Algorithm 18 with the keys the import refuses | the 36 `m' mismatch` decapsulations (each `J(z‖c)`, as the vectors say) and the boundary digests of `tests/boundaries.rs`, run without the relation check; every one-coefficient change of `ŝ` refused |
| `tests/import_check.rs` | The relation check against an independent reference (`tests/common/relation.rs`), and `from_expanded_bytes_expecting` | 2 000 generated keys per set imported; swapped secret vectors, every one-coefficient change of `ŝ`, nearby small secrets, one coefficient of `s` or `e` at `±(η1 + 1)` refused; at `±η1` and at the extremes of the range accepted; the documented limit pinned (an altered `t̂` with `H(ek)` recomputed is accepted exactly when `e` stays in range, refused by the expecting import) |
| `tests/wycheproof.rs` | C2SP Wycheproof `mlkem_*` | 1 725 cases in 12 files |
| `tests/cctv.rs` | C2SP CCTV `modulus`, `strcmp`, `unluckysample`, `intermediate` | 2 595 invalid keys; 3 + 3 + 3 files |
| `src/tests_cctv.rs` | CCTV intermediate values, step by step | 34 values per parameter set |
| `tests/accumulated.rs` | Go `TestAccumulated` procedure | 100, 10 000 (and 1 000 000 ignored) iterations per set |
| `tests/boundaries.rs` | Boundary keys and ciphertexts (digests confirmed by libcrux-ml-kem and fips203, computed in `src/tests_import.rs`); which boundary keys the import accepts | 66 cases per set |
| `tests/properties.rs` | Round trips, per-byte implicit rejection, lengths, RNG failure | |
| `tests/robustness.rs` | Every length, random and structured keys, every single-bit flip | over 500 000 inputs |
| `tests/api_behaviour.rs` | Caller mistakes, randomized vs internal algorithms, `check_key_pair` | |
| `tests/stack_usage.rs` | Peak stack per operation against budgets (release) | 21 operations |
| `tests/ct_valgrind.rs` | Valgrind taint check (functional test outside Valgrind) | 0 errors at opt-levels 3, 2, 1, `s`, `z` on aarch64 and x86-64 Linux |
| `residue-probe/` | Dead-stack scan for secret copies (separate crate: needs `unsafe`) | 51 operations, 0 copies at opt-levels 3, 2, 1, `s`, `z` on aarch64-apple-darwin; the 42 that predate 2026-12-09 also on aarch64 and x86-64 Linux |
| unit tests | Exhaustive field, Barrett, compression; NTT tables against Appendix A; the constant-time helpers | |

The CCTV ML-KEM files were generated against the FIPS 203 draft; the tests
prove which parts still apply (everything except key generation from `d`,
which the final standard changed to `G(d‖k)`) and run those. The accumulated
digests for ML-KEM-768 are Go's published values; those for ML-KEM-512 and
ML-KEM-1024 were reproduced with the harnesses in `cross-check/` (Go 1.26.0
for ML-KEM-1024, OpenSSL 3.6.5 for all three). `cross-check/oracles`
recomputes the boundary digests with libcrux-ml-kem 0.0.12 and fips203 0.5.0.

`tests/ct_declassify_upstream.rs` is not a check of this crate: it
reproduces a defect in `latticegate-ct`'s value declassification under
Valgrind that `src/ct_util.rs` works around.

`examples/round_trip.rs` is a complete key exchange for all three parameter
sets; the post-LTO division scan in `CONFORMANCE.md` disassembles it.

See [CONFORMANCE.md](CONFORMANCE.md) for the mapping from each FIPS 203
requirement to code and tests.

## License

Apache-2.0 OR MIT.
