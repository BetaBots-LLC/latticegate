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
  `to_seed`, `from_expanded_bytes`, `to_expanded_bytes`,
  `encapsulation_key`, `check_key_pair`, `decapsulate`, `decapsulate_slice`.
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
  key, and `from_seed` runs no pairwise-consistency test. For a seed or an
  expanded key from anywhere else, call `check_key_pair` (the optional key
  pair check of FIPS 203 Section 7.1) before first use.
* **Seeds carry no parameter set.** The same 64 bytes expand to an unrelated
  valid key under another parameter set; store the set with the seed.
* **An ML-KEM-1024 ciphertext and encapsulation key are both
  `[u8; 1568]`.** Passing one for the other compiles; decapsulating an
  encapsulation key returns the implicit-rejection key, not an error.
* **Expanded-key import is stricter than FIPS 203 Section 7.3.** Besides the
  standard's length and hash checks, `from_expanded_bytes` rejects an
  embedded encapsulation key that fails the Section 7.2 modulus check and any
  coefficient of `ŝ` encoded as `≥ q`. Keys from key generation always pass;
  some inputs that Section 7.3 accepts are refused. Conversely, Section 7.3
  does not check that `ŝ` belongs to the encapsulation key: a stored key whose
  `ŝ` was damaged (but stays below `q`) imports, and then every
  decapsulation silently yields the implicit-rejection key. `check_key_pair`
  detects that.
* **Exported secrets are `zeroize::Zeroizing` arrays.** `to_seed` and
  `to_expanded_bytes` wipe their result on drop, but `Zeroizing` implements
  `Clone` and a variable-time `==`; compare exported secrets with
  `latticegate_ct::eq_bytes` and do not clone them.

### Features

| Feature | Default | Purpose |
|---|---|---|
| `getrandom` | yes | Re-exports `SystemRandom`, the operating-system RNG. |
| `hazmat` | no | **Test only.** Derandomised encapsulation (FIPS 203 Algorithm 17) for known-answer tests. FIPS 203 Section 3.3: such interfaces "should not be made available to applications other than for testing purposes". |
| `valgrind` | no | **Test only.** Lets `tests/ct_valgrind.rs` check binaries for secret-dependent branches under Valgrind. |
| `dit` | no | On AArch64, sets the `DIT` bit (data-independent timing) around every operation on secret data and restores it afterwards, through [`latticegate-dit`](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/dit), which holds the inline assembly; this crate stays free of `unsafe`. Acts when the build targets a processor with `dit` (every Apple silicon Mac target); for detection at run time elsewhere, also enable `latticegate-dit`'s `std` feature, which the `dit` feature of `latticegate` and `latticegate-jose` does for you. Does nothing on other architectures. One hardening measure, not a claim of constant-time behaviour ([ADR 0007](https://latticegate.dev/docs/project/decisions/0007-data-independent-timing-on-aarch64)). Not in 0.1.0: it is on `main` and ships in the next release. |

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
latticegate-mlkem = "0.1"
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
  generation or the checks of Section 7.3 (plus the two stricter checks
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
the dead stack for `d`, `z`, `σ`, `ŝ`, `m`, `r`, `K`, `K_bar`, the
pairwise-consistency message and the first PRF output blocks, with a planted
copy as a positive control. With rustc 1.96 it finds no copy at opt-levels
3, 2, 1, `s` and `z`, on aarch64-apple-darwin, aarch64-unknown-linux-gnu and
x86_64-unknown-linux-gnu (the last run under emulation in Docker). Before
this design it found copies after 33 of 39 operations on each of them.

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
| `tests/acvp.rs` | NIST ACVP-Server sample vectors (`internalProjection.json`) | 75 keyGen; 75 encapsulation (each also decapsulated with its `dk`), 30 decapsulation, 30 + 30 key checks; the `ek` inside every `dk` compared. Test revision `FIPS203-tr1`: 75 encapsulation, 45 decapsulations from the seed `d‖z` and 81 from the expanded key (66 of the 126 implicitly rejected), 30 + 30 key checks |
| `tests/wycheproof.rs` | C2SP Wycheproof `mlkem_*` | 1 725 cases in 12 files |
| `tests/cctv.rs` | C2SP CCTV `modulus`, `strcmp`, `unluckysample`, `intermediate` | 2 595 invalid keys; 3 + 3 + 3 files |
| `src/tests_cctv.rs` | CCTV intermediate values, step by step | 34 values per parameter set |
| `tests/accumulated.rs` | Go `TestAccumulated` procedure | 100, 10 000 (and 1 000 000 ignored) iterations per set |
| `tests/boundaries.rs` | Boundary keys and ciphertexts, digests confirmed by libcrux-ml-kem and fips203 | 66 cases per set |
| `tests/properties.rs` | Round trips, per-byte implicit rejection, lengths, RNG failure | |
| `tests/robustness.rs` | Every length, random and structured keys, every single-bit flip | over 500 000 inputs |
| `tests/api_behaviour.rs` | Caller mistakes, randomized vs internal algorithms, `check_key_pair` | |
| `tests/stack_usage.rs` | Peak stack per operation against budgets (release) | 18 operations |
| `tests/ct_valgrind.rs` | Valgrind taint check (functional test outside Valgrind) | 0 errors at opt-levels 3, 2, 1, `s`, `z` on aarch64 and x86-64 Linux |
| `residue-probe/` | Dead-stack scan for secret copies (separate crate: needs `unsafe`) | 42 operations, 0 copies at opt-levels 3, 2, 1, `s`, `z` on AArch64 and x86-64 |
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
