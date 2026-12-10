# latticegate-slhdsa

SLH-DSA, the Stateless Hash-Based Digital Signature Algorithm of
[FIPS 205](https://doi.org/10.6028/NIST.FIPS.205) (2024-08-13), in safe,
allocation-free, `no_std` Rust: the six SHAKE parameter sets, with pure
SLH-DSA and HashSLH-DSA (pre-hash).

> [!warning] Status: unaudited
> This crate implements FIPS 205 and is tested against the NIST ACVP sample
> vectors at the commit pinned in
> [`vectors/PINS.txt`](https://github.com/BetaBots-LLC/latticegate/blob/main/vectors/PINS.txt).
> It has not been reviewed by a third party and it is **not FIPS 140-3
> validated**; it holds no CAVP certificate. If you need validated
> cryptography today, see
> [docs/compliance.md](https://latticegate.dev/docs/concepts/compliance).

SLH-DSA's security rests on SHAKE256 alone, not on a lattice problem: it is
the signature scheme to move to if ML-DSA's assumptions fail. It pays for
that with large signatures and slow signing; read
[When to use it](#when-to-use-it) before choosing it.

## Usage

```rust
use latticegate_slhdsa::{shake128f, Error, SystemRandom};

fn main() -> Result<(), Error> {
    let mut rng = SystemRandom;

    // Key generation (FIPS 205, Algorithm 21).
    let signing_key = shake128f::SigningKey::generate(&mut rng)?;
    let verifying_key = signing_key.verifying_key();

    // Hedged signing (Algorithm 22): fresh randomness for every signature.
    // The second argument is the context string (at most 255 bytes).
    let signature = signing_key.sign(&mut rng, b"message", b"my-protocol v1")?;
    verifying_key.verify(b"message", b"my-protocol v1", &signature)?;

    // Keys: store the 48-byte seed SK.seed ‖ SK.prf ‖ PK.seed ...
    let seed = signing_key.to_seed();
    let restored = shake128f::SigningKey::from_seed(&seed);
    // ... and publish the 32-byte verifying key PK.seed ‖ PK.root.
    let public: [u8; shake128f::VERIFYING_KEY_LEN] = verifying_key.to_bytes();
    let imported = shake128f::VerifyingKey::from_bytes(&public)?;
    assert_eq!(imported, restored.verifying_key());
    Ok(())
}
```

### Other interfaces

| Need | API | FIPS 205 |
| --- | --- | --- |
| Sign a digest computed elsewhere (HashSLH-DSA) | `sign_prehashed(rng, PreHash::Shake256, &digest, ctx)`, `verify_prehashed` | Algorithms 23, 25 |
| Import or export the FIPS 205 private key SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root | `SigningKey::from_expanded_bytes` (with the key check of Section 3.1), `to_expanded_bytes` | Figure 15, Section 3.1 |
| Known-answer tests | `sign_deterministic`, `sign_internal`, `verify_internal`, behind the `hazmat` feature | Section 9 |

The six modules have identical APIs:

| Module | Parameter set | Category | Verifying key | Private key (seed) | Signature |
| --- | --- | --- | --- | --- | --- |
| `shake128s` | SLH-DSA-SHAKE-128s | 1 | 32 B | 64 B (48 B) | 7,856 B |
| `shake128f` | SLH-DSA-SHAKE-128f | 1 | 32 B | 64 B (48 B) | 17,088 B |
| `shake192s` | SLH-DSA-SHAKE-192s | 3 | 48 B | 96 B (72 B) | 16,224 B |
| `shake192f` | SLH-DSA-SHAKE-192f | 3 | 48 B | 96 B (72 B) | 35,664 B |
| `shake256s` | SLH-DSA-SHAKE-256s | 5 | 64 B | 128 B (96 B) | 29,792 B |
| `shake256f` | SLH-DSA-SHAKE-256f | 5 | 64 B | 128 B (96 B) | 49,856 B |

Sizes from FIPS 205, Table 2, which `tests/properties.rs` checks against
what the code produces. "s" sets have smaller signatures and sign slowly;
"f" sets sign fast and have larger signatures.

**The SLH-DSA-SHA2 parameter sets are not implemented.** They need SHA-256
and SHA-512, which this workspace does not have first-party, and a new
dependency of a primitive needs a decision of its own
([ADR 0012](https://latticegate.dev/docs/project/decisions/0012-slh-dsa)).
If you need one of them (SLH-DSA-SHA2-128s is the set X.509 deployments
and the JOSE/COSE draft list first), use an implementation that has it:
OpenSSL 3.5 or later (all twelve sets, and the FIPS provider with a
certificate), BoringSSL (SHA2-128s), Bouncy Castle, Cloudflare CIRCL or
RustCrypto `slh-dsa`. A SHAKE signature does not verify as a SHA-2 one: the
parameter set is part of every algorithm identifier. The `-24` sets of the
draft NIST SP 800-230 are not implemented either.

### Features

- `getrandom` (default): re-exports `SystemRandom`, which asks the operating
  system for every random byte and keeps no generator state in the process.
- `hazmat`: test-only access to deterministic signing and the internal
  functions. FIPS 205, Section 9 says these "should not be made available to
  applications"; never enable it in production. Cargo unifies features
  across a dependency graph, so any crate that enables `hazmat` enables it
  for the whole application.
- `dit`: on AArch64, sets the `DIT` bit (data-independent timing) around
  every operation on secret data (key generation, key import and export,
  signing) and restores it afterwards, through
  [`latticegate-dit`](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/dit);
  this crate stays free of `unsafe`. It does nothing on other architectures,
  and verification never takes the guard. One hardening measure, not a claim
  of constant-time behaviour
  ([ADR 0007](https://latticegate.dev/docs/project/decisions/0007-data-independent-timing-on-aarch64)).

The crate builds with `--no-default-features` for `thumbv7em-none-eabihf`
and `wasm32-unknown-unknown`, and never allocates. For browsers, the note
on `getrandom`'s `wasm_js` backend in the `latticegate-mldsa` README applies
unchanged.

## When to use it

SLH-DSA is the right choice for signatures that are made rarely, checked
often or kept long, and where independence from lattice assumptions matters
more than size: release and firmware signing, long-lived root and CA keys,
signed documents and archives, or a hash-based signature next to an ML-DSA
one for a key whose compromise would be catastrophic. Its keys are tiny
(32 to 64 bytes public) and verification takes about a millisecond.

It is the wrong choice, by default, for anything carried in an HTTP header
or a cookie. With the 369-byte claims set that `latticegate doctor` assumes,
a JWT signed with the smallest set, SLH-DSA-SHAKE-128s, is 11,007 bytes:
over the default header limits of nginx (8,192) and Apache (8,190), and
over every cookie limit (4,096). The other sets give tokens of 22 to 67 KB,
over the limits of HAProxy, Node.js, AWS load balancers and API Gateway,
CloudFront and, for SLH-DSA-SHAKE-256f, Envoy (the limits and their sources
are in `crates/policy/data/limits.toml`; the full table is in ADR 0012).
Signing with the "s" sets takes half a second to a second, too slow to
issue tokens at request rate.

## Security notes

### What the implementation does

- **Hedged signing.** Every random value (SK.seed, SK.prf and PK.seed for a
  new key; addrnd for each signature) comes from the caller's
  `SecureRandom`; a failure is returned as `Error::Random`, never replaced by
  predictable data. The crate cannot judge the source: a `SecureRandom` that
  returns the bytes of PK.seed makes `sign` deterministic, and a source the
  caller controls chooses addrnd.
- **Strict parsing.** Public keys, private keys and signatures must have
  the exact length (FIPS 205, Section 3.1 and Algorithm 20, line 1).
  Verification never panics, whatever its input (`tests/properties.rs`
  feeds it every length up to 64 bytes and around the signature length).
- **Checked key import.** `from_expanded_bytes` recomputes PK.root from
  SK.seed and PK.seed and compares it with the PK.root in the key, as FIPS
  205, Section 3.1 requires when "the assurance of private key possession is
  obtained via regeneration". SK.prf cannot be checked: a key with a
  corrupted SK.prf is accepted, keeps its verifying key and still signs
  validly, with a different randomizer. The seed format has no such gap,
  because the key it gives has the SK.prf it was given.
- **A minimal pairwise consistency check** on every key pair `generate`
  creates, the form FIPS 140-3 IG 10.3.A, Additional Comment 1 permits for
  FIPS 205 keys: the encoded public key must carry the private key's
  PK.seed (and PK.root). It detects little: both encodings are read from
  the same fields, so only a memory fault between the two reads makes it
  fail. A fault while PK.root is computed passes it (every signature of
  the key then fails to verify), and it says nothing about signing. No
  signature is made; a sign-and-verify test would cost 25 to 83 ms for the
  "f" sets and half a second to a second for the "s" sets.
- **At the source level, secret data decides no branch and no address.**
  The secret seed and SK.prf only enter SHAKE256, whose permutation has no
  data-dependent branch or index; every loop bound, recursion and address
  depends on the parameter set and on indices taken from the message
  digest, which the signature reveals. The source has no division. Whether
  the compiled code keeps that was checked only as the next item says:
  under Valgrind at opt-levels 3, 1, s and z on linux/arm64 (and on
  linux/amd64 in CI), for the operations and sets listed there.
- **The compiled code is checked**, with Rust 1.96:
  - `tools/ct-valgrind` runs code under Valgrind memcheck with every
    secret marked undefined, at opt-levels 3, 1, s and z. For
    SLH-DSA-SHAKE-128f, -192f and -256f: key derivation from a secret
    seed, `generate`, hedged, deterministic and internal signing, and key
    import (valid and invalid keys). For SLH-DSA-SHAKE-128s, -192s and
    -256s: key derivation and key import (a valid and an invalid key), no
    signature. Each set is its own monomorphisation of the generic code, so
    the "s" sets' signing code is not covered by the "f" runs. One
    SLH-DSA-SHAKE-128s signature (`sign_small`, clean at the four levels,
    about 5 minutes more for the four) runs on CI's weekly schedule and on
    demand (`SLHDSA_VALGRIND_SMALL_SIGNING=1`), not on every change.
    Nothing checks -192s or -256s signing under Valgrind. CI runs the rest
    on linux/arm64 and linux/amd64 for every change to a primitive;
    CONFORMANCE.md has the latest result.
  - `scripts/asm-scan.py` (the ML-DSA scanner, pointed at this crate)
    compiles the library for `aarch64-apple-darwin`,
    `x86_64-unknown-linux-gnu`, `thumbv7em-none-eabihf`,
    `riscv32imac-unknown-none-elf` and `riscv64gc-unknown-linux-gnu`, with
    and without `hazmat`, at opt-levels 3, s, z and 1: no division at
    opt-level 3, no branch on a sign bit at any level. At s, z and 1, LLVM
    divides public slice lengths by constant chunk sizes in iterator code;
    the scan lists those functions.

  Neither is a proof. They look for known failure modes and for taint
  reaching a branch or address on the inputs run.
- **Values deliberately disclosed** (each marked `DECLASSIFY:` in the
  source, with its justification): PK.seed and PK.root (the public key);
  the randomizer R (the first n bytes of the signature); the FORS public key
  and the XMSS root of every layer, which every verifier recomputes from
  the signature and whose digits set the WOTS+ chain lengths; the finished
  signature; and the outcome of a key-import check.
- **Destruction of intermediates.** FIPS 205, Section 3.1 requires
  "potentially sensitive intermediate data" to be destroyed. Keys are
  zeroized on drop. In key generation, import, export and signing, WOTS+
  and FORS secret values, chain values, tree nodes and the message digest
  are zeroized when their function returns. Zeroization cannot reach
  copies the compiler makes (the SHAKE256 sponge that
  `latticegate-keccak`'s by-value `finalize` leaves, spilled registers), so
  each of those operations runs in a frame of its own and overwrites 32 KiB
  of the stack below it when it returns (`src/scrub.rs`; it is why they
  need 36 KiB or more of stack, see Memory footprint).
  `tools/stack-residue` checks the result: after every key operation and
  signature of all six sets it searches the dead stack, and the live frames
  above it, for SK.seed, SK.prf and addrnd (whole and in 8-byte pieces),
  WOTS+ secret values of the top layer and of layer 0, an unpublished chain
  value, and two unrevealed FORS secret values (its README lists them, and
  what it does not search for). Nothing is found at opt-levels 0, 1, 2, 3,
  s and z on aarch64-apple-darwin, and at 0 and 3 on x86_64 Linux. Without
  the scrub it finds 6 to 15 copies after every key derivation, import and
  signature.

  Not covered: copies the caller makes (a `SigningKey` that is moved
  leaves its old place unwiped), registers, swap and core dumps, other
  targets and compilers, the values the tool does not search for, and
  verification. Verification zeroizes the message digest and the FORS
  public key it computes, and nothing else: the indices, chain values and
  roots it derives, and the SHAKE256 states holding up to 135 bytes of the
  context and message, stay in dead stack, unscrubbed. All of them are
  functions of the message, the signature and the public key, which the
  caller holds.
- **Verification is variable-time** by design: it handles only public data.

### What it does not protect against

- **Compiler and hardware.** Source-level discipline is not a guarantee:
  neither Rust nor LLVM promises to preserve it, and the binary checks cover
  specific targets, optimisation levels and compiler versions only
  ([ADR 0003](https://latticegate.dev/docs/project/decisions/0003-constant-time-strategy)).
  This crate is not described as constant-time. The properties are stated
  for optimised builds without debug assertions.
- **Power and electromagnetic analysis, fault injection.** Not in scope.
  Castelnovi, Martinelli and Prest, "Grafting Trees: a Fault Attack
  against the SPHINCS framework" (PQCrypto 2018) forge signatures from one
  faulty signature: a fault in a layer below the top makes a WOTS+ key sign
  a second value besides the correct root, and the chain values that
  reveals let an attacker graft a tree of their own onto the hypertree.
  Hedged signing does not stop it: it changes which signatures share a
  WOTS+ key with the faulty one, but the keys of the upper layers are
  shared by many signatures whatever the randomness. This crate does not
  recompute or verify signatures to detect faults. Use protected hardware
  where these threats apply ([threat model](https://latticegate.dev/docs/concepts/threat-model)).
- **Microarchitectural effects** beyond branches and addresses.
- **WebAssembly.** The engine recompiles the code; no timing property of the
  source carries over.
- **Copies the library cannot reach**: the caller's own copies of a key
  (a `SigningKey` the caller moves leaves its old location unwiped), live
  frames, registers, swap or core dumps.

### Caller responsibilities

- Use an approved random bit generator with a security strength of at
  least 8n bits (128, 192 or 256) if FIPS 205 conformance matters to you
  (Section 3.1). Never pass a constant, counter-based or caller-seeded
  `SecureRandom` to `generate` or the signing functions outside of tests.
- Treat the seed exactly like the private key, and derive seeds only from
  `generate` or an approved RBG: `from_seed` is not a key-derivation
  function.
- For HashSLH-DSA, FIPS 205, Section 10.2 says "the digest that is signed
  needs to be generated using an approved hash function or XOF ... that
  provides at least 8n bits of classical security strength against both
  collision and second preimage attacks". `sign_prehashed` and
  `verify_prehashed` refuse a weaker function with `Error::PreHashTooWeak`
  (for example SHA2-256 with a 192 or 256 set); SHA2-512, SHA3-512 and
  SHAKE256 suit every set, and
  `prehash.is_adequate_for(shake256s::PREHASH_STRENGTH)` makes the check in
  advance. Verification refuses too: a signature over a weaker digest is
  only as strong as that digest, and a verifier fails closed. Only the
  `hazmat` feature's `sign_prehashed_unchecked` and
  `verify_prehashed_unchecked` accept every pairing, for the ACVP vectors.
  Use one key for either pure or pre-hash signatures, and make the
  signature identifier say which.
- Bind context strings and identities in your protocol. Message, context
  and digest are all byte slices: keep their order straight at the call
  site.
- Applications that need message-bound signatures should know that FIPS
  205, Section 11 lets a key owner find two messages with one signature at
  less than the claimed cost for every set but SLH-DSA-SHAKE-128f.

## Memory footprint

Key objects are as small as the keys: a `SigningKey` is 4n bytes (64 to
128), a `VerifyingKey` 2n bytes (`tests/properties.rs`, `key_object_sizes`).

**Every key operation and every signature needs at least 36 KiB of stack
below the caller's frame**, whatever the parameter set: the operation's own
frames, and then the 32 KiB that the scrub overwrites below the guard's
frame when the operation returns (`src/scrub.rs`; Security notes). The
scrub writes all 32 KiB even when the operation used less. On a target
without stack protection (no guard page or MPU region, as on many
`thumbv7em` parts), a stack smaller than that is not reported: the
operation, or the scrub after it, writes zeros and data over whatever
memory lies below the stack, silently. Provision, beyond your own frames:

| Operation | Stack to provide |
| --- | --- |
| `generate`, `from_seed`, `from_expanded_bytes` | 40 KiB |
| `sign`, `sign_prehashed` | 40 KiB + 2 × `SIGNATURE_LEN` (55 KiB for SLH-DSA-SHAKE-128s, 138 KiB for -256f) |
| `to_seed`, `to_expanded_bytes` | 8 KiB |
| `verify`, `verify_prehashed` | 16 KiB |

These bound every figure measured below with 3 KiB or more to spare.
Measured by `tools/stack-residue` (it paints the stack, runs the operation,
and finds the deepest byte written), in KiB below the measuring frame, on
aarch64-apple-darwin with Rust 1.96.0, 2026-12-08; x86_64 Linux (Rust
1.96.1, opt-levels 3 and 0) gives the same figures to within 1 KiB:

| Operation | 128s | 128f | 192s | 192f | 256s | 256f |
| --- | --- | --- | --- | --- | --- | --- |
| **Opt-level 3** (release; 1 and 2 within 1 KiB) | | | | | | |
| `generate`, `from_seed`, `from_expanded_bytes`: all of it | 36 | 36 | 36 | 36 | 36 | 36 |
| of which frames below the guard | 7–13 | 7–9 | 8–14 | 7–9 | 8–13 | 7–10 |
| `sign`: all of it | 44 | 53 | 52 | 71 | 66 | 85 |
| of which frames below the guard | 9 | 8 | 9 | 8 | 9 | 8 |
| `to_seed`, `to_expanded_bytes` | 5 | 5 | 5 | 5 | 5 | 5 |
| `verify` | 7 | 7 | 7 | 7 | 7 | 7 |
| **Opt-level s and z**: `sign`, all of it | 52 | 70 | 68 | 106 | 95 | 134 |
| **Opt-level 0** (unoptimised): key operations, all of it | 36 | 36 | 36 | 36 | 36 | 36 |
| of which frames below the guard | 12–13 | 11 | 12–13 | 11–12 | 12–13 | 11–12 |
| `sign`, all of it | — | 70 | — | 106 | — | 134 |
| of which frames below the guard | — | 12 | — | 13 | — | 13 |
| `verify` | — | 11 | — | 11 | — | 11 |
| **Test profile** (opt-level 2, debug assertions): frames below the guard, key operations and `sign` | 12 | 8 | 12 | 8 | 11 | 9 |

"All of it" includes the 32 KiB the scrub overwrites and the signature the
operation returns (and, at opt-levels 0, s and z, a second copy of it on
the way out: hence the 2 × `SIGNATURE_LEN`). "Frames below the guard" are what the
operation itself used below the frame that holds the scrub's guard,
measured in a build whose scrub writes only a marker
(`--cfg latticegate_slhdsa_measure_frames`); `tools/stack-residue` fails if
any of them exceeds 24 KiB, three quarters of the scrubbed area, and CI runs
that check under the test profile and in release. "—": the opt-level 0
measurement leaves out "s"-set signing, which takes minutes per signature
there.

`tests/stack_usage.rs` measures something else: the smallest thread stack
on which each operation completes, start-up of the thread included. On
aarch64 macOS a thread gets more stack than it asks for (the request is
rounded up to 16 KiB pages and 12 KiB more are added: 16 KiB gives 28 and
20 KiB gives 44), so its figures there are well below what the operations
use (key operations read 20 KiB); use the table above. Every
operation of every parameter set runs on a 512 KiB thread
(`tests/stack_budget.rs`). Frame sizes differ between targets and these
figures are not measured on microcontrollers: measure on the target.

## Performance

Median wall-clock times on an Apple M2 Ultra, release build, 1 KiB message
(`tests/timings.rs`; run it with `--release --ignored --nocapture`),
2026-12-08:

| Operation | 128s | 128f | 192s | 192f | 256s | 256f |
| --- | --- | --- | --- | --- | --- | --- |
| `generate` | 69 ms | 1.3 ms | 99 ms | 1.5 ms | 65 ms | 4.2 ms |
| `from_seed` | 67 ms | 1.1 ms | 98 ms | 1.5 ms | 65 ms | 4.2 ms |
| `from_expanded_bytes` (with the key check) | 67 ms | 1.1 ms | 98 ms | 1.5 ms | 66 ms | 4.2 ms |
| `sign` | 524 ms | 25 ms | 906 ms | 40 ms | 797 ms | 83 ms |
| `verify` | 0.54 ms | 1.5 ms | 0.72 ms | 2.1 ms | 1.1 ms | 2.1 ms |

Loading a key from its seed costs a key generation (PK.root is recomputed):
keep the `SigningKey` alive rather than re-importing it.

## Testing

| Suite | Cases |
| --- | --- |
| NIST ACVP keyGen (`tests/acvp.rs`), revisions `FIPS205` and `FIPS205-tr1` | 120: 10 per SHAKE set and revision; the seed expands to the case's public and private key, and the private key imports with the key check |
| NIST ACVP sigGen, both revisions | 624: 52 per SHAKE set and revision, in 6 kinds of group (deterministic and hedged; external pure, external pre-hash with all 12 hash functions, internal). The 312 cases of the "s" sets run with `--ignored` (about a second each; CI's long-vectors job) |
| NIST ACVP sigVer, both revisions | 504: 42 per SHAKE set and revision, honouring `testPassed`: valid, modified message, modified R, modified FORS signature, modified hypertree signature, too short, too long |
| Not vendored, counted by name | the SLH-DSA-SHA2 sets (60 + 60 keyGen, 312 + 312 sigGen, 252 + 252 sigVer cases upstream) and, in `-tr1`, the SP 800-230 draft `-24` sets (30 keyGen, 312 sigGen, 252 sigVer cases): `scripts/fetch-vectors.sh` keeps the SHAKE groups only and prints what it drops; the counts by name are in `vectors/README.md`. The tests fail if a vendored file holds a group of another set |
| Properties (`tests/properties.rs`) | sizes against Table 2; round trips; every bit of a SLH-DSA-SHAKE-128s signature flipped (62,848 flips), 4,418 to 4,827 sampled bits for the other sets; every bit of the message and the public key flipped; contexts of 0, 3, 7, 9, 10 and 255 bytes, and 256 rejected (the ACVP vectors add every length from 0 to 255); wrong lengths; pre-hash functions weaker than the set refused by signing and verification, for every function and set; pure and pre-hash separated; parameter sets do not cross; failing and fixed random sources; deterministic and hedged signing; tampered private keys; arbitrary input to verification |
| Secret types (`tests/secret_types.rs`) | `SigningKey` is not `Clone`, `Copy`, `PartialEq` or `Hash`, has drop glue, and does not print key bytes |
| Stack budget (`tests/stack_budget.rs`) | every operation of every parameter set on a 512 KiB thread |
| Stack outside `cargo test` (`tools/stack-residue`, CI's SLH-DSA assurance job) | no secret it searches for left in dead stack (opt-levels 3 and 0 in CI); frames below the scrub's guard at most 24 KiB of its 32 (test profile and release) |
| `dit` (`tests/dit.rs`) | with the feature, key generation and signing run with the `DIT` bit set and restore it |
| Unit tests (`src/`) | Table 1 address layout, Section 11.1 hash inputs, base_2b, the WOTS+ checksum, Algorithm 1 (len2), every leaf of an XMSS tree, FORS signatures against the tree roots, the digest split |

```sh
cargo test -p latticegate-slhdsa --all-features
cargo test -p latticegate-slhdsa --all-features --release --test acvp -- --ignored   # the "s" sets
```

Checks that are not `cargo test` targets, all in this crate's directory:

| Tool | What it checks |
| --- | --- |
| `scripts/asm-scan.py` | division instructions and sign-bit branches in the compiled library, five targets, four optimisation levels |
| `tools/ct-valgrind/run.sh` | Valgrind taint checks of key generation, signing and import (needs Docker) |
| `tools/stack-residue` | peak stack per operation, and secrets left in dead stack (`cargo run --release`, with `CARGO_PROFILE_RELEASE_OPT_LEVEL` for other levels) |
| `tools/no-hazmat` | the derandomised entry points and the unchecked pre-hash functions do not exist without the `hazmat` feature (compile-fail tests: `cargo test --doc`; with `--features hazmat` they must fail) |

The differential tests against other implementations are in the
repository's [`interop/`](https://github.com/BetaBots-LLC/latticegate/tree/main/interop)
directory. The mapping from each normative requirement of FIPS 205 to the
code that enforces it and the test that checks it is in
[CONFORMANCE.md](CONFORMANCE.md).

## Implementation notes

- **Structure.** One generic implementation, parameterised by the parameter
  set and the const generic n, is instantiated six times by a macro
  (`src/api.rs`). WOTS+, XMSS and the hypertree, FORS, and the internal
  functions are one module each (`src/wots.rs`, `src/xmss.rs`,
  `src/fors.rs`, `src/scheme.rs`), and every function that implements a
  numbered algorithm of FIPS 205 names it and cites its lines.
- **Trees** are computed by the recursive xmss_node and fors_node of
  Algorithms 9 and 15, as written; the recursion is at most a + 1 = 15
  frames deep. T_len and T_k absorb each chain end or tree root as it is
  computed, so no WOTS+ public-key buffer exists.
- **No caching.** Nothing of the hypertree is cached between signatures;
  every signature recomputes 2^h′ leaves per layer, which is what makes
  the "s" sets slow.

## Licence

Apache-2.0 OR MIT.
