# latticegate

Post-quantum signatures and key establishment for Rust applications that
pick their algorithms from configuration: ML-DSA (FIPS 204) and ML-KEM
(FIPS 203) behind one set of types, SLH-DSA (FIPS 205) beside ML-DSA behind
the `slh-dsa` feature, the X25519MLKEM768 and X-Wing hybrids implemented
exactly as specified, PKCS#8 and SubjectPublicKeyInfo key files, and a
report of what is actually running.

> [!warning] Status: experimental — unaudited
> The cryptography underneath ([`latticegate-mldsa`](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/mldsa),
> [`latticegate-mlkem`](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/mlkem)) implements FIPS 204 and FIPS 203 and is
> tested against the NIST ACVP, Wycheproof and C2SP CCTV vectors. Nothing in
> this repository has been independently audited, and it is **not** a FIPS
> 140-3 validated module. Do not rely on it to protect production secrets
> yet; see [docs/compliance.md](https://latticegate.dev/docs/concepts/compliance).

```toml
[dependencies]
latticegate = "0.2"                                          # ML-DSA, ML-KEM
# latticegate = { version = "0.2", features = ["hybrid"] }   # + X25519MLKEM768, X-Wing
# latticegate = { version = "0.2", features = ["slh-dsa"] }  # + SLH-DSA (detached signatures)
# latticegate = { version = "0.2", features = ["aws-lc"] }   # ML-DSA and ML-KEM in AWS-LC (see below)
```

Or run `cargo add latticegate` (`--features hybrid` for the hybrids,
`--features slh-dsa` for SLH-DSA). The
API documentation is on [docs.rs](https://docs.rs/latticegate).

## Sign and verify

```rust
use latticegate::{SignatureAlgorithm, SigningKey, VerifyingKey};

fn main() -> Result<(), latticegate::Error> {
    // The algorithm usually comes from configuration: "ML-DSA-65".
    let algorithm: SignatureAlgorithm = "ML-DSA-65".parse()?;

    let signing_key = SigningKey::generate(algorithm)?;
    let signature = signing_key.sign(b"hello", b"")?; // b"": no context string

    // Publish the public key; verifiers load it and check signatures.
    // Loading names the algorithm you expect: a key of any other parameter
    // set (say, a weaker ML-DSA-44 key) is refused with UnexpectedAlgorithm.
    let public_pem = signing_key.verifying_key().to_public_key_pem();
    let verifying_key = VerifyingKey::from_public_key_pem(algorithm, &public_pem)?;
    verifying_key.verify(b"hello", b"", &signature)?;
    assert!(verifying_key.verify(b"tampered", b"", &signature).is_err());
    Ok(())
}
```

Signing is hedged: every signature mixes in fresh randomness from the
operating system, so signing the same message twice gives two different,
equally valid signatures. Leave the context string empty (`b""`) unless your
protocol defines one: JOSE (RFC 9964), X.509 (RFC 9881) and TLS all use the
empty context.

## Store and load keys

```rust
use latticegate::{SignatureAlgorithm, SigningKey};

fn main() -> Result<(), latticegate::Error> {
    let key = SigningKey::generate(SignatureAlgorithm::MlDsa65)?;

    // PKCS#8 in the seed form RFC 9881 recommends: 54 bytes of DER.
    let private_pem = key.to_pkcs8_pem()?; // a SecretString, wiped on drop
    // ... write private_pem.as_str() to a file only its owner can read ...

    let loaded = SigningKey::from_pkcs8_pem(SignatureAlgorithm::MlDsa65, private_pem.as_str())?;
    assert_eq!(loaded.algorithm(), SignatureAlgorithm::MlDsa65);
    assert_eq!(loaded.verifying_key(), key.verifying_key());

    // Or keep just the 32-byte seed, together with the algorithm name.
    let seed = key.to_seed()?;
    let again = SigningKey::from_seed(SignatureAlgorithm::MlDsa65, seed.as_bytes())?;
    assert_eq!(again.verifying_key(), key.verifying_key());
    Ok(())
}
```

A private key **is** its seed (32 bytes for ML-DSA, 64 for ML-KEM, 32 for
X-Wing; [ADR 0004](https://latticegate.dev/docs/project/decisions/0004-seed-only-private-keys)).
Import accepts all three PKCS#8 forms of RFC 9881 and RFC 9935 (seed,
expanded, both) and fails closed: a "both" key whose halves disagree, an
expanded key that fails validation, or a `publicKey` field that belongs to
another key is rejected. Export always writes the seed form. A key imported
in expanded form has no seed and cannot be exported.

Every importer takes the algorithm you expect and refuses a key of any other
algorithm or parameter set before using it (`Error::UnexpectedAlgorithm`).
Tools that must accept several algorithms use the `*_any_algorithm`
variants (for example `VerifyingKey::from_public_key_pem_any_algorithm`)
and check `key.algorithm()` against their own allow-list.

## Establish a shared secret (ML-KEM)

```rust
use latticegate::{DecapsulationKey, EncapsulationKey, KemAlgorithm};

fn main() -> Result<(), latticegate::Error> {
    // Receiver: a key pair; publish the encapsulation key.
    let receiver = DecapsulationKey::generate(KemAlgorithm::MlKem768)?;
    let public = receiver.encapsulation_key().to_bytes();

    // Sender: validate the key (FIPS 203 §7.2), encapsulate, send the ciphertext.
    let key = EncapsulationKey::from_bytes(KemAlgorithm::MlKem768, &public)?;
    let (ciphertext, sender_secret) = key.encapsulate()?;

    // Receiver: the same 32 bytes. Derive keys from them with a KDF.
    let receiver_secret = receiver.decapsulate(&ciphertext)?;
    assert!(receiver_secret.ct_eq(&sender_secret));
    Ok(())
}
```

A modified ciphertext of the right length does not cause an error: ML-KEM
returns an unrelated secret (implicit rejection), so a mismatch shows up
when the secrets are used.

## Hash-based signatures (feature `slh-dsa`)

SLH-DSA (FIPS 205) is a signature whose security rests on SHAKE256 alone,
not on a lattice problem: the one to move to if ML-DSA's assumptions fail.
It pays with signatures of 7,856 to 49,856 bytes and slow signing, so it is
for signatures made rarely and kept long (releases, firmware, documents),
never for tokens: no JOSE or COSE identifier is registered for it, and
`latticegate-jose` has none. Read [when SLH-DSA is the right choice, and
when its size rules it out](https://latticegate.dev/docs/project/decisions/0012-slh-dsa#4-when-slh-dsa-is-the-right-choice-and-when-its-size-rules-it-out)
before choosing it. With the feature, the six SHAKE parameter sets are
`SignatureAlgorithm` values like the ML-DSA ones:

```rust
use latticegate::{SignatureAlgorithm, SigningKey, VerifyingKey};

fn main() -> Result<(), latticegate::Error> {
    // "f" (fast) sets sign in tens of milliseconds; "s" (small) sets make
    // smaller signatures and take about a second.
    let algorithm: SignatureAlgorithm = "SLH-DSA-SHAKE-128f".parse()?;
    let key = SigningKey::generate(algorithm)?;
    let release = b"contents of release-1.0.tar.gz";
    let signature = key.sign(release, b"acme-release-v1")?;
    assert_eq!(signature.len(), 17_088);

    // Keys as RFC 9909 specifies: PKCS#8 holds the 4n-byte FIPS 205 key,
    // which begins with the seed; import recomputes PK.root and refuses a
    // key whose PK.root does not match.
    let private_pem = key.to_pkcs8_pem()?;
    let public_pem = key.verifying_key().to_public_key_pem();
    let restored = SigningKey::from_pkcs8_pem(algorithm, private_pem.as_str())?;
    let verifier = VerifyingKey::from_public_key_pem(algorithm, &public_pem)?;
    assert_eq!(restored.verifying_key(), verifier);
    verifier.verify(release, b"acme-release-v1", &signature)?;
    Ok(())
}
```

SLH-DSA keys have no external μ (`sign_mu` fails with
`Error::OperationNotSupported`), and pre-hash signing refuses a digest weaker
than the set (FIPS 205, Section 10.2). Every key operation and signature
needs at least 40 KiB of stack, plus twice the signature for signing (see
[`latticegate-slhdsa`](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/slhdsa)).
Without the feature, an SLH-DSA name or key file is refused with
`Error::AlgorithmNotEnabled`, which names the feature.

## Hybrid key exchange (feature `hybrid`)

```rust
use latticegate::{DecapsulationKey, EncapsulationKey, KemAlgorithm};

fn main() -> Result<(), latticegate::Error> {
    // TLS 1.3 group X25519MLKEM768 (RFC 10024).
    let group = KemAlgorithm::X25519MlKem768;
    let client = DecapsulationKey::generate(group)?;           // ephemeral
    let client_share = client.encapsulation_key().to_bytes();  // 1216 bytes, ML-KEM first

    let server = EncapsulationKey::from_bytes(group, &client_share)?; // runs the §7.2 check
    let (server_share, server_secret) = server.encapsulate()?;        // 1120 bytes

    let client_secret = client.decapsulate(&server_share)?;
    assert!(client_secret.ct_eq(&server_secret));
    assert_eq!(client_secret.len(), 64); // TLS key-schedule input, NOT a key

    // Outside TLS: X-Wing, a hybrid KEM with a 32-byte secret (draft-pinned).
    let receiver = DecapsulationKey::generate(KemAlgorithm::XWing)?;
    let (ct, sent) = receiver.encapsulation_key().encapsulate()?;
    assert!(receiver.decapsulate(&ct)?.ct_eq(&sent));
    Ok(())
}
```

> [!warning] The X25519MLKEM768 secret is not a key
> RFC 10024 defines the 64-byte output (ML-KEM secret ‖ X25519 secret) as
> the input to the TLS 1.3 key schedule, and its security relies on the TLS
> transcript. Use it only inside a TLS implementation. For anything else use
> ML-KEM or X-Wing.

> [!warning] X-Wing is draft-pinned
> X-Wing follows **draft-connolly-cfrg-xwing-kem-11** (2026-09-23), an
> Internet-Draft in the Independent Submission stream. A later revision may
> change the wire format. It is behind the `hybrid` feature, which is off by
> default, and the backend report marks it.

Each hybrid is an entry in a small internal registry that records the
component order of keys and ciphertexts, the combiner and its label, the
private-key format and the all-zero X25519 check, because these differ
between standards (RFC 10024 itself puts ML-KEM first in X25519MLKEM768
and ECDH first in its NIST-curve groups). There is no API for combining
arbitrary KEMs.

## Algorithms

| Name | Kind | Public key | Signature / ciphertext | Secret | Private key | Defined by |
| --- | --- | --- | --- | --- | --- | --- |
| `ML-DSA-44` | signature | 1312 | 2420 | — | 32-byte seed | FIPS 204 |
| `ML-DSA-65` (default) | signature | 1952 | 3309 | — | 32-byte seed | FIPS 204 |
| `ML-DSA-87` (CNSA 2.0) | signature | 2592 | 4627 | — | 32-byte seed | FIPS 204 |
| `ML-KEM-512` | KEM | 800 | 768 | 32 | 64-byte seed | FIPS 203 |
| `ML-KEM-768` (default) | KEM | 1184 | 1088 | 32 | 64-byte seed | FIPS 203 |
| `ML-KEM-1024` (CNSA 2.0) | KEM | 1568 | 1568 | 32 | 64-byte seed | FIPS 203 |
| `X25519MLKEM768` | hybrid, TLS only | 1216 | 1120 | 64 (key-schedule input) | none (ephemeral) | RFC 10024 |
| `X-Wing` | hybrid KEM | 1216 | 1120 | 32 | 32-byte seed | draft-connolly-cfrg-xwing-kem-11 |
| `SLH-DSA-SHAKE-128s` | signature, `slh-dsa` | 32 | 7856 | — | 48-byte seed; PKCS#8 holds 64 | FIPS 205, RFC 9909 |
| `SLH-DSA-SHAKE-128f` | signature, `slh-dsa` | 32 | 17088 | — | 48-byte seed; PKCS#8 holds 64 | FIPS 205, RFC 9909 |
| `SLH-DSA-SHAKE-192s` | signature, `slh-dsa` | 48 | 16224 | — | 72-byte seed; PKCS#8 holds 96 | FIPS 205, RFC 9909 |
| `SLH-DSA-SHAKE-192f` | signature, `slh-dsa` | 48 | 35664 | — | 72-byte seed; PKCS#8 holds 96 | FIPS 205, RFC 9909 |
| `SLH-DSA-SHAKE-256s` | signature, `slh-dsa` | 64 | 29792 | — | 96-byte seed; PKCS#8 holds 128 | FIPS 205, RFC 9909 |
| `SLH-DSA-SHAKE-256f` | signature, `slh-dsa` | 64 | 49856 | — | 96-byte seed; PKCS#8 holds 128 | FIPS 205, RFC 9909 |

Sizes in bytes. Signing speed, as the `latticegate-slhdsa` README measures
it: ML-DSA well under a millisecond; SLH-DSA 25 to 83 ms for the "f" sets
and half a second to a second for the "s" sets, verification a few
milliseconds or less. Names are exact; a near miss such as `"mldsa65"` fails with
a suggestion (`did you mean "ML-DSA-65"?`). The defaults are ML-DSA-65 (this
project's choice; FIPS 204 names none) and ML-KEM-768 (FIPS 203, Section 8).

## What is running

```rust
fn main() {
    let backend = latticegate::backend::active();
    assert_eq!(backend.name(), "native");
    assert_eq!(backend.maturity().label(), "experimental — unaudited");
    let _report = backend.to_string(); // algorithms, features, draft pins, components
}
```

Without the `aws-lc` feature the backend is `native`: the first-party crates of this
repository (`latticegate-mldsa`, `latticegate-mlkem`, `latticegate-keccak`,
`latticegate-ct`, `latticegate-rng`) and the third-party crates they run on:
`getrandom` (the operating-system random source), `zeroize`, `base64ct`
(PEM) and, with `hybrid`, `x25519-dalek` with `curve25519-dalek` (X25519).
With the `dit` feature (off by default), the first-party `latticegate-dit`
sets the AArch64 `DIT` bit (data-independent timing) around every operation
on secret data, where the processor has it;
`backend::active().data_independent_timing()` says whether it does
([ADR 0007](https://latticegate.dev/docs/project/decisions/0007-data-independent-timing-on-aarch64)).
The feature and that method are new in 0.1.1.
`backend::active().components()` lists exactly the ones in your build. The key
types keep the backend's keys in private types, so the API is the same
under either backend
([ADR 0002](https://latticegate.dev/docs/project/decisions/0002-first-party-primitives-with-a-backend-seam)).
With the `aws-lc` feature the backend is `aws-lc`, described next.

## The AWS-LC backend (feature `aws-lc`)

With `features = ["aws-lc"]`, ML-DSA and ML-KEM run in
[AWS-LC](https://github.com/aws/aws-lc), through
[`aws-lc-rs`](https://crates.io/crates/aws-lc-rs) 1.19, instead of the
first-party crates
([ADR 0016](https://latticegate.dev/docs/project/decisions/0016-a-second-backend-aws-lc)).
It is meant for deployments that want an implementation with its own
review history. AWS-LC is another project's code, which this project has
not reviewed: `backend::active()` reports it as `aws-lc`, with AWS-LC's
version and the maturity "third-party — not reviewed by this project".
This project makes no audit or FIPS 140-3 validation claim for any build,
with this backend or without it. The feature builds the non-FIPS
`aws-lc-sys`; what AWS states about AWS-LC's certificates is quoted, with
its source, in ADR 0016 and
[docs/compliance.md](https://latticegate.dev/docs/concepts/compliance).

If any crate of your build enables the `fips` feature of `aws-lc-rs` (for
example `rustls/fips`), Cargo's feature unification makes this backend run
on AWS-LC-FIPS (`aws-lc-fips-sys`, which needs CMake and Go to build)
instead. `backend::active().fips_mode()` is then `true`, and the report,
`components()` and `latticegate info` name that library. This project has
not built or tested that combination and makes no claim for it; whether
such a deployment uses a validated module in a validated configuration is
for AWS's documentation and your own review to establish.

```rust
fn main() {
    let backend = latticegate::backend::active();
    if backend.name() == "aws-lc" {
        println!("AWS-LC {}", backend.version()); // for example "5.12.0"
        println!("AWS-LC-FIPS linked: {}", backend.fips_mode()); // false with aws-lc-sys
        for capability in backend.refused() {
            println!("refused: {capability}");
        }
        for failure in backend.self_test_failures() {
            println!("self-test failed, refusing {failure}");
        }
    }
}
```

What changes for a user who switches:

- **Build.** A C compiler; on Windows x86-64, NASM, or
  `AWS_LC_SYS_PREBUILT_NASM=1` for the objects `aws-lc-sys` ships
  prebuilt. No CMake, Go or bindgen ("Non-FIPS builds (default): CMake is
  never required", aws-lc-rs README). `std` only, and not for WebAssembly.
  The minimum Rust version stays 1.85 (`aws-lc-rs` needs 1.71). The
  released command-line binaries and the npm package do not use it.
- **ML-DSA keys do not change.** The private key is the 32-byte seed under
  either backend; a seed gives the same key under both; PKCS#8, PEM and JWK
  files load under both; and a signature made under one verifies under the
  other. Signing stays hedged, now with AWS-LC's random generator.
- **ML-KEM keys do.** `aws-lc-rs` 1.19 can neither make an ML-KEM key from
  its seed nor export the seed, so an `aws-lc` build generates no ML-KEM
  keys and refuses ML-KEM seeds, rather than store expanded keys (ADR 0004).
  It encapsulates to any ML-KEM public key, and decapsulates with keys
  imported in expanded form. This changes when `aws-lc-rs` adds seeds.
- **Refusals.** What AWS-LC cannot do exactly as this API defines it fails
  with `Error::NotSupportedByBackend`, whose message names the capability
  and says to build without `aws-lc`; the first-party code never does it
  instead. One check is added in front of AWS-LC: an expanded ML-KEM key
  must pass `latticegate-mlkem`'s import checks first, so that both
  backends refuse the same keys
  ([ADR 0021](https://latticegate.dev/docs/project/decisions/0021-expanded-ml-kem-key-import-check)). `backend::active().refused()` lists the refusals. Nothing else in
  this crate's API changes, nor in `latticegate-jose`, `latticegate-tower`,
  `latticegate-actix` and `latticegate-cli` (in `latticegate-jose`, the
  `*_with_rng` signing functions return `Error::Configuration`).
- **One backend per build, decided here.** `latticegate-jose` and the
  crates above it do every ML-DSA operation through this crate, so the
  feature selects AWS-LC for all of them wherever it is enabled: on
  `latticegate` directly, or through the `aws-lc` feature of any of them.
- **A self-test.** Before the first ML-DSA or ML-KEM key of a process,
  this crate runs known answers (NIST ACVP, Wycheproof) and known-bad keys
  through AWS-LC, under a millisecond. The import checks documented here
  rely on how AWS-LC behaves, established for `aws-lc-sys` 0.47.0 and
  tested with 0.48.0 since; if the linked AWS-LC (a later release, or
  AWS-LC-FIPS) does not behave so, every operation of that family is
  refused with a message naming the check, and
  `backend::active().self_test_failures()` lists it.

| Operation | `native` | `aws-lc` |
| --- | --- | --- |
| ML-DSA key generation; keys from and to seeds; PKCS#8 seed, expanded and `both` forms | yes | yes, in AWS-LC (`generate` draws the seed from the operating system, `generate_with_rng` from yours; AWS-LC derives the key, and a pairwise-consistency test follows) |
| ML-DSA `sign` and `verify` with the empty context (hedged) | yes | yes, in AWS-LC |
| ML-DSA with a non-empty context | yes | refused (over 255 bytes: `ContextTooLong`, as under `native`) |
| `sign_with_rng` (your signing randomness) | yes | refused |
| HashML-DSA (`sign_prehashed*`, `verify_prehashed`) | yes | refused (a context over 255 bytes is `ContextTooLong`, then a pre-hash weaker than the set `WeakPreHash`, before the refusal, as under `native`) |
| External μ (`sign_mu*`, `verify_mu`) | yes | refused; `mu_hasher` works under both |
| ML-KEM key generation, `from_seed`, `to_seed`, PKCS#8 seed and `both` forms | yes | refused |
| ML-KEM expanded-key import: the deterministic checks of `latticegate-mlkem` (FIPS 203 §7.3, and that the secret part belongs to the public part), then one pairwise-consistency trial | yes | yes: the same first-party checks on the bytes (ADR 0021), then AWS-LC imports the key and runs its own checks and the trial |
| `from_expanded_bytes_expecting`: the embedded encapsulation key compared with the expected one first, then the import above | yes | yes, the comparison in this crate's code |
| `EncapsulationKey::from_bytes` (FIPS 203 §7.2 check), `encapsulate`, `decapsulate` | yes | yes, in AWS-LC |
| `encapsulate_with_rng`, `from_expanded_bytes_with_rng` | yes | refused (`from_expanded_bytes_with_rng` after the deterministic checks) |
| SLH-DSA (`slh-dsa`) | yes | refused |
| X-Wing and X25519MLKEM768 (`hybrid`) | yes | refused |
| PKCS#8, SubjectPublicKeyInfo and PEM encoding; JWK thumbprints | this crate | this crate |
| `dit` | DIT around first-party operations | DIT around every AWS-LC operation on secret data |

**Speed.** Median microseconds on an Apple M2 Ultra (macOS 26, Rust 1.96,
release build) on 2026-12-09, while other work kept the machine busy (load
average about 14 on 24 cores), so read them as rough; from
`cargo run --release -p latticegate --example backend_timing` with and
without `--features aws-lc`:

| Operation | `native` | `aws-lc` |
| --- | --- | --- |
| ML-DSA-44 key generation / sign / verify | 451 / 193 / 35 | 82 / 56 / 22 |
| ML-DSA-65 key generation / sign / verify | 742 / 317 / 45 | 116 / 68 / 26 |
| ML-DSA-87 key generation / sign / verify | 834 / 332 / 59 | 176 / 92 / 40 |
| ML-KEM-512 key generation / encapsulate / decapsulate | 109 / 30 / 42 | refused / 8.5 / 6.1 |
| ML-KEM-768 key generation / encapsulate / decapsulate | 158 / 45 / 61 | refused / 10.9 / 9.2 |
| ML-KEM-1024 key generation / encapsulate / decapsulate | 225 / 63 / 83 | refused / 14.7 / 13.7 |

Key generation includes a pairwise-consistency test (a signature and its
verification) under both backends. An `EncapsulationKey::from_bytes` under
`aws-lc` costs one more encapsulation, because AWS-LC checks the key when
it encapsulates.

**Size.** The release build of the command-line tool (`latticegate`,
`cargo build --release -p latticegate-cli`, aarch64-apple-darwin) is
2,795,872 bytes (2.7 MiB) without the feature and 4,263,984 bytes
(4.1 MiB) with `--features aws-lc`: AWS-LC adds about 1.4 MiB.

## Security notes

- **Secrets.** `SigningKey`, `DecapsulationKey`, `SharedSecret`,
  `SecretBytes` and `SecretString` are overwritten with zeros when dropped,
  do not implement `Clone` or `PartialEq`, and print no key material. Compare
  secrets with `ct_eq`. Zeroization is best effort: it cannot reach copies
  in registers, swap or core dumps. The key constructors build the
  primitive key in a frame of their own, box it, and overwrite that frame;
  this mitigation has not been measured with a stack-residue tool for this
  crate (the primitives' own measurements are in their READMEs), and it
  briefly uses stack equal to about twice the key object (up to about
  200 KiB for ML-DSA-87). Keccak's by-value `finalize` leaves sponge copies
  of the X-Wing seed expansion and combiner input in dead stack; this crate
  does not scrub those.
- **Randomness.** Every random value comes from the operating system
  (`SystemRandom`) unless you pass another `SecureRandom` to a `*_with_rng`
  function. A failure is an error, never a fallback. A predictable source
  gives predictable keys; `*_with_rng` exists for platform generators and
  for known-answer tests.
- **Validation.** Encapsulation keys pass the FIPS 203 §7.2 check before
  they can be used. An imported expanded ML-KEM key must also show that
  its secret part belongs to its public part: `s` and
  `e = NTT⁻¹(t̂ − Â ∘ ŝ)` must be small, as in every generated key. This is
  computed from the bytes, the same under either backend, and refuses RFC
  9935's inconsistent example key and all 36 inconsistent keys of the ACVP
  FIPS203-tr1 vectors every time (one pairwise-consistency trial, which
  still follows, let 6 to 12 of those through per run). It cannot tell who
  made a key: a key generated by someone else is accepted and is theirs.
  `DecapsulationKey::from_expanded_bytes` gives the numbers. Its limit:
  once the public part of a stored key has been altered (and `H(ek)`
  recomputed, which anyone can), whether the import succeeds depends on
  the secret `e`, about 1 800 imports reveal an ML-KEM-768 key, so store
  expanded keys with integrity protection (an AEAD or a MAC, not
  encryption alone), or import with
  `DecapsulationKey::from_expanded_bytes_expecting(&expected, bytes)`,
  which compares the encapsulation key you expect first, on public data
  ([ADR 0021](https://latticegate.dev/docs/project/decisions/0021-expanded-ml-kem-key-import-check)).
  Keep ML-KEM keys as seeds where you can. X25519MLKEM768 rejects the
  all-zero X25519 output on both sides (RFC 10024 §4.3, RFC 7748 §6.1).
  Pre-hash signing and verification (`sign_prehashed*`,
  `verify_prehashed`) refuse a function weaker than the parameter set
  (FIPS 204 §5.4: at least λ bits of collision and second-preimage
  strength; FIPS 205 §10.2: at least 8n) with one error,
  `Error::WeakPreHash`, for ML-DSA and SLH-DSA under either backend, before
  the backend is asked. The rule is the primitives' own:
  `latticegate-mldsa` and `latticegate-slhdsa` refuse the same pairings,
  and a refusal from them is reported as the same error. SHA2-512,
  SHA3-512 and SHAKE256 suit every parameter set; the table is in
  [`latticegate-mldsa`'s README](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/mldsa#hashml-dsa-the-pre-hash-must-be-as-strong-as-the-parameter-set).
- **Timing.** The primitives are written and checked to avoid
  secret-dependent branches, memory accesses and divisions on the targets
  their READMEs list; nothing is "guaranteed constant-time". This crate's
  own glue compares secrets without early exit and decodes PEM Base64 with
  the constant-time `base64ct`. X25519 is `x25519-dalek`'s.
- **With `aws-lc`** the ML-DSA and ML-KEM keys, signing, verification,
  encapsulation and decapsulation, and their randomness, are AWS-LC's; the
  notes above on timing and zeroization of the primitives then apply to
  AWS-LC only as far as AWS's own documentation says, and this project has
  not reviewed that code (ADR 0016).
- **Not protected:** power and electromagnetic analysis, fault injection,
  and everything else listed in the [threat model](https://latticegate.dev/docs/concepts/threat-model).

## Testing

```sh
CARGO_TARGET_DIR=target/latticegate cargo test -p latticegate --features hybrid,slh-dsa,dit   # native, every feature
CARGO_TARGET_DIR=target/latticegate cargo test -p latticegate          # without hybrid
CARGO_TARGET_DIR=target/latticegate cargo test -p latticegate --all-features   # the aws-lc backend
```

`--all-features` includes `aws-lc`, so it tests the AWS-LC backend; every
suite below runs under either backend and asserts the refusals of the one
it runs under.

| Suite | What it checks | Source of expected values |
| --- | --- | --- |
| `tests/sig.rs` | Round trips for every ML-DSA parameter set; byte-identical signatures to the typed `latticegate-mldsa` keys for the same seed and randomness (pure, pre-hash, external μ); every rejection path; the pre-hash strength rule for every algorithm of the build and all twelve functions, against the primitives' own refusals, under either backend; names | `latticegate-mldsa`, `latticegate-slhdsa` |
| `tests/kem.rs` | Round trips for every KEM in the build; byte-identical keys, ciphertexts and secrets to the typed `latticegate-mlkem` keys; implicit rejection; the §7.2 modulus check; expanded-key import | `latticegate-mlkem` |
| `tests/xwing.rs` | The three test vectors of the draft (Appendix C) and its X.509 example (Appendix D, our export is byte-identical); differential test against RustCrypto `x-wing` 0.1 | draft-connolly-cfrg-xwing-kem-11; `x-wing` |
| `tests/x25519mlkem768.rs` | Client share, server share and secret recomputed from RustCrypto `ml-kem` 0.3 and `x25519-dalek`; all-zero X25519 rejection with three low-order points on both sides; length and §7.2 checks | independent recomputation (no official vectors exist that we could find) |
| `tests/slh_dsa.rs` | With `slh-dsa`: FIPS 205 Table 2 sizes; round trips through seed, PKCS#8, SPKI and PEM for every set; byte-identical keys and signatures to the typed `latticegate-slhdsa` keys; the RFC 9909 examples (SHA-2, refused; the DER layout with a SHAKE identifier); keys and signatures made by OpenSSL 3.5.9 (our export is byte-identical); the key check (SK.seed, PK.seed, PK.root; SK.prf cannot be checked); ML-DSA/SLH-DSA confusion refused both ways; no external μ; pre-hash strength. Without it: names and keys name the feature | FIPS 205, RFC 9909, `latticegate-slhdsa`, OpenSSL 3.5.9 |
| `tests/pkix.rs` | Every example key of RFC 9881 and RFC 9935 Appendix C (seed, expanded, both, public; our exports are byte-identical), the inconsistent keys of Appendix C.4 (all rejected), hand-built malformed structures (including extra elements inside every nested SEQUENCE), refusal of keys of an unexpected algorithm | RFC 9881, RFC 9935 |
| `tests/robustness.rs` | Random bytes, random PEM and mutations of valid encodings into every parser; every single-bit flip of every DER header is rejected or read as a different algorithm | — |
| `tests/backend.rs` | The report's maturity and claims under each backend; every dependency in `Cargo.toml` appears as a component | `Cargo.toml` |
| `tests/acvp.rs` | The NIST ACVP ML-DSA and ML-KEM vectors through this crate's API under the build's backend; every case counted as run or as not expressible (with the refusal asserted), and both counts pinned per backend | NIST ACVP (`vectors/acvp`) |
| `tests/wycheproof.rs` | The Wycheproof ML-DSA and ML-KEM vectors under the build's backend: malformed public keys, signatures, ciphertexts and expanded keys refused with the same error class under either backend | C2SP Wycheproof (`vectors/wycheproof`) |
| `tests/aws_lc.rs` | With `aws-lc`: keys from seeds agree byte for byte with the first-party primitives, signatures and encapsulations cross in both directions, implicit rejection agrees, and every refused capability is refused | `latticegate-mldsa`, `latticegate-mlkem` |
| unit tests | DER length rules, PEM rules, the hybrid registry against the documents' sizes and orders, RFC 9881 Erratum 8699 (ML-DSA-87 public key is 2592 bytes) | — |

The test data and the scripts that extract it from the RFC and draft texts
are in [tests/data](tests/data/README.md).

## License

Apache-2.0 OR MIT.
