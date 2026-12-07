# latticegate

Post-quantum signatures and key establishment for Rust applications that
pick their algorithms from configuration: ML-DSA (FIPS 204) and ML-KEM
(FIPS 203) behind one set of types, the X25519MLKEM768 and X-Wing hybrids
implemented exactly as specified, PKCS#8 and SubjectPublicKeyInfo key files,
and a report of what is actually running.

> [!warning] Status: experimental — unaudited
> The cryptography underneath ([`latticegate-mldsa`](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/mldsa),
> [`latticegate-mlkem`](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/mlkem)) implements FIPS 204 and FIPS 203 and is
> tested against the NIST ACVP, Wycheproof and C2SP CCTV vectors. Nothing in
> this repository has been independently audited, and it is **not** a FIPS
> 140-3 validated module. Do not rely on it to protect production secrets
> yet; see [docs/compliance.md](https://latticegate.dev/docs/concepts/compliance).

```toml
[dependencies]
latticegate = "0.1"                                          # ML-DSA, ML-KEM
# latticegate = { version = "0.1", features = ["hybrid"] }   # + X25519MLKEM768, X-Wing
```

Or run `cargo add latticegate` (`--features hybrid` for the hybrids). The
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

Sizes in bytes. Names are exact; a near miss such as `"mldsa65"` fails with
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

The only backend today is `native`: the first-party crates of this
repository (`latticegate-mldsa`, `latticegate-mlkem`, `latticegate-keccak`,
`latticegate-ct`, `latticegate-rng`) and the third-party crates they run on:
`getrandom` (the operating-system random source), `zeroize`, `base64ct`
(PEM) and, with `hybrid`, `x25519-dalek` with `curve25519-dalek` (X25519).
With the `dit` feature (off by default), the first-party `latticegate-dit`
sets the AArch64 `DIT` bit (data-independent timing) around every operation
on secret data, where the processor has it;
`backend::active().data_independent_timing()` says whether it does
([ADR 0007](https://latticegate.dev/docs/project/decisions/0007-data-independent-timing-on-aarch64)).
The feature and that method are not in 0.1.0: they are on `main` and ship in
the next release.
`backend::active().components()` lists exactly the ones in your build. The key
types keep backend keys in private enums, so a validated backend
([ADR 0002](https://latticegate.dev/docs/project/decisions/0002-first-party-primitives-with-a-backend-seam))
can be added later without changing this API.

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
  they can be used. Imported expanded ML-KEM keys also pass a
  pairwise-consistency test (this catches RFC 9935's inconsistent example
  keys that the §7.3 checks alone accept). X25519MLKEM768 rejects the
  all-zero X25519 output on both sides (RFC 10024 §4.3, RFC 7748 §6.1).
  HashML-DSA refuses pre-hash functions weaker than the parameter set
  (FIPS 204 §5.4).
- **Timing.** The primitives are written and checked to avoid
  secret-dependent branches, memory accesses and divisions on the targets
  their READMEs list; nothing is "guaranteed constant-time". This crate's
  own glue compares secrets without early exit and decodes PEM Base64 with
  the constant-time `base64ct`. X25519 is `x25519-dalek`'s.
- **Not protected:** power and electromagnetic analysis, fault injection,
  and everything else listed in the [threat model](https://latticegate.dev/docs/concepts/threat-model).

## Testing

```sh
CARGO_TARGET_DIR=target/latticegate cargo test -p latticegate --all-features
CARGO_TARGET_DIR=target/latticegate cargo test -p latticegate          # without hybrid
```

| Suite | What it checks | Source of expected values |
| --- | --- | --- |
| `tests/sig.rs` | Round trips for every ML-DSA parameter set; byte-identical signatures to the typed `latticegate-mldsa` keys for the same seed and randomness (pure, pre-hash, external μ); every rejection path; names | `latticegate-mldsa` |
| `tests/kem.rs` | Round trips for every KEM in the build; byte-identical keys, ciphertexts and secrets to the typed `latticegate-mlkem` keys; implicit rejection; the §7.2 modulus check; expanded-key import | `latticegate-mlkem` |
| `tests/xwing.rs` | The three test vectors of the draft (Appendix C) and its X.509 example (Appendix D, our export is byte-identical); differential test against RustCrypto `x-wing` 0.1 | draft-connolly-cfrg-xwing-kem-11; `x-wing` |
| `tests/x25519mlkem768.rs` | Client share, server share and secret recomputed from RustCrypto `ml-kem` 0.3 and `x25519-dalek`; all-zero X25519 rejection with three low-order points on both sides; length and §7.2 checks | independent recomputation (no official vectors exist that we could find) |
| `tests/pkix.rs` | Every example key of RFC 9881 and RFC 9935 Appendix C (seed, expanded, both, public; our exports are byte-identical), the inconsistent keys of Appendix C.4 (all rejected), hand-built malformed structures (including extra elements inside every nested SEQUENCE), refusal of keys of an unexpected algorithm | RFC 9881, RFC 9935 |
| `tests/robustness.rs` | Random bytes, random PEM and mutations of valid encodings into every parser; every single-bit flip of every DER header is rejected or read as a different algorithm | — |
| `tests/backend.rs` | The report's maturity and claims; every dependency in `Cargo.toml` appears as a component | `Cargo.toml` |
| unit tests | DER length rules, PEM rules, the hybrid registry against the documents' sizes and orders, RFC 9881 Erratum 8699 (ML-DSA-87 public key is 2592 bytes) | — |

The test data and the scripts that extract it from the RFC and draft texts
are in [tests/data](tests/data/README.md).

## License

Apache-2.0 OR MIT.
