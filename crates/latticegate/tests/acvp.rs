//! NIST ACVP vectors for ML-DSA (FIPS 204) and ML-KEM (FIPS 203) through
//! this crate's public API, under whichever backend the build selected
//! (decision record 0016): `native`, or `aws-lc` with the `aws-lc` feature.
//!
//! The primitives' own suites (`crates/mldsa/tests/acvp.rs`,
//! `crates/mlkem/tests/acvp.rs`) test the first-party code underneath with
//! its internal interfaces. This file asks a narrower question: what the
//! public API computes, case by case, whichever implementation is behind
//! it. A case the API cannot express under this backend is counted as "not
//! runnable" with its reason, never as passed; where the reason is a
//! refusal, the refusal itself is asserted. Every test checks that ran +
//! not runnable = every case in the file, and pins both numbers per
//! backend, so that the gap stays visible. Run with `--nocapture` to print
//! the tallies.

#![allow(missing_docs, clippy::print_stdout)]

mod common;

use std::collections::BTreeMap;
use std::path::PathBuf;

use common::{AWS_LC, Failing, assert_refused, hex};
use latticegate::{
    DecapsulationKey, EncapsulationKey, Error, KemAlgorithm, PreHash, RandomError, SecureRandom,
    SignatureAlgorithm, SigningKey, VerifyingKey,
};
use serde_json::Value;

// ---- Harness ----------------------------------------------------------------

fn load(relative: &str) -> Value {
    let path: PathBuf = [env!("CARGO_MANIFEST_DIR"), "..", "..", "vectors", relative]
        .iter()
        .collect();
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).expect("JSON")
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("missing {key}"))
}

fn bytes(value: &Value, key: &str) -> Vec<u8> {
    hex(text(value, key))
}

/// Each case once: it ran (and passed), or the API cannot express it under
/// this backend; by category. `also` counts further checks made on a case
/// (for example that the vector's own signature verifies), which do not
/// make an inexpressible case "ran".
#[derive(Default)]
struct Tally {
    ran: BTreeMap<String, usize>,
    not_runnable: BTreeMap<String, usize>,
    also: BTreeMap<String, usize>,
}

impl Tally {
    fn ran(&mut self, category: impl Into<String>) {
        *self.ran.entry(category.into()).or_default() += 1;
    }

    fn not_runnable(&mut self, category: impl Into<String>) {
        *self.not_runnable.entry(category.into()).or_default() += 1;
    }

    fn also(&mut self, category: impl Into<String>) {
        *self.also.entry(category.into()).or_default() += 1;
    }

    fn totals(&self) -> (usize, usize) {
        (self.ran.values().sum(), self.not_runnable.values().sum())
    }

    fn print(&self, title: &str) {
        let backend = latticegate::backend::active().name();
        println!("{title} [{backend}]");
        for (category, count) in &self.ran {
            println!("  ran          {count:4}  {category}");
        }
        for (category, count) in &self.not_runnable {
            println!("  not runnable {count:4}  {category}");
        }
        for (category, count) in &self.also {
            println!("  also checked {count:4}  {category}");
        }
        let (ran, not_runnable) = self.totals();
        println!("  total: {ran} ran, {not_runnable} not runnable");
    }
}

/// Hands out a fixed byte string once; a second draw fails.
struct Fixed {
    bytes: Vec<u8>,
    used: bool,
}

impl Fixed {
    fn new(bytes: &[u8]) -> Self {
        Self {
            bytes: bytes.to_vec(),
            used: false,
        }
    }
}

impl SecureRandom for Fixed {
    fn fill(&mut self, destination: &mut [u8]) -> Result<(), RandomError> {
        if self.used || destination.len() != self.bytes.len() {
            return Err(RandomError);
        }
        destination.copy_from_slice(&self.bytes);
        self.used = true;
        Ok(())
    }
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn signature_algorithm(name: &str) -> SignatureAlgorithm {
    SignatureAlgorithm::from_name(name).expect("ML-DSA parameter set")
}

fn kem_algorithm(name: &str) -> KemAlgorithm {
    KemAlgorithm::from_name(name).expect("ML-KEM parameter set")
}

fn prehash_from_acvp(name: &str) -> PreHash {
    match name {
        "SHA2-224" => PreHash::Sha2_224,
        "SHA2-256" => PreHash::Sha2_256,
        "SHA2-384" => PreHash::Sha2_384,
        "SHA2-512" => PreHash::Sha2_512,
        "SHA2-512/224" => PreHash::Sha2_512_224,
        "SHA2-512/256" => PreHash::Sha2_512_256,
        "SHA3-224" => PreHash::Sha3_224,
        "SHA3-256" => PreHash::Sha3_256,
        "SHA3-384" => PreHash::Sha3_384,
        "SHA3-512" => PreHash::Sha3_512,
        "SHAKE-128" => PreHash::Shake128,
        "SHAKE-256" => PreHash::Shake256,
        other => panic!("unknown hashAlg {other}"),
    }
}

/// PH(M) (FIPS 204, Algorithm 4): SHA-2 from the `sha2` crate, SHA-3 and
/// SHAKE from `latticegate-keccak`; never from the backend under test.
fn prehash_digest(prehash: PreHash, message: &[u8]) -> Vec<u8> {
    use latticegate_keccak::{Sha3_224, Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256};
    use sha2::Digest as _;
    let digest = match prehash {
        PreHash::Sha2_224 => sha2::Sha224::digest(message).to_vec(),
        PreHash::Sha2_256 => sha2::Sha256::digest(message).to_vec(),
        PreHash::Sha2_384 => sha2::Sha384::digest(message).to_vec(),
        PreHash::Sha2_512 => sha2::Sha512::digest(message).to_vec(),
        PreHash::Sha2_512_224 => sha2::Sha512_224::digest(message).to_vec(),
        PreHash::Sha2_512_256 => sha2::Sha512_256::digest(message).to_vec(),
        PreHash::Sha3_224 => Sha3_224::digest(message).to_vec(),
        PreHash::Sha3_256 => Sha3_256::digest(message).to_vec(),
        PreHash::Sha3_384 => Sha3_384::digest(message).to_vec(),
        PreHash::Sha3_512 => Sha3_512::digest(message).to_vec(),
        PreHash::Shake128 => {
            let mut out = vec![0u8; 32];
            Shake128::digest(message, &mut out);
            out
        }
        PreHash::Shake256 => {
            let mut out = vec![0u8; 64];
            Shake256::digest(message, &mut out);
            out
        }
        _ => panic!("unhandled pre-hash"),
    };
    assert_eq!(digest.len(), prehash.digest_len());
    digest
}

/// The `both` PKCS#8 form (RFC 9881 / RFC 9935, Section 6) of a seed and an
/// expanded key: its import succeeds only if the backend's expansion of
/// the seed equals `expanded` byte for byte.
fn pkcs8_both(oid_last: u8, arc: u8, seed: &[u8], expanded: &[u8]) -> Vec<u8> {
    fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = contents.len();
        if len < 0x80 {
            out.push(u8::try_from(len).unwrap());
        } else if len < 0x100 {
            out.extend([0x81, u8::try_from(len).unwrap()]);
        } else {
            out.extend([
                0x82,
                u8::try_from(len >> 8).unwrap(),
                u8::try_from(len & 0xff).unwrap(),
            ]);
        }
        out.extend_from_slice(contents);
        out
    }
    let oid = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, arc, oid_last];
    let both = tlv(0x30, &[tlv(0x04, seed), tlv(0x04, expanded)].concat());
    let mut contents = tlv(0x02, &[0]);
    contents.extend(tlv(0x30, &tlv(0x06, &oid)));
    contents.extend(tlv(0x04, &both));
    tlv(0x30, &contents)
}

// ---- ML-DSA -----------------------------------------------------------------

/// keyGen (75 cases): the seed gives the vector's public key; the vector's
/// expanded key imports (validated) to the same public key; and the `both`
/// form of seed and expanded key imports, which holds only if the backend
/// expands the seed to the vector's expanded key byte for byte.
#[test]
fn ml_dsa_key_generation() {
    let set = load("acvp/ML-DSA-keyGen-FIPS204/internalProjection.json");
    let mut tally = Tally::default();
    let mut cases = 0;
    for group in set["testGroups"].as_array().unwrap() {
        let algorithm = signature_algorithm(text(group, "parameterSet"));
        let oid_last = match algorithm {
            SignatureAlgorithm::MlDsa44 => 0x11,
            SignatureAlgorithm::MlDsa65 => 0x12,
            _ => 0x13,
        };
        for case in group["tests"].as_array().unwrap() {
            cases += 1;
            let (seed, pk, sk) = (bytes(case, "seed"), bytes(case, "pk"), bytes(case, "sk"));
            let key = SigningKey::from_seed(algorithm, &seed).unwrap();
            assert_eq!(key.verifying_key().to_bytes(), pk);
            assert_eq!(key.to_seed().unwrap().as_bytes(), &seed[..]);
            let both = SigningKey::from_pkcs8_der(algorithm, &pkcs8_both(oid_last, 3, &seed, &sk))
                .unwrap();
            assert_eq!(both.verifying_key().to_bytes(), pk);
            tally.ran(format!(
                "{algorithm} keyGen: seed -> pk, and sk byte for byte"
            ));
            let imported = SigningKey::from_expanded_bytes(algorithm, &sk).unwrap();
            assert_eq!(imported.verifying_key().to_bytes(), pk);
            tally.also(format!("{algorithm} keyGen: expanded sk imports to pk"));
        }
    }
    tally.print("ML-DSA keyGen (FIPS204)");
    assert_eq!(cases, 75);
    assert_eq!(tally.totals(), (75, 0));
}

/// The private key in the format the group gives it.
fn siggen_key(algorithm: SignatureAlgorithm, group: &Value, case: &Value) -> SigningKey {
    match group["keyFormat"].as_str() {
        Some("seed") => SigningKey::from_seed(algorithm, &bytes(case, "seed")).unwrap(),
        None | Some("expanded") => {
            SigningKey::from_expanded_bytes(algorithm, &bytes(case, "sk")).unwrap()
        }
        Some(other) => panic!("key format {other}"),
    }
}

fn siggen_case(group: &Value, case: &Value, tally: &mut Tally) {
    let algorithm = signature_algorithm(text(group, "parameterSet"));
    let deterministic = group["deterministic"].as_bool().unwrap();
    let interface = text(group, "signatureInterface");
    let pre_hash = text(group, "preHash");
    let external_mu = group["externalMu"].as_bool().unwrap();
    let key = siggen_key(algorithm, group, case);
    let verifier = VerifyingKey::from_bytes(algorithm, &bytes(case, "pk")).unwrap();
    assert_eq!(key.verifying_key(), verifier);
    let expected = bytes(case, "signature");
    let rnd = if deterministic {
        vec![0u8; 32]
    } else {
        bytes(case, "rnd")
    };
    let mode = if deterministic {
        "deterministic"
    } else {
        "hedged"
    };
    let context = case["context"].as_str().map(hex).unwrap_or_default();
    let label = format!("{algorithm} sigGen {interface}/{pre_hash}");
    match (interface, pre_hash, external_mu) {
        ("external", "pure", false) => {
            let message = bytes(case, "message");
            let signed = key.sign_with_rng(&mut Fixed::new(&rnd), &message, &context);
            if AWS_LC {
                // No signing randomness from the caller: the exact signature
                // cannot be reproduced.
                assert_refused(signed);
                tally.not_runnable(format!(
                    "{label} {mode}: exact signature (caller's rnd refused)"
                ));
                if context.is_empty() {
                    verifier.verify(&message, b"", &expected).unwrap();
                    tally.also(format!("{label}: the vector's signature verifies"));
                } else {
                    assert_refused(verifier.verify(&message, &context, &expected));
                }
            } else {
                assert_eq!(to_hex(&signed.unwrap()), to_hex(&expected));
                verifier.verify(&message, &context, &expected).unwrap();
                tally.ran(format!("{label} {mode}: exact signature, and it verifies"));
            }
        }
        ("external", "preHash", false) => {
            let message = bytes(case, "message");
            let prehash = prehash_from_acvp(text(case, "hashAlg"));
            let digest = prehash_digest(prehash, &message);
            let signed =
                key.sign_prehashed_with_rng(&mut Fixed::new(&rnd), prehash, &digest, &context);
            if !prehash.is_adequate_for(algorithm.lambda()) {
                // ACVP tests every function with every set; this crate
                // refuses one weaker than the set's λ (FIPS 204, Section
                // 5.4), under either backend, before signing.
                assert!(matches!(signed, Err(Error::WeakPreHash { .. })));
                tally.not_runnable(format!(
                    "{label} {mode}: pre-hash weaker than λ (refused by this crate)"
                ));
            } else if AWS_LC {
                assert_refused(signed);
                assert_refused(verifier.verify_prehashed(prehash, &digest, &context, &expected));
                tally.not_runnable(format!("{label} {mode}: HashML-DSA (refused)"));
            } else {
                assert_eq!(to_hex(&signed.unwrap()), to_hex(&expected));
                verifier
                    .verify_prehashed(prehash, &digest, &context, &expected)
                    .unwrap();
                tally.ran(format!("{label} {mode}: exact signature, and it verifies"));
            }
        }
        ("internal", "none", true) => {
            let mu: [u8; 64] = bytes(case, "mu").try_into().unwrap();
            let signed = key.sign_mu_with_rng(&mut Fixed::new(&rnd), &mu);
            if AWS_LC {
                assert_refused(signed);
                assert_refused(verifier.verify_mu(&mu, &expected));
                tally.not_runnable(format!("{label} {mode}: external μ (refused)"));
            } else {
                assert_eq!(to_hex(&signed.unwrap()), to_hex(&expected));
                verifier.verify_mu(&mu, &expected).unwrap();
                tally.ran(format!("{label} {mode}: exact signature, and it verifies"));
            }
        }
        ("internal", "none", false) => {
            // ML-DSA.Sign_internal on a caller-formatted M′: no public API
            // of this crate exposes it, under either backend.
            tally.not_runnable(format!(
                "{label} {mode}: Sign_internal(M′) (not in this crate's API)"
            ));
        }
        other => panic!("unexpected group shape {other:?}"),
    }
}

fn run_signature_generation(file: &str) -> Tally {
    let set = load(file);
    let mut tally = Tally::default();
    for group in set["testGroups"].as_array().unwrap() {
        assert_eq!(text(group, "testType"), "AFT");
        for case in group["tests"].as_array().unwrap() {
            siggen_case(group, case, &mut tally);
        }
    }
    tally
}

/// sigGen, revision FIPS204: 360 cases (expanded keys).
#[test]
fn ml_dsa_signature_generation() {
    let tally = run_signature_generation("acvp/ML-DSA-sigGen-FIPS204/internalProjection.json");
    tally.print("ML-DSA sigGen (FIPS204)");
    // Per parameter set: 30 external pure (15 deterministic, 15 hedged),
    // 30 external pre-hash, 30 internal μ, 30 internal M′. Native: all but
    // M′ (no such API) and the pre-hashes weaker than λ. AWS-LC: none, since
    // every case needs the caller's rnd (or determinism), a context, a
    // pre-hash or μ; the vector's signature is verified where the context
    // is empty (the "also checked" lines).
    let expected = if AWS_LC { (0, 360) } else { (221, 139) };
    assert_eq!(tally.totals(), expected);
}

/// sigGen, revision FIPS204-tr1: 720 cases (seed and expanded keys).
#[test]
fn ml_dsa_signature_generation_tr1() {
    let tally = run_signature_generation("acvp/ML-DSA-sigGen-FIPS204-tr1/internalProjection.json");
    tally.print("ML-DSA sigGen (FIPS204-tr1)");
    let expected = if AWS_LC { (0, 720) } else { (445, 275) };
    assert_eq!(tally.totals(), expected);
}

/// sigVer, revision FIPS204: 180 cases, valid and invalid.
#[test]
fn ml_dsa_signature_verification() {
    let set = load("acvp/ML-DSA-sigVer-FIPS204/internalProjection.json");
    let mut tally = Tally::default();
    for group in set["testGroups"].as_array().unwrap() {
        let algorithm = signature_algorithm(text(group, "parameterSet"));
        let interface = text(group, "signatureInterface");
        let pre_hash = text(group, "preHash");
        let external_mu = group["externalMu"].as_bool().unwrap();
        let label = format!("{algorithm} sigVer {interface}/{pre_hash}");
        for case in group["tests"].as_array().unwrap() {
            let passed = case["testPassed"].as_bool().unwrap();
            let verdict = if passed { "valid" } else { "invalid" };
            let key = VerifyingKey::from_bytes(algorithm, &bytes(case, "pk")).unwrap();
            let signature = bytes(case, "signature");
            let context = case["context"].as_str().map(hex).unwrap_or_default();
            let check = |result: Result<(), Error>| {
                assert_eq!(result.is_ok(), passed, "{label} tcId {}", case["tcId"]);
                if let Err(error) = result {
                    assert_eq!(error, Error::InvalidSignature);
                }
            };
            match (interface, pre_hash, external_mu) {
                ("external", "pure", false) => {
                    let message = bytes(case, "message");
                    let result = key.verify(&message, &context, &signature);
                    if AWS_LC && !context.is_empty() {
                        assert_refused(result);
                        tally.not_runnable(format!(
                            "{label} {verdict}: non-empty context (refused)"
                        ));
                    } else {
                        check(result);
                        tally.ran(format!("{label} {verdict}"));
                    }
                }
                ("external", "preHash", false) => {
                    let prehash = prehash_from_acvp(text(case, "hashAlg"));
                    let digest = prehash_digest(prehash, &bytes(case, "message"));
                    let result = key.verify_prehashed(prehash, &digest, &context, &signature);
                    if !prehash.is_adequate_for(algorithm.lambda()) {
                        assert!(matches!(result, Err(Error::WeakPreHash { .. })));
                        tally.not_runnable(format!(
                            "{label} {verdict}: pre-hash weaker than λ (refused by this crate)"
                        ));
                    } else if AWS_LC {
                        assert_refused(result);
                        tally.not_runnable(format!("{label} {verdict}: HashML-DSA (refused)"));
                    } else {
                        check(result);
                        tally.ran(format!("{label} {verdict}"));
                    }
                }
                ("internal", "none", true) => {
                    let mu: [u8; 64] = bytes(case, "mu").try_into().unwrap();
                    let result = key.verify_mu(&mu, &signature);
                    if AWS_LC {
                        assert_refused(result);
                        tally.not_runnable(format!("{label} {verdict}: external μ (refused)"));
                    } else {
                        check(result);
                        tally.ran(format!("{label} {verdict}"));
                    }
                }
                ("internal", "none", false) => {
                    tally.not_runnable(format!(
                        "{label} {verdict}: Verify_internal(M′) (not in this crate's API)"
                    ));
                }
                other => panic!("unexpected group shape {other:?}"),
            }
        }
    }
    tally.print("ML-DSA sigVer (FIPS204)");
    let expected = if AWS_LC { (4, 176) } else { (110, 70) };
    assert_eq!(tally.totals(), expected);
}

// ---- ML-KEM -----------------------------------------------------------------

/// keyGen (75 cases): `d‖z` gives the vector's encapsulation key and
/// expanded decapsulation key (through the `both` PKCS#8 check). Under
/// `aws-lc` keys from seeds are refused; the vector's expanded key imports
/// (validated) to the vector's encapsulation key.
#[test]
fn ml_kem_key_generation() {
    let set = load("acvp/ML-KEM-keyGen-FIPS203/internalProjection.json");
    let mut tally = Tally::default();
    let mut cases = 0;
    for group in set["testGroups"].as_array().unwrap() {
        let algorithm = kem_algorithm(text(group, "parameterSet"));
        let oid_last = match algorithm {
            KemAlgorithm::MlKem512 => 1,
            KemAlgorithm::MlKem768 => 2,
            _ => 3,
        };
        for case in group["tests"].as_array().unwrap() {
            cases += 1;
            let seed = [bytes(case, "d"), bytes(case, "z")].concat();
            let (ek, dk) = (bytes(case, "ek"), bytes(case, "dk"));
            let from_seed = DecapsulationKey::from_seed(algorithm, &seed);
            let both =
                DecapsulationKey::from_pkcs8_der(algorithm, &pkcs8_both(oid_last, 4, &seed, &dk));
            if AWS_LC {
                assert_refused(from_seed);
                assert_refused(both);
                tally.not_runnable(format!(
                    "{algorithm} keyGen: d‖z -> ek, dk (ML-KEM seeds refused)"
                ));
            } else {
                assert_eq!(from_seed.unwrap().encapsulation_key().to_bytes(), ek);
                assert_eq!(both.unwrap().encapsulation_key().to_bytes(), ek);
                tally.ran(format!("{algorithm} keyGen: d‖z -> ek, dk byte for byte"));
            }
            let imported = DecapsulationKey::from_expanded_bytes(algorithm, &dk).unwrap();
            assert_eq!(imported.encapsulation_key().to_bytes(), ek);
            tally.ran(format!("{algorithm} keyGen: expanded dk imports to ek"));
        }
    }
    tally.print("ML-KEM keyGen (FIPS203)");
    assert_eq!(cases, 75);
    let expected = if AWS_LC { (75, 75) } else { (150, 0) };
    assert_eq!(tally.totals(), expected);
}

/// `tcId` -> the outcome of importing the case's expanded key, for the
/// "m' mismatch" cases of `FIPS203-tr1`.
type MismatchOutcomes = BTreeMap<u64, Result<(), Error>>;

fn run_encapsulation_decapsulation(
    file: &str,
    tally: &mut Tally,
    mismatches: &mut MismatchOutcomes,
) {
    let set = load(file);
    for group in set["testGroups"].as_array().unwrap() {
        let algorithm = kem_algorithm(text(group, "parameterSet"));
        let function = text(group, "function");
        let format = group["keyFormat"].as_str().unwrap_or("expanded");
        for case in group["tests"].as_array().unwrap() {
            let id = format!("{algorithm} {function} tcId {}", case["tcId"]);
            match function {
                "encapsulation" => {
                    let key = EncapsulationKey::from_bytes(algorithm, &bytes(case, "ek")).unwrap();
                    let result = key.encapsulate_with_rng(&mut Fixed::new(&bytes(case, "m")));
                    if AWS_LC {
                        assert_refused(result);
                        tally.not_runnable(format!(
                            "{algorithm} encapsulation AFT: exact (ek, m) -> (c, K) (caller's m \
                             refused)"
                        ));
                    } else {
                        let (c, k) = result.unwrap();
                        assert_eq!(c, bytes(case, "c"), "{id}");
                        assert_eq!(k.as_bytes(), &bytes(case, "k")[..], "{id}");
                        tally.ran(format!("{algorithm} encapsulation AFT: exact (c, K)"));
                    }
                    // The vector's ciphertext decapsulates to K under the
                    // vector's expanded key.
                    let dk = DecapsulationKey::from_expanded_bytes(algorithm, &bytes(case, "dk"))
                        .unwrap();
                    let k = dk.decapsulate(&bytes(case, "c")).unwrap();
                    assert_eq!(k.as_bytes(), &bytes(case, "k")[..], "{id}");
                    tally.also(format!(
                        "{algorithm} encapsulation AFT: the vector's c decapsulates to K"
                    ));
                }
                "decapsulation" => {
                    let reason = case["reason"].as_str().unwrap_or("?");
                    let key = match format {
                        "seed" => {
                            let seed = [bytes(case, "d"), bytes(case, "z")].concat();
                            let key = DecapsulationKey::from_seed(algorithm, &seed);
                            if AWS_LC {
                                assert_refused(key);
                                tally.not_runnable(format!(
                                    "{algorithm} decapsulation VAL, seed key (refused)"
                                ));
                                continue;
                            }
                            key.unwrap()
                        }
                        _ => {
                            let dk = bytes(case, "dk");
                            let key = DecapsulationKey::from_expanded_bytes(algorithm, &dk);
                            // A dk malformed on purpose (its error vector e
                            // was sampled with a much larger η): the
                            // import's relation check refuses it under
                            // either backend, from the bytes alone, before
                            // any randomness is drawn (a failing random
                            // source changes nothing); the case's
                            // decapsulation cannot run. The primitive's
                            // unit tests run Algorithm 18 with these keys.
                            if reason.starts_with("m' mismatch") {
                                let with_failing = DecapsulationKey::from_expanded_bytes_with_rng(
                                    algorithm,
                                    &dk,
                                    &mut Failing,
                                );
                                assert_eq!(
                                    with_failing.map(|_| ()),
                                    Err(Error::InvalidPrivateKey),
                                    "{id}"
                                );
                                let tc_id = case["tcId"].as_u64().expect("tcId");
                                mismatches.insert(tc_id, key.map(|_| ()));
                                tally.not_runnable(format!(
                                    "{algorithm} decapsulation VAL, expanded key: m' mismatch \
                                     (the import refuses the malformed dk)"
                                ));
                                continue;
                            }
                            key.unwrap_or_else(|error| panic!("{id}: {error:?}"))
                        }
                    };
                    // K is the expected output in every case: for a
                    // modified ciphertext, the implicit-rejection secret.
                    let k = key.decapsulate(&bytes(case, "c")).unwrap();
                    assert_eq!(k.as_bytes(), &bytes(case, "k")[..], "{id} ({reason})");
                    tally.ran(format!(
                        "{algorithm} decapsulation VAL, {format} key: {reason}"
                    ));
                }
                "encapsulationKeyCheck" => {
                    let passed = case["testPassed"].as_bool().unwrap();
                    let result = EncapsulationKey::from_bytes(algorithm, &bytes(case, "ek"));
                    match result {
                        Ok(_) => assert!(passed, "{id}"),
                        Err(error) => {
                            assert!(!passed, "{id}");
                            assert!(
                                matches!(
                                    error,
                                    Error::InvalidEncapsulationKey | Error::InvalidLength { .. }
                                ),
                                "{id}: {error:?}"
                            );
                        }
                    }
                    tally.ran(format!("{algorithm} encapsulation-key check VAL"));
                }
                "decapsulationKeyCheck" => {
                    let passed = case["testPassed"].as_bool().unwrap();
                    let result =
                        DecapsulationKey::from_expanded_bytes(algorithm, &bytes(case, "dk"));
                    match result {
                        Ok(_) => assert!(passed, "{id}"),
                        Err(error) => {
                            assert!(!passed, "{id}");
                            assert!(
                                matches!(
                                    error,
                                    Error::InvalidPrivateKey | Error::InvalidLength { .. }
                                ),
                                "{id}: {error:?}"
                            );
                        }
                    }
                    tally.ran(format!("{algorithm} decapsulation-key check VAL"));
                }
                other => panic!("unknown function {other}"),
            }
        }
    }
}

/// encapDecap, revision FIPS203: 255 cases.
#[test]
fn ml_kem_encapsulation_and_decapsulation() {
    let mut tally = Tally::default();
    let mut mismatches = MismatchOutcomes::new();
    run_encapsulation_decapsulation(
        "acvp/ML-KEM-encapDecap-FIPS203/internalProjection.json",
        &mut tally,
        &mut mismatches,
    );
    tally.print("ML-KEM encapDecap (FIPS203)");
    let expected = if AWS_LC { (90, 75) } else { (165, 0) };
    assert_eq!(tally.totals(), expected);
    assert!(mismatches.is_empty());
}

/// The "m' mismatch" cases of `FIPS203-tr1` by `tcId` (12 per parameter
/// set: ML-KEM-512, ML-KEM-768, ML-KEM-1024 in turn). How the server made
/// each key wrong, and the size of its error vector, is pinned per case in
/// `crates/mlkem/tests/acvp.rs`.
const MISMATCH_TC_IDS: [u64; 36] = [
    16, 20, 22, 23, 24, 28, 29, 30, 35, 37, 39, 41, // ML-KEM-512
    60, 62, 65, 69, 70, 71, 74, 75, 79, 82, 83, 84, // ML-KEM-768
    100, 101, 102, 103, 105, 106, 107, 109, 110, 112, 115, 121, // ML-KEM-1024
];

/// encapDecap, revision FIPS203-tr1: 261 cases, decapsulation keys given as
/// seeds and as expanded keys. Each of the 36 cases with a deliberately
/// malformed expanded dk ("m' mismatch") has the same outcome under either
/// backend, every run: the import refuses the key with
/// `InvalidPrivateKey` (its relation check; before it, a single randomized
/// pairwise-consistency trial let 6 to 12 of them through per run).
#[test]
fn ml_kem_encapsulation_and_decapsulation_tr1() {
    let mut tally = Tally::default();
    let mut mismatches = MismatchOutcomes::new();
    run_encapsulation_decapsulation(
        "acvp/ML-KEM-encapDecap-FIPS203-tr1/internalProjection.json",
        &mut tally,
        &mut mismatches,
    );
    tally.print("ML-KEM encapDecap (FIPS203-tr1)");
    let expected = if AWS_LC { (105, 156) } else { (225, 36) };
    assert_eq!(tally.totals(), expected);
    let refused: MismatchOutcomes = MISMATCH_TC_IDS
        .iter()
        .map(|&id| (id, Err(Error::InvalidPrivateKey)))
        .collect();
    assert_eq!(mismatches, refused);
}
