//! NIST ACVP sample vectors for ML-DSA (FIPS 204): key generation,
//! signature generation and signature verification.
//!
//! Vector files are vendored under `vectors/acvp/` at the workspace root
//! (ACVP-Server `gen-val/json-files/`, see `vectors/README.md` for the pinned
//! commit); each test reads `internalProjection.json`, which carries inputs
//! and expected outputs together. Every test asserts the exact number of
//! cases it ran, overall and per category, so that a format change upstream
//! cannot silently turn a test into a no-op. Signature generation runs both
//! test revisions: `FIPS204` (expanded private keys) and `FIPS204-tr1`
//! (private keys given as the seed or in the expanded format).

#![allow(missing_docs, clippy::print_stdout)]

mod common;

use std::collections::BTreeMap;

use common::{
    FixedRandom, MlDsa44, MlDsa65, MlDsa87, PrivateKey, Scheme, array, load_json, prehash_digest,
    prehash_from_acvp, unhex,
};
use latticegate_mldsa::Error;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VectorSet<G> {
    #[serde(rename = "vsId")]
    vs_id: u64,
    #[serde(rename = "isSample")]
    is_sample: bool,
    algorithm: String,
    mode: String,
    revision: String,
    #[serde(rename = "testGroups")]
    test_groups: Vec<G>,
}

#[derive(Deserialize)]
struct KeyGenGroup {
    #[serde(rename = "parameterSet")]
    parameter_set: String,
    #[serde(rename = "testType")]
    test_type: String,
    tests: Vec<KeyGenCase>,
}

#[derive(Deserialize)]
struct KeyGenCase {
    #[serde(rename = "tcId")]
    tc_id: u64,
    seed: String,
    pk: String,
    sk: String,
}

/// A sigGen test group of either revision; an unknown field fails the parse.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SigGenGroup {
    #[serde(rename = "tgId")]
    tg_id: u64,
    #[serde(rename = "parameterSet")]
    parameter_set: String,
    #[serde(rename = "testType")]
    test_type: String,
    /// `FIPS204-tr1` only: the format in which the case gives the private key
    /// to the implementation, "seed" or "expanded".
    #[serde(rename = "keyFormat", default)]
    key_format: Option<String>,
    deterministic: bool,
    #[serde(rename = "signatureInterface")]
    signature_interface: String,
    #[serde(rename = "preHash")]
    pre_hash: String,
    #[serde(rename = "externalMu")]
    external_mu: bool,
    #[serde(rename = "cornerCase")]
    corner_case: String,
    tests: Vec<SigGenCase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SigGenCase {
    #[serde(rename = "tcId")]
    tc_id: u64,
    deferred: bool,
    pk: String,
    sk: String,
    /// `FIPS204-tr1` only: the key-generation seed of `pk` and `sk`, present
    /// in both key formats.
    #[serde(default)]
    seed: Option<String>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    mu: Option<String>,
    #[serde(default)]
    context: Option<String>,
    #[serde(default)]
    rnd: Option<String>,
    #[serde(rename = "hashAlg")]
    hash_alg: String,
    signature: String,
}

#[derive(Deserialize)]
struct SigVerGroup {
    #[serde(rename = "tgId")]
    tg_id: u64,
    #[serde(rename = "parameterSet")]
    parameter_set: String,
    #[serde(rename = "testType")]
    test_type: String,
    #[serde(rename = "signatureInterface")]
    signature_interface: String,
    #[serde(rename = "preHash")]
    pre_hash: String,
    #[serde(rename = "externalMu")]
    external_mu: bool,
    tests: Vec<SigVerCase>,
}

#[derive(Deserialize)]
struct SigVerCase {
    #[serde(rename = "tcId")]
    tc_id: u64,
    #[serde(rename = "testPassed")]
    test_passed: bool,
    pk: String,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    mu: Option<String>,
    #[serde(default)]
    context: Option<String>,
    #[serde(rename = "hashAlg")]
    hash_alg: String,
    signature: String,
    reason: String,
}

fn keygen_case<S: Scheme>(case: &KeyGenCase) {
    let seed: [u8; 32] = array(&unhex(&case.seed));
    let (pk, sk) = S::keygen(&seed);
    assert_eq!(
        pk,
        unhex(&case.pk),
        "{} keyGen tcId {} pk",
        S::NAME,
        case.tc_id
    );
    assert_eq!(
        sk,
        unhex(&case.sk),
        "{} keyGen tcId {} sk",
        S::NAME,
        case.tc_id
    );
    // The expanded encoding imports back to the same public key.
    assert_eq!(S::import_expanded(&sk).as_deref(), Ok(&pk[..]));
}

#[test]
fn key_generation() {
    let set: VectorSet<KeyGenGroup> =
        load_json("acvp/ML-DSA-keyGen-FIPS204/internalProjection.json");
    assert_eq!(
        (
            set.algorithm.as_str(),
            set.mode.as_str(),
            set.revision.as_str()
        ),
        ("ML-DSA", "keyGen", "FIPS204")
    );
    let mut per_set: BTreeMap<String, usize> = BTreeMap::new();
    for group in &set.test_groups {
        assert_eq!(group.test_type, "AFT");
        for case in &group.tests {
            match group.parameter_set.as_str() {
                "ML-DSA-44" => keygen_case::<MlDsa44>(case),
                "ML-DSA-65" => keygen_case::<MlDsa65>(case),
                "ML-DSA-87" => keygen_case::<MlDsa87>(case),
                other => panic!("unknown parameter set {other}"),
            }
            *per_set.entry(group.parameter_set.clone()).or_default() += 1;
        }
    }
    println!("keyGen: {per_set:?}");
    let expected: BTreeMap<String, usize> =
        [("ML-DSA-44", 25), ("ML-DSA-65", 25), ("ML-DSA-87", 25)]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect();
    assert_eq!(per_set, expected);
    assert_eq!(per_set.values().sum::<usize>(), 75);
}

fn siggen_case<S: Scheme>(group: &SigGenGroup, case: &SigGenCase) {
    let id = format!(
        "{} sigGen tgId {} tcId {}",
        S::NAME,
        group.tg_id,
        case.tc_id
    );
    assert!(!case.deferred, "{id}: no expected result in the file");
    let sk = unhex(&case.sk);
    let pk = unhex(&case.pk);
    let expected = unhex(&case.signature);
    assert_eq!(expected.len(), S::SIG_LEN, "{id}");
    assert_eq!(
        S::import_expanded(&sk).as_deref(),
        Ok(&pk[..]),
        "{id}: sk/pk pair"
    );
    let seed: Option<[u8; 32]> = case.seed.as_deref().map(|seed| array(&unhex(seed)));
    if let Some(seed) = &seed {
        // KeyGen_internal(seed) = (pk, sk) (FIPS 204, Algorithm 6).
        assert_eq!(S::keygen(seed), (pk.clone(), sk.clone()), "{id}: seed");
    }
    // The private key in the format the group gives it to the
    // implementation: always expanded in `FIPS204`; as `keyFormat` says in
    // `FIPS204-tr1`, whose cases carry the seed and `sk` alike.
    let key = match (group.key_format.as_deref(), &seed) {
        (None, None) | (Some("expanded"), Some(_)) => PrivateKey::Expanded(&sk),
        (Some("seed"), Some(seed)) => PrivateKey::Seed(seed),
        other => panic!("{id}: unexpected key format {other:?}"),
    };

    // rnd: the supplied value (hedged) or {0}^32 (deterministic, FIPS 204,
    // Algorithm 2, line 5).
    let rnd: [u8; 32] = match (&case.rnd, group.deterministic) {
        (Some(rnd), false) => array(&unhex(rnd)),
        (None, true) => [0; 32],
        _ => panic!("{id}: rnd present iff the group is hedged"),
    };
    let context = case.context.as_deref().map(unhex).unwrap_or_default();

    let signature = match (
        group.signature_interface.as_str(),
        group.pre_hash.as_str(),
        group.external_mu,
    ) {
        ("external", "pure", false) => {
            let message = unhex(case.message.as_deref().expect("message"));
            let mut rng = FixedRandom::new(&rnd);
            let signature = S::sign(key, &mut rng, &message, &context).expect("sign");
            assert!(rng.fully_consumed(), "{id}: exactly 32 bytes of rnd drawn");
            if group.deterministic {
                assert_eq!(
                    S::sign_deterministic(key, &message, &context).expect("sign"),
                    signature,
                    "{id}: hazmat deterministic path"
                );
            }
            assert_eq!(
                S::verify(&pk, &message, &context, &signature),
                Ok(()),
                "{id}"
            );
            signature
        }
        ("external", "preHash", false) => {
            let message = unhex(case.message.as_deref().expect("message"));
            let prehash = prehash_from_acvp(&case.hash_alg);
            let digest = prehash_digest(prehash, &message);
            // ACVP pairs every function with every parameter set: the
            // hazmat variant without the strength check signs them all.
            let mut rng = FixedRandom::new(&rnd);
            let signature = S::sign_prehashed_unchecked(key, &mut rng, prehash, &digest, &context)
                .expect("sign");
            assert!(rng.fully_consumed(), "{id}");
            assert_eq!(
                S::verify_prehashed_unchecked(&pk, prehash, &digest, &context, &signature),
                Ok(()),
                "{id}"
            );
            // The default API signs and verifies exactly the adequate
            // functions (FIPS 204, Section 5.4), with the same bytes, and
            // refuses the others before drawing rnd.
            let mut rng = FixedRandom::new(&rnd);
            let checked = S::sign_prehashed(key, &mut rng, prehash, &digest, &context);
            let verified = S::verify_prehashed(&pk, prehash, &digest, &context, &signature);
            if prehash.is_adequate_for(S::LAMBDA) {
                assert_eq!(checked.as_deref(), Ok(&signature[..]), "{id}");
                assert!(rng.fully_consumed(), "{id}");
                assert_eq!(verified, Ok(()), "{id}");
            } else {
                assert_eq!(checked, Err(Error::PreHashTooWeak), "{id}");
                assert!(!rng.fully_consumed(), "{id}: refused before rnd is drawn");
                assert_eq!(verified, Err(Error::PreHashTooWeak), "{id}");
            }
            signature
        }
        ("internal", "none", false) => {
            assert_eq!(case.hash_alg, "none");
            let m_prime = unhex(case.message.as_deref().expect("message"));
            let signature = S::sign_internal(key, &m_prime, &rnd);
            assert_eq!(
                S::verify_internal(&pk, &m_prime, &signature),
                Ok(()),
                "{id}"
            );
            signature
        }
        ("internal", "none", true) => {
            let mu: [u8; 64] = array(&unhex(case.mu.as_deref().expect("mu")));
            let signature = S::sign_mu_internal(key, &mu, &rnd);
            // The public external-μ entry point with the same rnd agrees.
            let mut rng = FixedRandom::new(&rnd);
            assert_eq!(
                S::sign_mu(key, &mut rng, &mu).expect("sign"),
                signature,
                "{id}"
            );
            assert_eq!(S::verify_mu(&pk, &mu, &signature), Ok(()), "{id}");
            signature
        }
        other => panic!("{id}: unexpected group shape {other:?}"),
    };
    assert_eq!(hex::encode(&signature), hex::encode(&expected), "{id}");
}

/// Runs every case of a sigGen vector set; returns the cases run per
/// category (parameter set, key format if any, and the group shape) and per
/// pre-hash function.
fn run_signature_generation(
    file: &str,
    revision: &str,
) -> (BTreeMap<String, usize>, BTreeMap<String, usize>) {
    let set: VectorSet<SigGenGroup> = load_json(file);
    assert_eq!(
        (
            set.algorithm.as_str(),
            set.mode.as_str(),
            set.revision.as_str(),
            set.is_sample
        ),
        ("ML-DSA", "sigGen", revision, false)
    );
    let mut per_category: BTreeMap<String, usize> = BTreeMap::new();
    let mut per_hash: BTreeMap<String, usize> = BTreeMap::new();
    for group in &set.test_groups {
        assert_eq!(group.test_type, "AFT");
        assert_eq!(group.corner_case, "none");
        // `keyFormat` exists in the tr1 revision only, on every group.
        assert_eq!(
            group.key_format.is_some(),
            revision == "FIPS204-tr1",
            "tgId {}",
            group.tg_id
        );
        let key_format = group
            .key_format
            .as_deref()
            .map(|format| format!(" {format}"))
            .unwrap_or_default();
        let category = format!(
            "{}{key_format} {} {} {} {}",
            group.parameter_set,
            if group.deterministic {
                "deterministic"
            } else {
                "hedged"
            },
            group.signature_interface,
            group.pre_hash,
            if group.external_mu {
                "externalMu"
            } else {
                "message"
            }
        );
        for case in &group.tests {
            match group.parameter_set.as_str() {
                "ML-DSA-44" => siggen_case::<MlDsa44>(group, case),
                "ML-DSA-65" => siggen_case::<MlDsa65>(group, case),
                "ML-DSA-87" => siggen_case::<MlDsa87>(group, case),
                other => panic!("unknown parameter set {other}"),
            }
            *per_category.entry(category.clone()).or_default() += 1;
            *per_hash.entry(case.hash_alg.clone()).or_default() += 1;
        }
    }
    println!(
        "sigGen {revision} (vsId {}): {per_category:#?}\n{per_hash:?}",
        set.vs_id
    );
    (per_category, per_hash)
}

fn counts(entries: &[(&str, usize)]) -> BTreeMap<String, usize> {
    entries
        .iter()
        .map(|(name, count)| ((*name).to_owned(), *count))
        .collect()
}

/// All 24 groups (360 cases): deterministic and hedged; external pure,
/// external pre-hash with every hash function, internal with a message, and
/// internal with external μ; for each parameter set.
#[test]
fn signature_generation() {
    let (per_category, per_hash) = run_signature_generation(
        "acvp/ML-DSA-sigGen-FIPS204/internalProjection.json",
        "FIPS204",
    );
    assert_eq!(per_category.len(), 24);
    for (category, count) in &per_category {
        assert_eq!(*count, 15, "{category}");
    }
    assert_eq!(per_category.values().sum::<usize>(), 360);
    // Every pre-hash function of the standard and ACVP was exercised.
    assert_eq!(
        per_hash,
        counts(&[
            ("none", 270),
            ("SHA2-224", 7),
            ("SHA2-256", 9),
            ("SHA2-384", 8),
            ("SHA2-512", 6),
            ("SHA2-512/224", 8),
            ("SHA2-512/256", 7),
            ("SHA3-224", 7),
            ("SHA3-256", 7),
            ("SHA3-384", 7),
            ("SHA3-512", 10),
            ("SHAKE-128", 8),
            ("SHAKE-256", 6),
        ])
    );
}

/// The `FIPS204-tr1` revision: the 24 group shapes of `FIPS204`, each once
/// with the private key given as the 32-byte seed (`keyFormat: "seed"`, the
/// only private-key format this crate stores, ADR 0004) and once in the
/// expanded format: 48 groups, 720 cases.
#[test]
fn signature_generation_tr1_seed_and_expanded_keys() {
    let (per_category, per_hash) = run_signature_generation(
        "acvp/ML-DSA-sigGen-FIPS204-tr1/internalProjection.json",
        "FIPS204-tr1",
    );
    assert_eq!(per_category.len(), 48);
    for (category, count) in &per_category {
        assert_eq!(*count, 15, "{category}");
    }
    assert_eq!(per_category.values().sum::<usize>(), 720);
    // 240 cases per parameter set, half of them per key format.
    let mut per_set_and_format: BTreeMap<String, usize> = BTreeMap::new();
    for (category, count) in &per_category {
        let set_and_format = category
            .splitn(3, ' ')
            .take(2)
            .collect::<Vec<_>>()
            .join(" ");
        *per_set_and_format.entry(set_and_format).or_default() += count;
    }
    assert_eq!(
        per_set_and_format,
        counts(&[
            ("ML-DSA-44 expanded", 120),
            ("ML-DSA-44 seed", 120),
            ("ML-DSA-65 expanded", 120),
            ("ML-DSA-65 seed", 120),
            ("ML-DSA-87 expanded", 120),
            ("ML-DSA-87 seed", 120),
        ])
    );
    assert_eq!(
        per_hash,
        counts(&[
            ("none", 540),
            ("SHA2-224", 16),
            ("SHA2-256", 18),
            ("SHA2-384", 16),
            ("SHA2-512", 16),
            ("SHA2-512/224", 13),
            ("SHA2-512/256", 14),
            ("SHA3-224", 14),
            ("SHA3-256", 13),
            ("SHA3-384", 16),
            ("SHA3-512", 15),
            ("SHAKE-128", 14),
            ("SHAKE-256", 15),
        ])
    );
}

fn sigver_case<S: Scheme>(group: &SigVerGroup, case: &SigVerCase) -> bool {
    let id = format!(
        "{} sigVer tgId {} tcId {} ({})",
        S::NAME,
        group.tg_id,
        case.tc_id,
        case.reason
    );
    let pk = unhex(&case.pk);
    let signature = unhex(&case.signature);
    let context = case.context.as_deref().map(unhex).unwrap_or_default();
    let result = match (
        group.signature_interface.as_str(),
        group.pre_hash.as_str(),
        group.external_mu,
    ) {
        ("external", "pure", false) => {
            let message = unhex(case.message.as_deref().expect("message"));
            S::verify(&pk, &message, &context, &signature)
        }
        ("external", "preHash", false) => {
            let message = unhex(case.message.as_deref().expect("message"));
            let prehash = prehash_from_acvp(&case.hash_alg);
            let digest = prehash_digest(prehash, &message);
            let result = S::verify_prehashed_unchecked(&pk, prehash, &digest, &context, &signature);
            // The default API gives the same verdict for an adequate
            // function and refuses the others (FIPS 204, Section 5.4).
            let checked = S::verify_prehashed(&pk, prehash, &digest, &context, &signature);
            if prehash.is_adequate_for(S::LAMBDA) {
                assert_eq!(checked, result, "{id}");
            } else {
                assert_eq!(checked, Err(Error::PreHashTooWeak), "{id}");
            }
            result
        }
        ("internal", "none", false) => {
            let m_prime = unhex(case.message.as_deref().expect("message"));
            S::verify_internal(&pk, &m_prime, &signature)
        }
        ("internal", "none", true) => {
            let mu: [u8; 64] = array(&unhex(case.mu.as_deref().expect("mu")));
            S::verify_mu(&pk, &mu, &signature)
        }
        other => panic!("{id}: unexpected group shape {other:?}"),
    };
    assert_eq!(result.is_ok(), case.test_passed, "{id}: {result:?}");
    if !case.test_passed {
        assert_eq!(result, Err(Error::Verification), "{id}");
    }
    case.test_passed
}

/// All 12 groups (180 cases), honouring `testPassed`.
#[test]
fn signature_verification() {
    let set: VectorSet<SigVerGroup> =
        load_json("acvp/ML-DSA-sigVer-FIPS204/internalProjection.json");
    assert_eq!(
        (
            set.algorithm.as_str(),
            set.mode.as_str(),
            set.revision.as_str()
        ),
        ("ML-DSA", "sigVer", "FIPS204")
    );
    let mut per_category: BTreeMap<String, usize> = BTreeMap::new();
    let mut per_outcome: BTreeMap<String, usize> = BTreeMap::new();
    for group in &set.test_groups {
        assert_eq!(group.test_type, "AFT");
        let category = format!(
            "{} {} {} {}",
            group.parameter_set,
            group.signature_interface,
            group.pre_hash,
            if group.external_mu {
                "externalMu"
            } else {
                "message"
            }
        );
        for case in &group.tests {
            let passed = match group.parameter_set.as_str() {
                "ML-DSA-44" => sigver_case::<MlDsa44>(group, case),
                "ML-DSA-65" => sigver_case::<MlDsa65>(group, case),
                "ML-DSA-87" => sigver_case::<MlDsa87>(group, case),
                other => panic!("unknown parameter set {other}"),
            };
            *per_category.entry(category.clone()).or_default() += 1;
            let outcome = format!(
                "{} {}",
                group.parameter_set,
                if passed { "valid" } else { "invalid" }
            );
            *per_outcome.entry(outcome).or_default() += 1;
            *per_outcome.entry(case.reason.clone()).or_default() += 1;
        }
    }
    println!("sigVer: {per_category:#?}\n{per_outcome:#?}");
    assert_eq!(per_category.len(), 12);
    for (category, count) in &per_category {
        assert_eq!(*count, 15, "{category}");
    }
    let expected: BTreeMap<String, usize> = [
        ("ML-DSA-44 valid", 12),
        ("ML-DSA-44 invalid", 48),
        ("ML-DSA-65 valid", 12),
        ("ML-DSA-65 invalid", 48),
        ("ML-DSA-87 valid", 12),
        ("ML-DSA-87 invalid", 48),
        (
            "valid signature and message - signature should verify successfully",
            36,
        ),
        ("modified message", 36),
        ("modified signature - commitment", 36),
        ("modified signature - z", 36),
        ("modified signature - hint", 36),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v))
    .collect();
    assert_eq!(per_outcome, expected);
    assert_eq!(per_category.values().sum::<usize>(), 180);
}
