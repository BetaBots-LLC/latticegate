//! NIST ACVP sample vectors for ML-DSA (FIPS 204): key generation,
//! signature generation and signature verification.
//!
//! Vector files are vendored under `vectors/acvp/` at the workspace root
//! (ACVP-Server `gen-val/json-files/`, see `vectors/README.md` for the pinned
//! commit); each test reads `internalProjection.json`, which carries inputs
//! and expected outputs together. Every test asserts the exact number of
//! cases it ran, overall and per category, so that a format change upstream
//! cannot silently turn a test into a no-op.

#![allow(missing_docs, clippy::print_stdout)]

mod common;

use std::collections::BTreeMap;

use common::{
    FixedRandom, MlDsa44, MlDsa65, MlDsa87, Scheme, array, load_json, prehash_digest,
    prehash_from_acvp, unhex,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct VectorSet<G> {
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

#[derive(Deserialize)]
struct SigGenGroup {
    #[serde(rename = "tgId")]
    tg_id: u64,
    #[serde(rename = "parameterSet")]
    parameter_set: String,
    #[serde(rename = "testType")]
    test_type: String,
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
struct SigGenCase {
    #[serde(rename = "tcId")]
    tc_id: u64,
    pk: String,
    sk: String,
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
    let sk = unhex(&case.sk);
    let pk = unhex(&case.pk);
    let expected = unhex(&case.signature);
    assert_eq!(expected.len(), S::SIG_LEN, "{id}");
    assert_eq!(
        S::import_expanded(&sk).as_deref(),
        Ok(&pk[..]),
        "{id}: sk/pk pair"
    );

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
            let signature = S::sign(&sk, &mut rng, &message, &context).expect("sign");
            assert!(rng.fully_consumed(), "{id}: exactly 32 bytes of rnd drawn");
            if group.deterministic {
                assert_eq!(
                    S::sign_deterministic(&sk, &message, &context).expect("sign"),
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
            let mut rng = FixedRandom::new(&rnd);
            let signature =
                S::sign_prehashed(&sk, &mut rng, prehash, &digest, &context).expect("sign");
            assert!(rng.fully_consumed(), "{id}");
            assert_eq!(
                S::verify_prehashed(&pk, prehash, &digest, &context, &signature),
                Ok(()),
                "{id}"
            );
            signature
        }
        ("internal", "none", false) => {
            assert_eq!(case.hash_alg, "none");
            let m_prime = unhex(case.message.as_deref().expect("message"));
            let signature = S::sign_internal(&sk, &m_prime, &rnd);
            assert_eq!(
                S::verify_internal(&pk, &m_prime, &signature),
                Ok(()),
                "{id}"
            );
            signature
        }
        ("internal", "none", true) => {
            let mu: [u8; 64] = array(&unhex(case.mu.as_deref().expect("mu")));
            let signature = S::sign_mu_internal(&sk, &mu, &rnd);
            // The public external-μ entry point with the same rnd agrees.
            let mut rng = FixedRandom::new(&rnd);
            assert_eq!(
                S::sign_mu(&sk, &mut rng, &mu).expect("sign"),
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

/// All 24 groups (360 cases): deterministic and hedged; external pure,
/// external pre-hash with every hash function, internal with a message, and
/// internal with external μ; for each parameter set.
#[test]
fn signature_generation() {
    let set: VectorSet<SigGenGroup> =
        load_json("acvp/ML-DSA-sigGen-FIPS204/internalProjection.json");
    assert_eq!(
        (
            set.algorithm.as_str(),
            set.mode.as_str(),
            set.revision.as_str()
        ),
        ("ML-DSA", "sigGen", "FIPS204")
    );
    let mut per_category: BTreeMap<String, usize> = BTreeMap::new();
    let mut per_hash: BTreeMap<String, usize> = BTreeMap::new();
    for group in &set.test_groups {
        assert_eq!(group.test_type, "AFT");
        assert_eq!(group.corner_case, "none");
        let category = format!(
            "{} {} {} {} {}",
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
    println!("sigGen: {per_category:#?}\n{per_hash:?}");
    assert_eq!(per_category.len(), 24);
    for (category, count) in &per_category {
        assert_eq!(*count, 15, "{category}");
    }
    assert_eq!(per_category.values().sum::<usize>(), 360);
    // Every pre-hash function of the standard and ACVP was exercised.
    let expected_hashes: BTreeMap<String, usize> = [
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
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v))
    .collect();
    assert_eq!(per_hash, expected_hashes);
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
            S::verify_prehashed(&pk, prehash, &digest, &context, &signature)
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
        assert_eq!(result, Err(latticegate_mldsa::Error::Verification), "{id}");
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
