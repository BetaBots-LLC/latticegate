//! NIST ACVP sample vectors for SLH-DSA (FIPS 205): key generation,
//! signature generation and signature verification, in both test revisions
//! upstream publishes (`FIPS205` and `FIPS205-tr1`).
//!
//! Vector files are vendored under `vectors/acvp/` at the workspace root
//! (ACVP-Server `gen-val/json-files/`, see `vectors/README.md` for the pinned
//! commit); each test reads the internal projection, which carries inputs
//! and expected outputs together.
//!
//! Only the six SHAKE parameter sets of FIPS 205 are implemented and run, and
//! only their test groups are vendored: `scripts/fetch-vectors.sh` filters
//! the upstream files (and checks the filtered copy against upstream). The
//! upstream files also hold the six SLH-DSA-SHA2 sets of FIPS 205 and, in
//! the `-tr1` files, the six `-24` sets of the draft NIST SP 800-230; their
//! case counts, by name, are recorded in `vectors/README.md` and in this
//! crate's CONFORMANCE.md. Every test asserts that a vendored file holds
//! SHAKE groups only (so that a widened filter without an implementation
//! fails), and the exact number of cases run per parameter set and per kind
//! of group, so that a format change upstream cannot turn a test into a
//! no-op.
//!
//! Signing with the "s" sets takes about a second per case, so their 312
//! signature-generation cases (156 per revision) run in the `--ignored`
//! tests `signature_generation_small_signature_sets` and its `_tr1` twin,
//! which continuous integration runs, in release mode, in its long-vectors
//! job for every change to this crate or to the vectors:
//!
//! ```sh
//! cargo test -p latticegate-slhdsa --release --test acvp -- --ignored
//! ```
//!
//! Everything else (key generation and verification for all six sets,
//! signature generation for the three "f" sets) runs in every `cargo test`.

#![allow(missing_docs, clippy::print_stdout)]

mod common;

use std::collections::BTreeMap;

use common::{
    FixedRandom, Scheme, Shake128f, Shake128s, Shake192f, Shake192s, Shake256f, Shake256s,
    load_json, par_for_each, prehash_digest, prehash_from_acvp, unhex,
};
use latticegate_slhdsa::Error;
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
#[serde(deny_unknown_fields)]
struct KeyGenGroup {
    #[serde(rename = "tgId")]
    tg_id: u64,
    #[serde(rename = "testType")]
    test_type: String,
    #[serde(rename = "parameterSet")]
    parameter_set: String,
    tests: Vec<KeyGenCase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyGenCase {
    #[serde(rename = "tcId")]
    tc_id: u64,
    deferred: bool,
    #[serde(rename = "skSeed")]
    sk_seed: String,
    #[serde(rename = "skPrf")]
    sk_prf: String,
    #[serde(rename = "pkSeed")]
    pk_seed: String,
    sk: String,
    pk: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SigGenGroup {
    #[serde(rename = "tgId")]
    tg_id: u64,
    #[serde(rename = "testType")]
    test_type: String,
    #[serde(rename = "parameterSet")]
    parameter_set: String,
    deterministic: bool,
    #[serde(rename = "signatureInterface")]
    signature_interface: String,
    #[serde(rename = "preHash")]
    pre_hash: String,
    tests: Vec<SigGenCase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SigGenCase {
    #[serde(rename = "tcId")]
    tc_id: u64,
    deferred: bool,
    sk: String,
    pk: String,
    #[serde(rename = "additionalRandomness", default)]
    additional_randomness: Option<String>,
    message: String,
    #[serde(default)]
    context: Option<String>,
    #[serde(rename = "hashAlg")]
    hash_alg: String,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SigVerGroup {
    #[serde(rename = "tgId")]
    tg_id: u64,
    #[serde(rename = "testType")]
    test_type: String,
    #[serde(rename = "parameterSet")]
    parameter_set: String,
    #[serde(rename = "signatureInterface")]
    signature_interface: String,
    #[serde(rename = "preHash")]
    pre_hash: String,
    tests: Vec<SigVerCase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SigVerCase {
    #[serde(rename = "tcId")]
    tc_id: u64,
    #[serde(rename = "testPassed")]
    test_passed: bool,
    deferred: bool,
    sk: String,
    pk: String,
    #[serde(rename = "additionalRandomness")]
    additional_randomness: String,
    message: String,
    #[serde(default)]
    context: Option<String>,
    #[serde(rename = "hashAlg")]
    hash_alg: String,
    signature: String,
    reason: String,
}

/// The parameter sets this crate implements, by their ACVP names.
const IMPLEMENTED: [&str; 6] = [
    "SLH-DSA-SHAKE-128s",
    "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHAKE-192s",
    "SLH-DSA-SHAKE-192f",
    "SLH-DSA-SHAKE-256s",
    "SLH-DSA-SHAKE-256f",
];

/// Every group of a vendored file must be one of the implemented sets: the
/// filter of `scripts/fetch-vectors.sh` keeps only those. A group of any
/// other set means the filter was widened without an implementation.
fn assert_implemented(name: &str, file: &str) {
    assert!(
        IMPLEMENTED.contains(&name),
        "{file} holds a group for {name}, which this crate does not implement: \
         the vendored files must hold the six SHAKE sets only (scripts/fetch-vectors.sh)"
    );
}

fn check_header<G>(set: &VectorSet<G>, mode: &str, revision: &str) {
    assert_eq!(
        (
            set.algorithm.as_str(),
            set.mode.as_str(),
            set.revision.as_str()
        ),
        ("SLH-DSA", mode, revision)
    );
    assert!(set.is_sample, "the vendored files are the sample sets");
}

// ---------------------------------------------------------------------------
// Key generation.

fn keygen_case<S: Scheme>(case: &KeyGenCase) {
    let id = format!("{} keyGen tcId {}", S::NAME, case.tc_id);
    assert!(!case.deferred, "{id}");
    // Algorithm 18 takes SK.seed, SK.prf, PK.seed in that order.
    let mut seed = unhex(&case.sk_seed);
    seed.extend(unhex(&case.sk_prf));
    seed.extend(unhex(&case.pk_seed));
    assert_eq!(seed.len(), S::SEED_LEN, "{id}");
    let key = S::from_seed(&seed);
    assert_eq!(
        hex::encode(S::public_key(&key)),
        case.pk.to_lowercase(),
        "{id}: pk"
    );
    assert_eq!(
        hex::encode(S::private_key(&key)),
        case.sk.to_lowercase(),
        "{id}: sk"
    );
    assert_eq!(S::seed(&key), seed, "{id}: seed");
    // The private key imports (Section 3.1 key check) to the same key.
    let imported = S::import(&unhex(&case.sk)).expect("vector private key imports");
    assert_eq!(S::public_key(&imported), unhex(&case.pk), "{id}");
}

fn run_key_generation(file: &str, revision: &str) -> BTreeMap<String, usize> {
    let set: VectorSet<KeyGenGroup> = load_json(file);
    check_header(&set, "keyGen", revision);
    let mut run: BTreeMap<String, usize> = BTreeMap::new();
    let mut jobs = Vec::new();
    for group in &set.test_groups {
        assert_eq!(group.test_type, "AFT", "tgId {}", group.tg_id);
        let name = group.parameter_set.as_str();
        assert_implemented(name, file);
        for case in &group.tests {
            jobs.push((name, case));
            *run.entry(name.to_owned()).or_default() += 1;
        }
    }
    par_for_each(&jobs, |&(name, case)| match name {
        "SLH-DSA-SHAKE-128s" => keygen_case::<Shake128s>(case),
        "SLH-DSA-SHAKE-128f" => keygen_case::<Shake128f>(case),
        "SLH-DSA-SHAKE-192s" => keygen_case::<Shake192s>(case),
        "SLH-DSA-SHAKE-192f" => keygen_case::<Shake192f>(case),
        "SLH-DSA-SHAKE-256s" => keygen_case::<Shake256s>(case),
        "SLH-DSA-SHAKE-256f" => keygen_case::<Shake256f>(case),
        other => panic!("unexpected parameter set {other}"),
    });
    println!("keyGen {revision} (vsId {}): run {run:?}", set.vs_id);
    run
}

fn every_shake_set(count: usize) -> BTreeMap<String, usize> {
    IMPLEMENTED
        .iter()
        .map(|name| ((*name).to_owned(), count))
        .collect()
}

/// `FIPS205`: 10 cases for each SHAKE set, 60 in all. (Upstream also has
/// 10 for each SHA-2 set; not vendored.)
#[test]
fn key_generation() {
    let run = run_key_generation(
        "acvp/SLH-DSA-keyGen-FIPS205/internalProjection.json",
        "FIPS205",
    );
    assert_eq!(run, every_shake_set(10));
    assert_eq!(run.values().sum::<usize>(), 60);
}

/// `FIPS205-tr1`: 10 new cases for each SHAKE set, 60 in all. (Upstream also
/// has 10 for each SHA-2 set and 5 for each `-24` set; not vendored.)
#[test]
fn key_generation_tr1() {
    let run = run_key_generation(
        "acvp/SLH-DSA-keyGen-FIPS205-tr1/InternalProjection.json",
        "FIPS205-tr1",
    );
    assert_eq!(run, every_shake_set(10));
    assert_eq!(run.values().sum::<usize>(), 60);
}

// ---------------------------------------------------------------------------
// Signature generation.

/// Whether the parameter set is one of the fast ("f") sets, on which the
/// tests afford a second signature per case to cross-check entry points.
fn is_fast<S: Scheme>() -> bool {
    S::NAME.ends_with('f')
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
    assert_eq!(sk.len(), S::SK_LEN, "{id}");
    // The private key in the FIPS 205 encoding, checked as Section 3.1
    // requires; its first 3n bytes are the seed.
    let key = S::import(&sk).unwrap_or_else(|e| panic!("{id}: import: {e:?}"));
    assert_eq!(S::public_key(&key), pk, "{id}: sk/pk pair");
    assert_eq!(S::seed(&key), &sk[..S::SEED_LEN], "{id}: seed");
    let pk_seed = &pk[..S::N];

    // opt_rand: addrnd (hedged) or PK.seed (deterministic; Algorithm 19,
    // line 2).
    let addrnd = match (&case.additional_randomness, group.deterministic) {
        (Some(addrnd), false) => Some(unhex(addrnd)),
        (None, true) => None,
        _ => panic!("{id}: additionalRandomness present iff the group is hedged"),
    };
    if let Some(addrnd) = &addrnd {
        assert_eq!(addrnd.len(), S::N, "{id}");
    }
    let opt_rand = addrnd.as_deref().unwrap_or(pk_seed);
    let message = unhex(&case.message);
    let context = case.context.as_deref().map(unhex).unwrap_or_default();

    let signature = match (group.signature_interface.as_str(), group.pre_hash.as_str()) {
        ("external", "pure") => {
            assert_eq!(case.hash_alg, "none", "{id}");
            let signature = if group.deterministic {
                S::sign_deterministic(&key, &message, &context).expect("sign")
            } else {
                let mut rng = FixedRandom::new(opt_rand);
                let signature = S::sign(&key, &mut rng, &message, &context).expect("sign");
                assert!(
                    rng.fully_consumed(),
                    "{id}: exactly n bytes of addrnd drawn"
                );
                signature
            };
            if group.deterministic && is_fast::<S>() {
                // A random source that returns PK.seed gives the same
                // signature through the hedged entry point (line 2).
                let mut rng = FixedRandom::new(opt_rand);
                assert_eq!(
                    S::sign(&key, &mut rng, &message, &context).expect("sign"),
                    signature,
                    "{id}: deterministic = hedged with opt_rand = PK.seed"
                );
            }
            assert_eq!(
                S::verify(&pk, &message, &context, &signature),
                Ok(()),
                "{id}"
            );
            signature
        }
        ("external", "preHash") => {
            let prehash = prehash_from_acvp(&case.hash_alg);
            let digest = prehash_digest(prehash, &message);
            // The deterministic variant is opt_rand = PK.seed (Algorithm 19,
            // line 2), which a source returning PK.seed supplies. ACVP pairs
            // every function with every set: the hazmat variant without the
            // strength check signs them all.
            let mut rng = FixedRandom::new(opt_rand);
            let signature = S::sign_prehashed_unchecked(&key, &mut rng, prehash, &digest, &context)
                .expect("sign");
            assert!(rng.fully_consumed(), "{id}");
            assert_eq!(
                S::verify_prehashed_unchecked(&pk, prehash, &digest, &context, &signature),
                Ok(()),
                "{id}"
            );
            // The default API signs and verifies exactly the adequate
            // functions (FIPS 205, Section 10.2), and gives the same bytes
            // (signed again on the fast sets only).
            let verified = S::verify_prehashed(&pk, prehash, &digest, &context, &signature);
            if prehash.is_adequate_for(S::PREHASH_STRENGTH) {
                assert_eq!(verified, Ok(()), "{id}");
                if is_fast::<S>() {
                    let mut rng = FixedRandom::new(opt_rand);
                    let checked = S::sign_prehashed(&key, &mut rng, prehash, &digest, &context);
                    assert_eq!(checked.as_deref(), Ok(&signature[..]), "{id}");
                }
            } else {
                assert_eq!(verified, Err(Error::PreHashTooWeak), "{id}");
                let mut rng = FixedRandom::new(opt_rand);
                let checked = S::sign_prehashed(&key, &mut rng, prehash, &digest, &context);
                assert_eq!(checked, Err(Error::PreHashTooWeak), "{id}");
                assert!(
                    !rng.fully_consumed(),
                    "{id}: refused before addrnd is drawn"
                );
            }
            signature
        }
        ("internal", "none") => {
            assert_eq!(case.hash_alg, "none", "{id}");
            assert!(case.context.is_none(), "{id}");
            let signature = S::sign_internal(&key, &message, addrnd.as_deref());
            assert_eq!(
                S::verify_internal(&pk, &message, &signature),
                Ok(()),
                "{id}"
            );
            signature
        }
        other => panic!("{id}: unexpected group shape {other:?}"),
    };
    assert!(
        signature == expected,
        "{id}: signature differs from the vector (first difference at byte {:?})",
        signature.iter().zip(&expected).position(|(a, b)| a != b)
    );
}

/// Runs every case of a sigGen vector set for the parameter sets `sets`;
/// returns the cases run per category (parameter set and group shape) and
/// per pre-hash function.
fn run_signature_generation(
    file: &str,
    revision: &str,
    sets: &[&str],
) -> (BTreeMap<String, usize>, BTreeMap<String, usize>) {
    let set: VectorSet<SigGenGroup> = load_json(file);
    check_header(&set, "sigGen", revision);
    let mut per_category: BTreeMap<String, usize> = BTreeMap::new();
    let mut per_hash: BTreeMap<String, usize> = BTreeMap::new();
    let mut jobs = Vec::new();
    for group in &set.test_groups {
        assert_eq!(group.test_type, "AFT", "tgId {}", group.tg_id);
        let name = group.parameter_set.as_str();
        assert_implemented(name, file);
        if !sets.contains(&name) {
            // Run by the other test of this revision.
            continue;
        }
        let category = format!(
            "{name} {} {} {}",
            if group.deterministic {
                "deterministic"
            } else {
                "hedged"
            },
            group.signature_interface,
            group.pre_hash,
        );
        for case in &group.tests {
            jobs.push((group, case));
            *per_category.entry(category.clone()).or_default() += 1;
            *per_hash.entry(case.hash_alg.clone()).or_default() += 1;
        }
    }
    // The slow sets first, so that they overlap with the rest.
    jobs.sort_by_key(|(group, _)| !group.parameter_set.ends_with('s'));
    par_for_each(&jobs, |&(group, case)| match group.parameter_set.as_str() {
        "SLH-DSA-SHAKE-128s" => siggen_case::<Shake128s>(group, case),
        "SLH-DSA-SHAKE-128f" => siggen_case::<Shake128f>(group, case),
        "SLH-DSA-SHAKE-192s" => siggen_case::<Shake192s>(group, case),
        "SLH-DSA-SHAKE-192f" => siggen_case::<Shake192f>(group, case),
        "SLH-DSA-SHAKE-256s" => siggen_case::<Shake256s>(group, case),
        "SLH-DSA-SHAKE-256f" => siggen_case::<Shake256f>(group, case),
        other => panic!("unexpected parameter set {other}"),
    });
    println!(
        "sigGen {revision} (vsId {}): {per_category:#?}\n{per_hash:?}",
        set.vs_id
    );
    (per_category, per_hash)
}

/// The fast ("f") sets, whose signature generation runs in every test run.
const FAST_SETS: [&str; 3] = [
    "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHAKE-192f",
    "SLH-DSA-SHAKE-256f",
];

/// The small-signature ("s") sets, whose signature generation runs with
/// `--ignored` (about a second per case).
const SMALL_SETS: [&str; 3] = [
    "SLH-DSA-SHAKE-128s",
    "SLH-DSA-SHAKE-192s",
    "SLH-DSA-SHAKE-256s",
];

/// Per parameter set: deterministic and hedged, each with 7 external pure,
/// 12 external pre-hash and 7 internal cases (52 cases in 6 groups).
fn expected_siggen_categories(sets: &[&str]) -> BTreeMap<String, usize> {
    let mut expected = BTreeMap::new();
    for &name in sets {
        for variant in ["deterministic", "hedged"] {
            expected.insert(format!("{name} {variant} external pure"), 7);
            expected.insert(format!("{name} {variant} external preHash"), 12);
            expected.insert(format!("{name} {variant} internal none"), 7);
        }
    }
    expected
}

/// Checks one run of signature generation: 52 cases per parameter set run,
/// 24 of them pre-hashed with all twelve functions between them.
fn check_signature_generation(file: &str, revision: &str, sets: &[&str]) {
    let (per_category, per_hash) = run_signature_generation(file, revision, sets);
    assert_eq!(per_category, expected_siggen_categories(sets));
    assert_eq!(per_category.values().sum::<usize>(), 52 * sets.len());
    assert_eq!(per_hash.get("none"), Some(&(28 * sets.len())));
    assert_eq!(per_hash.len(), 13, "all twelve pre-hash functions and none");
    assert_eq!(per_hash.values().sum::<usize>(), 52 * sets.len());
}

const SIGGEN: &str = "acvp/SLH-DSA-sigGen-FIPS205/internalProjection.json";
const SIGGEN_TR1: &str = "acvp/SLH-DSA-sigGen-FIPS205-tr1/internalProjection.json";

/// `FIPS205`, the three "f" sets: 156 cases. The 156 cases of the "s" sets
/// run in `signature_generation_small_signature_sets`.
#[test]
fn signature_generation() {
    check_signature_generation(SIGGEN, "FIPS205", &FAST_SETS);
}

/// `FIPS205-tr1`, the three "f" sets: 156 cases.
#[test]
fn signature_generation_tr1() {
    check_signature_generation(SIGGEN_TR1, "FIPS205-tr1", &FAST_SETS);
}

/// `FIPS205`, the three "s" sets: 156 cases, about a second each.
#[test]
#[ignore = "slow (156 signatures of about a second); run with --release --ignored"]
fn signature_generation_small_signature_sets() {
    check_signature_generation(SIGGEN, "FIPS205", &SMALL_SETS);
}

/// `FIPS205-tr1`, the three "s" sets: 156 cases, about a second each.
#[test]
#[ignore = "slow (156 signatures of about a second); run with --release --ignored"]
fn signature_generation_small_signature_sets_tr1() {
    check_signature_generation(SIGGEN_TR1, "FIPS205-tr1", &SMALL_SETS);
}

// ---------------------------------------------------------------------------
// Signature verification.

fn sigver_case<S: Scheme>(group: &SigVerGroup, case: &SigVerCase) -> bool {
    let id = format!(
        "{} sigVer tgId {} tcId {} ({})",
        S::NAME,
        group.tg_id,
        case.tc_id,
        case.reason
    );
    assert!(!case.deferred, "{id}");
    let _ = (&case.sk, &case.additional_randomness);
    let pk = unhex(&case.pk);
    let signature = unhex(&case.signature);
    let message = unhex(&case.message);
    let context = case.context.as_deref().map(unhex).unwrap_or_default();
    let result = match (group.signature_interface.as_str(), group.pre_hash.as_str()) {
        ("external", "pure") => S::verify(&pk, &message, &context, &signature),
        ("external", "preHash") => {
            let prehash = prehash_from_acvp(&case.hash_alg);
            let digest = prehash_digest(prehash, &message);
            let result = S::verify_prehashed_unchecked(&pk, prehash, &digest, &context, &signature);
            // The default API gives the same verdict for an adequate
            // function and refuses the others.
            let checked = S::verify_prehashed(&pk, prehash, &digest, &context, &signature);
            if prehash.is_adequate_for(S::PREHASH_STRENGTH) {
                assert_eq!(checked, result, "{id}");
            } else {
                assert_eq!(checked, Err(Error::PreHashTooWeak), "{id}");
            }
            result
        }
        ("internal", "none") => S::verify_internal(&pk, &message, &signature),
        other => panic!("{id}: unexpected group shape {other:?}"),
    };
    assert_eq!(result.is_ok(), case.test_passed, "{id}: {result:?}");
    if !case.test_passed {
        assert_eq!(result, Err(Error::Verification), "{id}");
    }
    case.test_passed
}

fn run_signature_verification(
    file: &str,
    revision: &str,
) -> (BTreeMap<String, usize>, BTreeMap<String, usize>) {
    let set: VectorSet<SigVerGroup> = load_json(file);
    check_header(&set, "sigVer", revision);
    let mut per_category: BTreeMap<String, usize> = BTreeMap::new();
    let mut per_outcome: BTreeMap<String, usize> = BTreeMap::new();
    for group in &set.test_groups {
        assert_eq!(group.test_type, "AFT", "tgId {}", group.tg_id);
        let name = group.parameter_set.as_str();
        assert_implemented(name, file);
        let category = format!("{name} {} {}", group.signature_interface, group.pre_hash);
        for case in &group.tests {
            let passed = match name {
                "SLH-DSA-SHAKE-128s" => sigver_case::<Shake128s>(group, case),
                "SLH-DSA-SHAKE-128f" => sigver_case::<Shake128f>(group, case),
                "SLH-DSA-SHAKE-192s" => sigver_case::<Shake192s>(group, case),
                "SLH-DSA-SHAKE-192f" => sigver_case::<Shake192f>(group, case),
                "SLH-DSA-SHAKE-256s" => sigver_case::<Shake256s>(group, case),
                "SLH-DSA-SHAKE-256f" => sigver_case::<Shake256f>(group, case),
                other => panic!("unexpected parameter set {other}"),
            };
            *per_category.entry(category.clone()).or_default() += 1;
            let outcome = format!("{name} {}", if passed { "valid" } else { "invalid" });
            *per_outcome.entry(outcome).or_default() += 1;
            *per_outcome.entry(case.reason.clone()).or_default() += 1;
        }
    }
    println!(
        "sigVer {revision} (vsId {}): {per_category:#?}\n{per_outcome:#?}",
        set.vs_id
    );
    (per_category, per_outcome)
}

/// Per parameter set: 14 cases in each of the external pure, external
/// pre-hash and internal groups, 2 of each of the seven reasons per group.
fn expected_sigver(per_category: &BTreeMap<String, usize>, per_outcome: &BTreeMap<String, usize>) {
    let mut categories = BTreeMap::new();
    let mut outcomes = BTreeMap::new();
    for name in IMPLEMENTED {
        for shape in ["external pure", "external preHash", "internal none"] {
            categories.insert(format!("{name} {shape}"), 14);
        }
        outcomes.insert(format!("{name} valid"), 6);
        outcomes.insert(format!("{name} invalid"), 36);
    }
    for reason in [
        "valid signature and message - signature should verify successfully",
        "modified message",
        "modified signature - R",
        "modified signature - SIGFORS",
        "modified signature - SIGHT",
        "invalid signature - too small",
        "invalid signature - too large",
    ] {
        outcomes.insert(reason.to_owned(), 36);
    }
    assert_eq!(per_category, &categories);
    assert_eq!(per_outcome, &outcomes);
    assert_eq!(per_category.values().sum::<usize>(), 252);
}

/// `FIPS205`: 252 cases for the six SHAKE sets, honouring `testPassed`.
#[test]
fn signature_verification() {
    let (per_category, per_outcome) = run_signature_verification(
        "acvp/SLH-DSA-sigVer-FIPS205/internalProjection.json",
        "FIPS205",
    );
    expected_sigver(&per_category, &per_outcome);
}

/// `FIPS205-tr1`: 252 new cases for the six SHAKE sets.
#[test]
fn signature_verification_tr1() {
    let (per_category, per_outcome) = run_signature_verification(
        "acvp/SLH-DSA-sigVer-FIPS205-tr1/internalProjection.json",
        "FIPS205-tr1",
    );
    expected_sigver(&per_category, &per_outcome);
}

/// The check that guards the vendored files rejects every parameter set
/// this crate does not implement.
#[test]
#[should_panic(expected = "does not implement")]
fn a_group_of_another_parameter_set_fails() {
    assert_implemented("SLH-DSA-SHA2-128s", "a widened vector file");
}

#[test]
#[should_panic(expected = "does not implement")]
fn a_group_of_a_draft_parameter_set_fails() {
    assert_implemented("SLH-DSA-SHAKE-128-24", "a widened vector file");
}
