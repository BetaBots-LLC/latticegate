//! C2SP Wycheproof vectors for ML-DSA: `mldsa_{44,65,87}_{sign_seed,
//! sign_noseed,verify}_test.json` (vendored under `vectors/wycheproof/`; see
//! `vectors/README.md` for the pinned commit).
//!
//! Every group and every test is run and its `result` honoured. Each file's
//! test asserts the number of groups, of valid and invalid cases, and of
//! valid and invalid cases per flag, so a case that is skipped or added
//! upstream makes the test fail.

#![allow(missing_docs, clippy::print_stdout)]

mod common;

use std::collections::BTreeMap;

use common::{FixedRandom, MlDsa44, MlDsa65, MlDsa87, Scheme, array, load_json, unhex};
use latticegate_mldsa::Error;
use serde::Deserialize;

#[derive(Deserialize)]
struct File<G> {
    algorithm: String,
    #[serde(rename = "numberOfTests")]
    number_of_tests: usize,
    #[serde(rename = "testGroups")]
    test_groups: Vec<G>,
}

#[derive(Deserialize)]
struct SignGroup {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default, rename = "privateSeed")]
    private_seed: Option<String>,
    #[serde(default, rename = "privateKey")]
    private_key: Option<String>,
    #[serde(default, rename = "publicKey")]
    public_key: Option<String>,
    tests: Vec<SignCase>,
}

#[derive(Deserialize)]
struct SignCase {
    #[serde(rename = "tcId")]
    tc_id: u64,
    comment: String,
    #[serde(default)]
    msg: Option<String>,
    #[serde(default)]
    ctx: Option<String>,
    #[serde(default)]
    mu: Option<String>,
    #[serde(default)]
    rnd: Option<String>,
    sig: String,
    result: String,
    flags: Vec<String>,
}

#[derive(Deserialize)]
struct VerifyGroup {
    #[serde(rename = "type")]
    kind: String,
    #[serde(rename = "publicKey")]
    public_key: String,
    tests: Vec<VerifyCase>,
}

#[derive(Deserialize)]
struct VerifyCase {
    #[serde(rename = "tcId")]
    tc_id: u64,
    comment: String,
    msg: String,
    #[serde(default)]
    ctx: Option<String>,
    sig: String,
    result: String,
    flags: Vec<String>,
}

/// Signs `(message, context, rnd)`: hedged with `rnd`, or deterministic.
type SignFn = dyn Fn(&[u8], &[u8], Option<[u8; 32]>) -> Result<Vec<u8>, Error>;
/// Signs an external μ with the given rnd (Sign_internal).
type SignMuFn = dyn Fn(&[u8; 64], [u8; 32]) -> Vec<u8>;
/// A public key and the two signing closures of one imported private key.
type Adapter = (Vec<u8>, Box<SignFn>, Box<SignMuFn>);

/// Valid and invalid cases per flag (`"(no flag)"` for cases without one).
type FlagCounts = BTreeMap<String, (usize, usize)>;

fn count(counts: &mut FlagCounts, flags: &[String], valid: bool) {
    let mut add = |flag: &str| {
        let entry = counts.entry(flag.to_owned()).or_default();
        if valid {
            entry.0 += 1;
        } else {
            entry.1 += 1;
        }
    };
    if flags.is_empty() {
        add("(no flag)");
    }
    for flag in flags {
        add(flag);
    }
}

fn expected_counts(entries: &[(&str, usize, usize)]) -> FlagCounts {
    entries
        .iter()
        .map(|&(flag, valid, invalid)| (flag.to_owned(), (valid, invalid)))
        .collect()
}

/// Signs one Wycheproof case with an already-imported key and checks the
/// outcome. `sign` and `sign_mu` close over the key.
fn check_sign_case<S: Scheme>(
    id: &str,
    case: &SignCase,
    public_key: &[u8],
    sign: &SignFn,
    sign_mu: &SignMuFn,
) -> bool {
    let expected_valid = match case.result.as_str() {
        "valid" => true,
        "invalid" => false,
        other => panic!("{id}: unexpected result {other}"),
    };
    let context = case.ctx.as_deref().map(unhex).unwrap_or_default();
    let rnd = case.rnd.as_deref().map(|r| array::<32>(&unhex(r)));
    let produced = if let Some(message) = case.msg.as_deref().map(unhex) {
        // External interface, pure ML-DSA.
        if let Some(mu) = &case.mu {
            assert_eq!(
                S::mu(public_key, &message, &context).map(|m| m.to_vec()),
                Ok(unhex(mu)),
                "{id}: μ"
            );
        }
        sign(&message, &context, rnd)
    } else {
        // "Internal": μ given, Sign_internal with external μ.
        assert!(case.flags.iter().any(|f| f == "Internal"), "{id}");
        let mu: [u8; 64] = array(&unhex(case.mu.as_deref().expect("mu")));
        Ok(sign_mu(&mu, rnd.unwrap_or([0; 32])))
    };
    match produced {
        Ok(signature) => {
            assert!(expected_valid, "{id}: signing should have failed");
            assert_eq!(hex::encode(&signature), case.sig, "{id}");
            // Verify after signing, as doc/mldsa.md of Wycheproof advises.
            if let Some(message) = case.msg.as_deref().map(unhex) {
                assert_eq!(
                    S::verify(public_key, &message, &context, &signature),
                    Ok(()),
                    "{id}"
                );
            } else {
                let mu: [u8; 64] = array(&unhex(case.mu.as_deref().expect("mu")));
                assert_eq!(S::verify_mu(public_key, &mu, &signature), Ok(()), "{id}");
            }
        }
        Err(error) => {
            assert!(!expected_valid, "{id}: unexpected {error:?}");
            assert!(case.sig.is_empty(), "{id}");
            assert_eq!(error, Error::ContextTooLong, "{id}");
            assert!(case.flags.iter().any(|f| f == "InvalidContext"), "{id}");
        }
    }
    expected_valid
}

macro_rules! sign_closures {
    ($module:ident, $key:expr) => {{
        let key = $key;
        let sign = move |message: &[u8], context: &[u8], rnd: Option<[u8; 32]>| match rnd {
            Some(rnd) => {
                let mut rng = FixedRandom::new(&rnd);
                key.sign(&mut rng, message, context).map(|s| s.to_vec())
            }
            None => key.sign_deterministic(message, context).map(|s| s.to_vec()),
        };
        sign
    }};
}

fn run_sign_seed<S: Scheme>(
    file: &str,
    groups: usize,
    valid: usize,
    invalid: usize,
    flags: &[(&str, usize, usize)],
    from_seed: fn(&[u8; 32]) -> Adapter,
) {
    let data: File<SignGroup> = load_json(file);
    assert_eq!(data.algorithm, S::NAME);
    assert_eq!(data.test_groups.len(), groups, "{file}");
    let mut counts = FlagCounts::new();
    let (mut ran_valid, mut ran_invalid) = (0, 0);
    for group in &data.test_groups {
        assert_eq!(group.kind, "MlDsaSign");
        let seed = unhex(group.private_seed.as_deref().expect("privateSeed"));
        for case in &group.tests {
            let id = format!("{file} tcId {} ({})", case.tc_id, case.comment);
            let is_valid = if let Ok(seed) = <[u8; 32]>::try_from(&seed[..]) {
                let (public_key, sign, sign_mu) = from_seed(&seed);
                if let Some(pk) = &group.public_key {
                    assert_eq!(hex::encode(&public_key), *pk, "{id}: public key");
                }
                check_sign_case::<S>(&id, case, &public_key, &*sign, &*sign_mu)
            } else {
                // The seed-import API takes `&[u8; SEED_LEN]`: a seed of any
                // other length cannot be passed to it at all.
                assert_eq!(case.result, "invalid", "{id}");
                assert_eq!(case.flags, ["IncorrectPrivateKeyLength"], "{id}");
                false
            };
            count(&mut counts, &case.flags, is_valid);
            if is_valid {
                ran_valid += 1;
            } else {
                ran_invalid += 1;
            }
        }
    }
    println!("{file}: {ran_valid} valid, {ran_invalid} invalid, {counts:?}");
    assert_eq!((ran_valid, ran_invalid), (valid, invalid), "{file}");
    assert_eq!(ran_valid + ran_invalid, data.number_of_tests, "{file}");
    assert_eq!(counts, expected_counts(flags), "{file}");
}

fn run_sign_noseed<S: Scheme>(
    file: &str,
    groups: usize,
    valid: usize,
    invalid: usize,
    flags: &[(&str, usize, usize)],
    import: fn(&[u8]) -> Result<Adapter, Error>,
) {
    let data: File<SignGroup> = load_json(file);
    assert_eq!(data.algorithm, S::NAME);
    assert_eq!(data.test_groups.len(), groups, "{file}");
    let mut counts = FlagCounts::new();
    let (mut ran_valid, mut ran_invalid) = (0, 0);
    for group in &data.test_groups {
        assert_eq!(group.kind, "MlDsaSign");
        let private_key = unhex(group.private_key.as_deref().expect("privateKey"));
        for case in &group.tests {
            let id = format!("{file} tcId {} ({})", case.tc_id, case.comment);
            let is_valid = match import(&private_key) {
                Ok((public_key, sign, sign_mu)) => {
                    if let Some(pk) = &group.public_key {
                        assert_eq!(hex::encode(&public_key), *pk, "{id}: public key");
                    }
                    check_sign_case::<S>(&id, case, &public_key, &*sign, &*sign_mu)
                }
                Err(error) => {
                    assert_eq!(case.result, "invalid", "{id}: import failed with {error:?}");
                    let expected = if private_key.len() == S::SK_LEN {
                        assert!(case.flags.iter().any(|f| f == "InvalidPrivateKey"), "{id}");
                        Error::InvalidKey
                    } else {
                        assert!(
                            case.flags.iter().any(|f| f == "IncorrectPrivateKeyLength"),
                            "{id}"
                        );
                        Error::InvalidLength
                    };
                    assert_eq!(error, expected, "{id}");
                    false
                }
            };
            count(&mut counts, &case.flags, is_valid);
            if is_valid {
                ran_valid += 1;
            } else {
                ran_invalid += 1;
            }
        }
    }
    println!("{file}: {ran_valid} valid, {ran_invalid} invalid, {counts:?}");
    assert_eq!((ran_valid, ran_invalid), (valid, invalid), "{file}");
    assert_eq!(ran_valid + ran_invalid, data.number_of_tests, "{file}");
    assert_eq!(counts, expected_counts(flags), "{file}");
}

fn run_verify<S: Scheme>(
    file: &str,
    groups: usize,
    valid: usize,
    invalid: usize,
    flags: &[(&str, usize, usize)],
) {
    let data: File<VerifyGroup> = load_json(file);
    assert_eq!(data.algorithm, S::NAME);
    assert_eq!(data.test_groups.len(), groups, "{file}");
    let mut counts = FlagCounts::new();
    let (mut ran_valid, mut ran_invalid) = (0, 0);
    for group in &data.test_groups {
        assert_eq!(group.kind, "MlDsaVerify");
        let public_key = unhex(&group.public_key);
        for case in &group.tests {
            let id = format!("{file} tcId {} ({})", case.tc_id, case.comment);
            let message = unhex(&case.msg);
            let context = case.ctx.as_deref().map(unhex).unwrap_or_default();
            let signature = unhex(&case.sig);
            let result = S::verify(&public_key, &message, &context, &signature);
            let is_valid = result.is_ok();
            assert_eq!(
                is_valid,
                case.result == "valid",
                "{id}: got {result:?}, expected {}",
                case.result
            );
            if !is_valid {
                // A wrong-length public key is rejected at import; everything
                // else is a verification failure.
                let expected = if public_key.len() == S::PK_LEN {
                    Error::Verification
                } else {
                    Error::InvalidLength
                };
                assert_eq!(result, Err(expected), "{id}");
            }
            count(&mut counts, &case.flags, is_valid);
            if is_valid {
                ran_valid += 1;
            } else {
                ran_invalid += 1;
            }
        }
    }
    println!("{file}: {ran_valid} valid, {ran_invalid} invalid, {counts:?}");
    assert_eq!((ran_valid, ran_invalid), (valid, invalid), "{file}");
    assert_eq!(ran_valid + ran_invalid, data.number_of_tests, "{file}");
    assert_eq!(counts, expected_counts(flags), "{file}");
}

macro_rules! key_adapters {
    ($module:ident, $from_seed:ident, $import:ident) => {
        fn $from_seed(seed: &[u8; 32]) -> Adapter {
            let key = std::rc::Rc::new(latticegate_mldsa::$module::SigningKey::from_seed(seed));
            let public_key = key.verifying_key().to_bytes().to_vec();
            let key_for_mu = std::rc::Rc::clone(&key);
            (
                public_key,
                Box::new(sign_closures!($module, key)),
                Box::new(move |mu: &[u8; 64], rnd: [u8; 32]| {
                    key_for_mu.sign_mu_internal(mu, &rnd).to_vec()
                }),
            )
        }

        fn $import(bytes: &[u8]) -> Result<Adapter, Error> {
            let key = std::rc::Rc::new(
                latticegate_mldsa::$module::SigningKey::from_expanded_bytes(bytes)?,
            );
            let public_key = key.verifying_key().to_bytes().to_vec();
            let key_for_mu = std::rc::Rc::clone(&key);
            Ok((
                public_key,
                Box::new(sign_closures!($module, key)),
                Box::new(move |mu: &[u8; 64], rnd: [u8; 32]| {
                    key_for_mu.sign_mu_internal(mu, &rnd).to_vec()
                }),
            ))
        }
    };
}

key_adapters!(mldsa44, seed44, import44);
key_adapters!(mldsa65, seed65, import65);
key_adapters!(mldsa87, seed87, import87);

#[test]
fn mldsa_44_sign_seed() {
    run_sign_seed::<MlDsa44>(
        "wycheproof/mldsa_44_sign_seed_test.json",
        28,
        82,
        4,
        &[
            ("BoundaryCondition", 29, 0),
            ("IncorrectPrivateKeyLength", 0, 3),
            ("Internal", 8, 0),
            ("InvalidContext", 0, 1),
            ("ManySteps", 46, 0),
            ("Randomized", 1, 0),
            ("ValidSignature", 69, 0),
        ],
        seed44,
    );
}

#[test]
fn mldsa_65_sign_seed() {
    run_sign_seed::<MlDsa65>(
        "wycheproof/mldsa_65_sign_seed_test.json",
        42,
        101,
        4,
        &[
            ("BoundaryCondition", 29, 0),
            ("IncorrectPrivateKeyLength", 0, 3),
            ("Internal", 17, 0),
            ("InvalidContext", 0, 1),
            ("ManySteps", 53, 0),
            ("Randomized", 1, 0),
            ("ValidSignature", 88, 0),
        ],
        seed65,
    );
}

#[test]
fn mldsa_87_sign_seed() {
    run_sign_seed::<MlDsa87>(
        "wycheproof/mldsa_87_sign_seed_test.json",
        42,
        92,
        4,
        &[
            ("BoundaryCondition", 29, 0),
            ("IncorrectPrivateKeyLength", 0, 3),
            ("Internal", 17, 0),
            ("InvalidContext", 0, 1),
            ("ManySteps", 44, 0),
            ("Randomized", 1, 0),
            ("ValidSignature", 79, 0),
        ],
        seed87,
    );
}

#[test]
fn mldsa_44_sign_noseed() {
    run_sign_noseed::<MlDsa44>(
        "wycheproof/mldsa_44_sign_noseed_test.json",
        23,
        68,
        5,
        &[
            ("BoundaryCondition", 17, 0),
            ("IncorrectPrivateKeyLength", 0, 2),
            ("Internal", 7, 0),
            ("InvalidContext", 0, 1),
            ("InvalidPrivateKey", 0, 2),
            ("ManySteps", 46, 0),
            ("Randomized", 1, 0),
            ("ValidSignature", 68, 0),
        ],
        import44,
    );
}

#[test]
fn mldsa_65_sign_noseed() {
    run_sign_noseed::<MlDsa65>(
        "wycheproof/mldsa_65_sign_noseed_test.json",
        23,
        73,
        5,
        &[
            ("BoundaryCondition", 15, 0),
            ("IncorrectPrivateKeyLength", 0, 2),
            ("Internal", 10, 0),
            ("InvalidContext", 0, 1),
            ("InvalidPrivateKey", 0, 2),
            ("ManySteps", 53, 0),
            ("Randomized", 1, 0),
            ("ValidSignature", 73, 0),
        ],
        import65,
    );
}

#[test]
fn mldsa_87_sign_noseed() {
    run_sign_noseed::<MlDsa87>(
        "wycheproof/mldsa_87_sign_noseed_test.json",
        23,
        64,
        5,
        &[
            ("BoundaryCondition", 15, 0),
            ("IncorrectPrivateKeyLength", 0, 2),
            ("Internal", 10, 0),
            ("InvalidContext", 0, 1),
            ("InvalidPrivateKey", 0, 2),
            ("ManySteps", 44, 0),
            ("Randomized", 1, 0),
            ("ValidSignature", 64, 0),
        ],
        import87,
    );
}

#[test]
fn mldsa_44_verify() {
    run_verify::<MlDsa44>(
        "wycheproof/mldsa_44_verify_test.json",
        27,
        77,
        103,
        &[
            ("(no flag)", 0, 1),
            ("BoundaryCondition", 26, 35),
            ("IncorrectPublicKeyLength", 0, 4),
            ("IncorrectSignatureLength", 0, 3),
            ("InfinityNormViolation", 0, 42),
            ("InvalidContext", 0, 5),
            ("InvalidHintsEncoding", 0, 8),
            ("InvalidPrivateKey", 2, 0),
            ("InvalidSignature", 0, 33),
            ("ManySteps", 44, 0),
            ("ModifiedSignature", 0, 7),
            ("ValidSignature", 64, 0),
            ("ZeroPublicKey", 2, 33),
        ],
    );
}

#[test]
fn mldsa_65_verify() {
    run_verify::<MlDsa65>(
        "wycheproof/mldsa_65_verify_test.json",
        25,
        79,
        131,
        &[
            ("(no flag)", 0, 1),
            ("BoundaryCondition", 24, 51),
            ("IncorrectPublicKeyLength", 0, 4),
            ("IncorrectSignatureLength", 0, 3),
            ("InfinityNormViolation", 0, 52),
            ("InvalidContext", 0, 5),
            ("InvalidHintsEncoding", 0, 9),
            ("InvalidPrivateKey", 2, 0),
            ("InvalidSignature", 0, 49),
            ("ManySteps", 48, 0),
            ("ModifiedSignature", 0, 8),
            ("ValidSignature", 66, 0),
            ("ZeroPublicKey", 2, 49),
        ],
    );
}

#[test]
fn mldsa_87_verify() {
    run_verify::<MlDsa87>(
        "wycheproof/mldsa_87_verify_test.json",
        26,
        71,
        170,
        &[
            ("(no flag)", 0, 1),
            ("BoundaryCondition", 24, 67),
            ("IncorrectPublicKeyLength", 0, 4),
            ("IncorrectSignatureLength", 0, 3),
            ("InfinityNormViolation", 0, 72),
            ("InvalidContext", 0, 5),
            ("InvalidHintsEncoding", 0, 9),
            ("InvalidPrivateKey", 2, 0),
            ("InvalidSignature", 0, 65),
            ("ManySteps", 39, 0),
            ("MissingReduction", 1, 1),
            ("ModifiedSignature", 0, 10),
            ("ValidSignature", 57, 0),
            ("ZeroPublicKey", 2, 65),
        ],
    );
}
