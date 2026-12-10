//! The tokens AWS KMS signed (`vectors/aws-kms/*.json`, recorded by
//! `scripts/record-aws-kms-vector.mjs`) verify with `latticegate-jose`'s
//! ordinary verifier, the public key read from the recorded
//! SubjectPublicKeyInfo with `latticegate`'s parser. While nothing is
//! recorded, the test is ignored with that reason: the signers have not yet
//! been exercised against the real service.

use std::path::PathBuf;

use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use latticegate_jose::{Algorithm, FixedClock, Issuer, Verifier, VerifyingKey, profile};
use serde_json::Value;

fn recorded() -> Vec<(PathBuf, Value)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../vectors/aws-kms");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .map(|entries| entries.flatten().map(|entry| entry.path()).collect())
        .unwrap_or_default();
    files.retain(|path| path.extension().is_some_and(|ext| ext == "json"));
    files.sort();
    files
        .into_iter()
        .map(|path| {
            let text = std::fs::read_to_string(&path).expect("readable");
            let value = serde_json::from_str(&text).expect("JSON");
            (path, value)
        })
        .collect()
}

#[test]
#[cfg_attr(
    not(latticegate_aws_kms_recorded),
    ignore = "not run: no signature recorded from AWS KMS yet (vectors/aws-kms/*.json; scripts/record-aws-kms-vector.mjs)"
)]
fn tokens_signed_by_aws_kms_verify_with_the_ordinary_verifier() {
    let vectors = recorded();
    assert!(!vectors.is_empty(), "no vectors/aws-kms/*.json");
    for (path, vector) in vectors {
        let field = |name: &str| {
            vector[name]
                .as_str()
                .unwrap_or_else(|| panic!("{}: no {name}", path.display()))
                .to_owned()
        };
        let algorithm = match field("algorithm").as_str() {
            "ML-DSA-44" => (Algorithm::MlDsa44, latticegate::SignatureAlgorithm::MlDsa44),
            "ML-DSA-65" => (Algorithm::MlDsa65, latticegate::SignatureAlgorithm::MlDsa65),
            "ML-DSA-87" => (Algorithm::MlDsa87, latticegate::SignatureAlgorithm::MlDsa87),
            other => panic!("{}: algorithm {other}", path.display()),
        };
        let spki = Base64::decode_vec(&field("spki")).expect("base64 SubjectPublicKeyInfo");
        let parsed = latticegate::VerifyingKey::from_public_key_der(algorithm.1, &spki)
            .expect("an ML-DSA SubjectPublicKeyInfo of the recorded parameter set");
        let key = VerifyingKey::from_bytes(algorithm.0, &parsed.to_bytes()).expect("a public key");
        let token = field("token");
        let (message, signature) = token.rsplit_once('.').expect("a compact JWS");
        assert_eq!(message, field("message"), "{}", path.display());
        assert_eq!(signature, field("signature"), "{}", path.display());
        assert_eq!(
            Base64UrlUnpadded::decode_vec(signature)
                .expect("base64url")
                .len(),
            algorithm.0.signature_len().unwrap_or(0)
        );
        let issued_at = vector["issuedAt"].as_i64().expect("issuedAt");
        let verifier = Verifier::builder()
            .allow(profile::ML_DSA_ALL)
            .issuer(Issuer::new(field("issuer")).key(key))
            .audience(field("audience"))
            .require_type("at+jwt")
            .clock(FixedClock(issued_at))
            .build()
            .expect("a verifier");
        verifier
            .verify(&token)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    }
}
