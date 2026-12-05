//! Interoperability with an independent implementation: Node.js's built-in
//! `node:crypto` and WebCrypto ML-DSA (OpenSSL 3.5 or later underneath),
//! driven by `tests/interop/interop.mjs`.
//!
//! * latticegate → Node: tokens signed here, for all three parameter sets,
//!   are verified by Node through both APIs after importing the public AKP
//!   JWK; Node also recomputes the RFC 9964 thumbprint and checks it is the
//!   `kid`. A tampered token must fail in Node, so the harness can fail.
//! * Node → latticegate: keys generated and exported by Node (public and
//!   private AKP JWKs, the private one carrying the seed) are imported here,
//!   and JWTs signed by Node are verified by a `Verifier`.
//!
//! * panva/jose 6.2.19 (an RFC 9964 implementation on WebCrypto, pinned in
//!   `tests/interop/package.json`) both ways, through
//!   `tests/interop/panva.mjs`, when it is installed with
//!   `npm ci --prefix tests/interop`.
//!
//! If `node` is missing or has no ML-DSA (Node.js before v24.7), or
//! panva/jose is not installed, the affected test prints why and passes
//! without checking anything.

mod common;

use std::path::PathBuf;
use std::process::Command;

use latticegate_jose::{
    Algorithm, Claims, Issuer, SigningKey, Verifier, VerifyingKey, jws, profile,
};
use serde_json::{Value, json};

fn script() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/interop/interop.mjs")
}

fn interop_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/interop")
}

fn node(args: &[&str]) -> Option<String> {
    run_node(&script(), args)
}

fn run_node(script: &std::path::Path, args: &[&str]) -> Option<String> {
    let output = Command::new("node").arg(script).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

#[allow(
    clippy::print_stderr,
    reason = "the skip must be visible in the test output"
)]
fn node_with_ml_dsa() -> bool {
    match node(&["probe"]) {
        Some(version) => {
            eprintln!("node_interop: using Node.js {}", version.trim());
            true
        }
        None => {
            eprintln!(
                "node_interop: SKIPPED. `node` was not found or has no ML-DSA support \
                 (needs Node.js v24.7 or later built with OpenSSL 3.5); nothing was checked."
            );
            false
        }
    }
}

#[test]
fn tokens_from_latticegate_verify_in_node() {
    if !node_with_ml_dsa() {
        return;
    }
    let mut cases = Vec::new();
    let mut expected = Vec::new();
    for alg in Algorithm::POST_QUANTUM {
        let key = SigningKey::generate(alg).expect("generate");
        let claims = Claims::new(
            "https://latticegate.example",
            format!("rust-{alg}"),
            "interop",
        );
        let token = key.sign_jwt(&claims).expect("sign");
        let public_jwk: Value = serde_json::from_str(&key.verifying_key().to_jwk()).expect("JSON");
        cases.push(json!({"public_jwk": public_jwk, "token": token}));
        expected.push((true, format!("rust-{alg}")));
        // The same token with one signature byte changed must fail in Node.
        let (input, signature) = token.rsplit_once('.').expect("parts");
        let mut signature = common::unb64(signature);
        signature[0] ^= 1;
        cases.push(json!({"public_jwk": public_jwk, "token": format!("{input}.{}", common::b64(&signature))}));
        expected.push((false, format!("rust-{alg}")));
    }
    let file = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("latticegate-jose-interop.json");
    std::fs::write(&file, Value::Array(cases).to_string()).expect("write");
    let output = node(&["verify", file.to_str().expect("utf-8 path")]).expect("node verify ran");
    let results: Vec<Value> = serde_json::from_str(&output).expect("JSON from node");
    assert_eq!(results.len(), expected.len());
    for (result, (valid, sub)) in results.iter().zip(expected) {
        assert_eq!(result["node"], json!(valid), "node:crypto, {sub}: {result}");
        assert_eq!(
            result["webcrypto"],
            json!(valid),
            "WebCrypto, {sub}: {result}"
        );
        assert_eq!(result["thumbprint_matches_kid"], json!(true), "{sub}");
        assert_eq!(result["sub"], json!(sub));
    }
}

#[test]
fn keys_and_tokens_from_node_work_in_latticegate() {
    if !node_with_ml_dsa() {
        return;
    }
    let output = node(&["sign"]).expect("node sign ran");
    let entries: Vec<Value> = serde_json::from_str(&output).expect("JSON from node");
    assert_eq!(entries.len(), 3);
    for (entry, alg) in entries.iter().zip(Algorithm::POST_QUANTUM) {
        assert_eq!(entry["alg"], json!(alg.name()));
        let public =
            VerifyingKey::from_jwk(&entry["public_jwk"].to_string()).expect("Node public JWK");
        let private = SigningKey::from_jwk(&entry["private_jwk"].to_string())
            .expect("Node private JWK (seed)");
        assert_eq!(
            private.verifying_key(),
            public,
            "{alg}: seed expands to Node's public key"
        );
        assert_eq!(public.algorithm(), alg);
        assert_eq!(
            public.thumbprint(),
            entry["kid"].as_str().expect("kid"),
            "{alg}: thumbprints agree"
        );

        let token = entry["token"].as_str().expect("token");
        jws::verify(token, &public).expect("Node's JWS verifies");
        let verifier = Verifier::builder()
            .allow(profile::ML_DSA_ALL)
            .issuer(Issuer::new("https://node.example").key(public.clone()))
            .audience("interop")
            .build()
            .expect("build");
        let verified = verifier.verify(token).expect("Node's JWT verifies");
        assert_eq!(verified.algorithm, alg);
        assert!(verified.post_quantum);
        assert_eq!(
            verified.claims.sub.as_deref(),
            Some(format!("node-{alg}").as_str())
        );

        // And a token signed here with Node's private key verifies with
        // Node's public key.
        let ours = private
            .sign_jwt(&Claims::new("https://node.example", "back", "interop"))
            .expect("sign");
        verifier.verify(&ours).expect("our token, Node's key");
    }
}

#[allow(
    clippy::print_stderr,
    reason = "the skip must be visible in the test output"
)]
fn panva_installed() -> bool {
    if !node_with_ml_dsa() {
        return false;
    }
    let installed = interop_dir()
        .join("node_modules/jose/package.json")
        .exists();
    if !installed {
        eprintln!(
            "node_interop: panva/jose SKIPPED. Install it with `npm ci --prefix tests/interop` \
             (in crates/jose); nothing was checked against it."
        );
    }
    installed
}

#[test]
fn panva_jose_verifies_latticegate_tokens() {
    if !panva_installed() {
        return;
    }
    let mut cases = Vec::new();
    for alg in Algorithm::POST_QUANTUM {
        let key = SigningKey::generate(alg).expect("generate");
        let token = key
            .sign_jwt(&Claims::new(
                "https://latticegate.example",
                format!("rust-{alg}"),
                "interop",
            ))
            .expect("sign");
        let public_jwk: Value = serde_json::from_str(&key.verifying_key().to_jwk()).expect("JSON");
        let thumbprint = key.verifying_key().thumbprint();
        let issuer = "https://latticegate.example";
        cases.push((json!({"public_jwk": public_jwk, "token": token, "issuer": issuer, "audience": "interop"}), true, thumbprint.clone()));
        // Wrong audience: panva must reject it, so the harness can fail.
        cases.push((json!({"public_jwk": public_jwk, "token": token, "issuer": issuer, "audience": "other"}), false, thumbprint));
    }
    let file = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("latticegate-jose-panva.json");
    let input: Vec<Value> = cases.iter().map(|(case, _, _)| case.clone()).collect();
    std::fs::write(&file, Value::Array(input).to_string()).expect("write");
    let output = run_node(
        &interop_dir().join("panva.mjs"),
        &["verify", file.to_str().expect("utf-8")],
    )
    .expect("panva ran");
    let results: Vec<Value> = serde_json::from_str(&output).expect("JSON");
    assert_eq!(results.len(), cases.len());
    for (result, (_, valid, thumbprint)) in results.iter().zip(&cases) {
        assert_eq!(result["valid"], json!(valid), "{result}");
        assert_eq!(
            result["thumbprint"],
            json!(thumbprint),
            "RFC 7638 thumbprints agree"
        );
    }
}

#[test]
fn latticegate_verifies_panva_jose_tokens() {
    if !panva_installed() {
        return;
    }
    let output = run_node(&interop_dir().join("panva.mjs"), &["sign"]).expect("panva ran");
    let entries: Vec<Value> = serde_json::from_str(&output).expect("JSON");
    assert_eq!(entries.len(), 3);
    for (entry, alg) in entries.iter().zip(Algorithm::POST_QUANTUM) {
        let public =
            VerifyingKey::from_jwk(&entry["public_jwk"].to_string()).expect("panva public JWK");
        let private =
            SigningKey::from_jwk(&entry["private_jwk"].to_string()).expect("panva private JWK");
        assert_eq!(private.verifying_key(), public);
        assert_eq!(public.thumbprint(), entry["kid"].as_str().expect("kid"));
        let verifier = Verifier::builder()
            .allow(&[alg])
            .issuer(Issuer::new("https://panva.example").key(public))
            .audience("interop")
            .require_type("JWT")
            .build()
            .expect("build");
        let verified = verifier
            .verify(entry["token"].as_str().expect("token"))
            .expect("panva's JWT verifies");
        assert_eq!(
            verified.claims.sub.as_deref(),
            Some(format!("panva-{alg}").as_str())
        );
        assert_eq!(verified.claims.extra["scope"], json!("interop"));
    }
}
