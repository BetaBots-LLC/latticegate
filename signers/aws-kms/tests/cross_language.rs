//! Tokens issued through the KMS stand-in verify with the ordinary verifier
//! of the other language: tokens of `AwsKmsSigner` with the npm package's
//! `jwt.verify`, and tokens of the npm package's `createAwsKmsSigner` with
//! `latticegate_jose::Verifier` (tools/kms-stand-in/cross-language.mjs).
//! Needs Node.js and the built npm packages (latticegate, latticegate-aws-kms).

mod common;

use std::io::Write;
use std::process::{Command, Stdio};

use common::{StandIn, root};
use latticegate_aws_kms::AwsKmsSigner;
use latticegate_jose::{AccessClaims, AccessTokenIssuer, Issuer, JwkSet, Verifier, profile};
use serde_json::{Value, json};

const ISSUER: &str = "https://id.example.com";
const AUDIENCE: &str = "orders-api";

fn script() -> std::path::PathBuf {
    root()
        .join("tools")
        .join("kms-stand-in")
        .join("cross-language.mjs")
}

#[tokio::test]
async fn tokens_of_the_rust_signer_verify_in_typescript() {
    common::bounded(async {
    let stand_in = StandIn::start();
    let mut keys = Vec::new();
    let mut tokens = Vec::new();
    for alias in ["latticegate-44", "latticegate-65", "latticegate-87"] {
        let signer = AwsKmsSigner::new(stand_in.client(), format!("alias/{alias}"))
            .await
            .expect("a signer");
        let issuer = AccessTokenIssuer::builder()
            .issuer(ISSUER)
            .audience(AUDIENCE)
            .signer(signer)
            .build()
            .expect("an issuer");
        let set: Value = serde_json::from_str(&issuer.jwk_set().to_json()).expect("JSON");
        keys.extend(set["keys"].as_array().expect("keys").iter().cloned());
        let claims = AccessClaims::new(format!("rust-{alias}")).scope("orders:read");
        tokens.push(issuer.sign_async(&claims).await.expect("a token"));
    }
    let input = json!({ "issuer": ISSUER, "audience": AUDIENCE, "jwks": { "keys": keys }, "tokens": tokens });
    let mut child = Command::new("node")
        .arg(script())
        .arg("verify")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("node");
    child
        .stdin
        .take()
        .expect("piped")
        .write_all(input.to_string().as_bytes())
        .expect("written");
    let output = child.wait_with_output().expect("an answer");
    assert!(
        output.status.success(),
        "jwt.verify refused a token of the Rust signer"
    );
    let answer: Value = serde_json::from_slice(&output.stdout).expect("JSON");
    assert_eq!(answer["verified"], 3);
})
    .await;
}

#[tokio::test]
async fn tokens_of_the_typescript_signer_verify_in_rust() {
    common::bounded(async {
    let stand_in = StandIn::start();
    let output = Command::new("node")
        .arg(script())
        .arg("issue")
        .arg(&stand_in.endpoint)
        .stderr(Stdio::inherit())
        .output()
        .expect("node");
    assert!(
        output.status.success(),
        "the TypeScript signer failed; build the npm packages: pnpm --filter latticegate build && \
         pnpm --filter latticegate-aws-kms build"
    );
    let issued: Value = serde_json::from_slice(&output.stdout).expect("JSON");
    let set = JwkSet::from_json(&issued["jwks"].to_string()).expect("a JWK Set");
    assert_eq!(set.len(), 3);
    let verifier = Verifier::builder()
        .allow(profile::ML_DSA_ALL)
        .issuer(Issuer::new(ISSUER).key_set(set))
        .audience(AUDIENCE)
        .require_type("at+jwt")
        .build()
        .expect("a verifier");
    let tokens = issued["tokens"].as_array().expect("tokens");
    assert_eq!(tokens.len(), 3);
    for token in tokens {
        let verified = verifier
            .verify(token.as_str().expect("a token"))
            .expect("it verifies");
        assert!(
            verified
                .claims
                .sub
                .as_deref()
                .is_some_and(|sub| sub.starts_with("typescript-"))
        );
    }
})
    .await;
}
