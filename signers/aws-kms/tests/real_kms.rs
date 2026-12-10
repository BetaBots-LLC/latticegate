//! Opt-in, never in CI: signs one token with a real AWS KMS key and verifies
//! it with the ordinary verifier. Ignored unless run with `--ignored`, and
//! then only with `LATTICEGATE_AWS_KMS_TEST_KEY` naming an ML-DSA key (an
//! alias or a key ARN); credentials and Region come from the default chain
//! (environment, shared config, IAM role). It costs one GetPublicKey and one
//! Sign request:
//!
//! ```sh
//! LATTICEGATE_AWS_KMS_TEST_KEY=alias/latticegate-test AWS_REGION=eu-west-1 \
//!   cargo test --locked --manifest-path signers/aws-kms/Cargo.toml --test real_kms -- --ignored
//! ```

use std::time::Duration;

use latticegate_aws_kms::AwsKmsSigner;
use latticegate_jose::{AccessClaims, AccessTokenIssuer, Issuer, Verifier, profile};

/// The test's own limit: a call that never ends fails it instead of hanging.
async fn bounded<T>(body: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(120), body)
        .await
        .expect("the test did not finish within 120 s: something it awaited never ended")
}

#[tokio::test]
#[ignore = "opt-in: calls real AWS KMS; set LATTICEGATE_AWS_KMS_TEST_KEY and run with --ignored"]
async fn a_real_kms_key_signs_tokens_that_the_ordinary_verifier_accepts() {
    bounded(async {
    let Ok(key) = std::env::var("LATTICEGATE_AWS_KMS_TEST_KEY") else {
        panic!(
            "set LATTICEGATE_AWS_KMS_TEST_KEY to an ML-DSA key in AWS KMS (alias or key ARN) to \
             run this test; it is skipped otherwise"
        );
    };
    let config = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
    let signer = AwsKmsSigner::new(aws_sdk_kms::Client::new(&config), key)
        .await
        .expect("a signer for the real key");
    let issuer = AccessTokenIssuer::builder()
        .issuer("https://kms-test.latticegate.dev")
        .audience("latticegate-aws-kms-test")
        .signer(signer)
        .build()
        .expect("an issuer");
    let token = issuer
        .sign_async(&AccessClaims::new("real-kms-test"))
        .await
        .expect("a token signed by AWS KMS");
    Verifier::builder()
        .allow(profile::ML_DSA_ALL)
        .issuer(Issuer::new("https://kms-test.latticegate.dev").key_set(issuer.jwk_set()))
        .audience("latticegate-aws-kms-test")
        .require_type("at+jwt")
        .build()
        .expect("a verifier")
        .verify(&token)
        .expect("the ordinary verifier accepts it");
})
    .await;
}
