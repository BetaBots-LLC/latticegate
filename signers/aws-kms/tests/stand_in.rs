//! `AwsKmsSigner` against the local stand-in for AWS KMS
//! (tools/kms-stand-in), with the real AWS SDK client: tokens that verify,
//! the key read once and signed with by its ARN, every misbehaviour of the
//! service ending in a typed error and no token, the size limit of a RAW
//! message, and the checks made when the signer is made. The same cases as
//! packages/aws-kms/test/aws-kms.test.ts.

mod common;

use std::time::{Duration, Instant};

use common::StandIn;
use latticegate_aws_kms::{AwsKmsSigner, MAX_MESSAGE_LEN};
use latticegate_jose::{
    AccessClaims, AccessTokenIssuer, Algorithm, Error, ErrorKind, Issuer, Signer, Verifier, profile,
};

const ISSUER: &str = "https://id.example.com";
const AUDIENCE: &str = "orders-api";

async fn issuer_for(
    stand_in: &StandIn,
    alias: &str,
    attempts: u32,
    timeout: Option<Duration>,
) -> AccessTokenIssuer {
    let signer = AwsKmsSigner::new(stand_in.client_with(attempts), format!("alias/{alias}"))
        .await
        .expect("a signer");
    let mut builder = AccessTokenIssuer::builder()
        .issuer(ISSUER)
        .audience(AUDIENCE)
        .signer(signer);
    if let Some(timeout) = timeout {
        builder = builder.signer_timeout(timeout);
    }
    builder.build().expect("an issuer")
}

fn verify(issuer: &AccessTokenIssuer, token: &str) -> Result<(), Error> {
    Verifier::builder()
        .allow(profile::ML_DSA_ALL)
        .issuer(Issuer::new(ISSUER).key_set(issuer.jwk_set()))
        .audience(AUDIENCE)
        .require_type("at+jwt")
        .build()?
        .verify(token)
        .map(|_| ())
}

/// The error of signing through the stand-in key `alias`, checked for what
/// every message must not contain: the key ARN and the account.
async fn failure(stand_in: &StandIn, alias: &str, attempts: u32) -> Error {
    let issuer = issuer_for(stand_in, alias, attempts, None).await;
    let error = issuer
        .sign_async(&AccessClaims::new("u"))
        .await
        .expect_err("no token");
    let message = error.to_string();
    assert!(!message.contains("arn:aws"), "{message}");
    assert!(!message.contains(&stand_in.account), "{message}");
    error
}

#[tokio::test]
async fn tokens_verify_and_the_message_is_signed_raw_by_the_keys_arn() {
    common::bounded(async {
        let stand_in = StandIn::start();
        for (alias, algorithm) in [
            ("latticegate-44", Algorithm::MlDsa44),
            ("latticegate-65", Algorithm::MlDsa65),
            ("latticegate-87", Algorithm::MlDsa87),
        ] {
            let signer = AwsKmsSigner::new(stand_in.client(), format!("alias/{alias}"))
                .await
                .expect("a signer");
            assert_eq!(signer.algorithm(), algorithm);
            assert_eq!(signer.max_message_len(), Some(MAX_MESSAGE_LEN));
            let prefix = format!("arn:aws:kms:{}:{}:key/", stand_in.region, stand_in.account);
            assert!(
                signer.key_arn().starts_with(&prefix),
                "{}",
                signer.key_arn()
            );
            let arn = signer.key_arn().to_owned();
            let public = signer.public_key();
            assert_eq!(public.kid(), public.thumbprint());
            let issuer = AccessTokenIssuer::builder()
                .issuer(ISSUER)
                .audience(AUDIENCE)
                .signer(signer)
                .build()
                .expect("an issuer");
            let token = issuer
                .sign_async(&AccessClaims::new("user-123").scope("orders:read"))
                .await
                .expect("a token");
            verify(&issuer, &token).expect("it verifies");
            let requests = stand_in.requests();
            let sign = requests.last().expect("a request");
            assert_eq!(sign["operation"], "Sign");
            assert_eq!(sign["keyId"], arn.as_str());
            assert_eq!(sign["messageType"], "RAW");
            assert_eq!(sign["signingAlgorithm"], "ML_DSA_SHAKE_256");
            assert_eq!(
                sign["messageLength"],
                token.rfind('.').expect("three parts")
            );
        }
    })
    .await;
}

#[tokio::test]
async fn a_kid_of_ones_own_names_the_key() {
    common::bounded(async {
        let stand_in = StandIn::start();
        let signer = AwsKmsSigner::builder(stand_in.client(), "alias/latticegate-65")
            .kid("kms-1")
            .build()
            .await
            .expect("a signer");
        let issuer = AccessTokenIssuer::builder()
            .issuer(ISSUER)
            .audience(AUDIENCE)
            .signer(signer)
            .build()
            .expect("an issuer");
        assert_eq!(issuer.key_id(), "kms-1");
    })
    .await;
}

#[tokio::test]
async fn an_alias_pointed_elsewhere_does_not_change_the_key_it_signs_with() {
    common::bounded(async {
        let stand_in = StandIn::start();
        let issuer = issuer_for(&stand_in, "repointed", 3, None).await;
        let token = issuer
            .sign_async(&AccessClaims::new("u"))
            .await
            .expect("a token");
        verify(&issuer, &token).expect("it verifies");
    })
    .await;
}

#[tokio::test]
async fn every_wrong_answer_of_the_service_is_refused_with_no_token() {
    common::bounded(async {
    let stand_in = StandIn::start();
    for alias in [
        "wrong-signature",
        "other-key",
        "truncated",
        "over-long",
        "changes-key",
    ] {
        let error = failure(&stand_in, alias, 3).await;
        assert!(
            matches!(error, Error::SignerSignatureInvalid(_)),
            "{alias}: {error:?}"
        );
        assert_eq!(error.kind(), ErrorKind::Configuration);
    }
    let error = failure(&stand_in, "wrong-algorithm", 3).await;
    assert!(
        matches!(&error, Error::SignerSignatureInvalid(what) if what.contains("ECDSA_SHA_256")),
        "{error:?}"
    );
    let error = failure(&stand_in, "other-arn", 3).await;
    assert!(
        matches!(&error, Error::SignerSignatureInvalid(what) if what.contains("another key than the one read at start-up")),
        "{error:?}"
    );
})
    .await;
}

#[tokio::test]
async fn refusals_and_outages_of_the_service_keep_their_meaning() {
    common::bounded(async {
        let stand_in = StandIn::start();
        for (alias, code) in [
            ("disabled-later", "DisabledException"),
            ("pending-deletion-later", "KMSInvalidStateException"),
            ("access-denied-later", "AccessDeniedException"),
        ] {
            let error = failure(&stand_in, alias, 3).await;
            let expected = format!("AWS KMS Sign failed with {code} (HTTP 400)");
            assert!(
                matches!(&error, Error::SignerRefused(what) if what.contains(&expected)),
                "{error:?}"
            );
            assert_eq!(error.kind(), ErrorKind::Configuration);
        }
        for (alias, code) in [
            ("throttled", "ThrottlingException"),
            ("internal-error", "KMSInternalException"),
        ] {
            let error = failure(&stand_in, alias, 1).await;
            let expected = format!("AWS KMS Sign failed with {code}");
            assert!(
                matches!(&error, Error::SignerUnavailable(what) if what.contains(&expected)),
                "{error:?}"
            );
            assert_eq!(error.kind(), ErrorKind::Unavailable);
        }
    })
    .await;
}

#[tokio::test]
async fn a_slow_answer_ends_at_the_issuers_signer_timeout() {
    common::bounded(async {
        let stand_in = StandIn::start();
        let issuer = issuer_for(&stand_in, "slow", 1, Some(Duration::from_millis(500))).await;
        let started = Instant::now();
        let error = issuer
            .sign_async(&AccessClaims::new("u"))
            .await
            .expect_err("no token");
        assert!(
            matches!(&error, Error::SignerUnavailable(what) if what.contains("500 ms")),
            "{error:?}"
        );
        assert!(started.elapsed() < Duration::from_millis(2500));
    })
    .await;
}

#[tokio::test]
async fn a_signing_input_over_4096_bytes_is_refused_before_it_is_sent_as_kms_would_refuse_it() {
    common::bounded(async {
    let stand_in = StandIn::start();
    let signer = AwsKmsSigner::new(stand_in.client(), "alias/latticegate-65")
        .await
        .expect("a signer");
    let direct = signer.clone();
    let issuer = AccessTokenIssuer::builder()
        .issuer(ISSUER)
        .audience(AUDIENCE)
        .signer(signer)
        .build()
        .expect("an issuer");
    let before = stand_in.requests().len();
    // About 8.6 KB of token, under the verifiers' 16 KiB; over 4096 bytes of signing input.
    let claims = AccessClaims::new("u").with("profile", "x".repeat(3500));
    let error = issuer.sign_async(&claims).await.expect_err("no token");
    assert!(
        matches!(&error, Error::Configuration(what) if what.contains("4096 bytes the signer signs whole")),
        "{error:?}"
    );
    assert_eq!(stand_in.requests().len(), before, "nothing was sent");
    // KMS itself refuses a longer message, and signs one of exactly 4096 bytes.
    let refused = direct
        .sign(&[b'.'; MAX_MESSAGE_LEN + 1])
        .await
        .expect_err("refused");
    assert!(
        format!("{refused:?}").contains("ValidationException"),
        "{refused:?}"
    );
    let signature = direct.sign(&[b'.'; MAX_MESSAGE_LEN]).await.expect("signed");
    assert_eq!(signature.len(), 3309);
})
    .await;
}

#[tokio::test]
async fn a_key_that_is_not_an_ml_dsa_signing_key_is_refused_when_the_signer_is_made() {
    common::bounded(async {
        let stand_in = StandIn::start();
        for alias in ["ecc", "spec-mismatch", "encrypt"] {
            let error = AwsKmsSigner::new(stand_in.client(), format!("alias/{alias}"))
                .await
                .expect_err("refused");
            assert!(
                matches!(error, Error::Configuration(_)),
                "{alias}: {error:?}"
            );
        }
        for (alias, code) in [
            ("no-such-key", "NotFoundException"),
            ("disabled", "DisabledException"),
        ] {
            let error = AwsKmsSigner::new(stand_in.client(), format!("alias/{alias}"))
                .await
                .expect_err("refused");
            let expected = format!("AWS KMS GetPublicKey failed with {code}");
            assert!(
                matches!(&error, Error::SignerRefused(what) if what.contains(&expected)),
                "{error:?}"
            );
        }
        for (kms_key_id, kid) in [("", None), ("alias/latticegate-65", Some(""))] {
            let mut builder = AwsKmsSigner::builder(stand_in.client(), kms_key_id);
            if let Some(kid) = kid {
                builder = builder.kid(kid);
            }
            assert!(matches!(
                builder.build().await,
                Err(Error::Configuration(_))
            ));
        }
    })
    .await;
}

#[tokio::test]
async fn no_answer_at_all_is_unavailable() {
    common::bounded(async {
        // A port nothing listens on.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("an address").port();
        drop(listener);
        let config = aws_sdk_kms::Config::builder()
            .behavior_version(aws_sdk_kms::config::BehaviorVersion::latest())
            .region(aws_sdk_kms::config::Region::new("us-east-1"))
            .endpoint_url(format!("http://127.0.0.1:{port}"))
            .credentials_provider(aws_sdk_kms::config::Credentials::new(
                "AKID", "secret", None, None, "test",
            ))
            .retry_config(aws_sdk_kms::config::retry::RetryConfig::standard().with_max_attempts(1))
            .build();
        let error = AwsKmsSigner::new(
            aws_sdk_kms::Client::from_conf(config),
            "alias/latticegate-65",
        )
        .await
        .expect_err("refused");
        assert!(matches!(error, Error::SignerUnavailable(_)), "{error:?}");
        assert_eq!(error.kind(), ErrorKind::Unavailable);
    })
    .await;
}

#[tokio::test]
async fn a_key_arn_or_key_id_must_be_the_key_that_answers() {
    common::bounded(async {
    let stand_in = StandIn::start();
    let by_alias = AwsKmsSigner::new(stand_in.client(), "alias/latticegate-65")
        .await
        .expect("a signer");
    let arn = by_alias.key_arn().to_owned();
    let by_arn = AwsKmsSigner::new(stand_in.client(), arn.clone())
        .await
        .expect("a signer");
    assert_eq!(by_arn.public_key(), by_alias.public_key());
    let key_id = arn.rsplit('/').next().expect("a key ID").to_owned();
    let by_id = AwsKmsSigner::new(stand_in.client(), key_id)
        .await
        .expect("a signer");
    assert_eq!(by_id.key_arn(), arn);
    let redirected = "00000000-0000-4000-8000-000000000000";
    let redirected_arn = format!(
        "arn:aws:kms:{}:{}:key/{redirected}",
        stand_in.region, stand_in.account
    );
    for kms_key_id in [redirected.to_owned(), redirected_arn] {
        let error = AwsKmsSigner::new(stand_in.client(), kms_key_id)
            .await
            .expect_err("refused");
        assert!(
            matches!(&error, Error::Configuration(what) if what.contains("another key than the key identifier names")),
            "{error:?}"
        );
    }
})
    .await;
}

#[tokio::test]
async fn an_expected_thumbprint_is_checked() {
    common::bounded(async {
    let stand_in = StandIn::start();
    let found = AwsKmsSigner::new(stand_in.client(), "alias/latticegate-65")
        .await
        .expect("a signer");
    let thumbprint = found.public_key().thumbprint();
    AwsKmsSigner::builder(stand_in.client(), "alias/latticegate-65")
        .expected_thumbprint(thumbprint.clone())
        .build()
        .await
        .expect("the pinned key");
    let other = AwsKmsSigner::new(stand_in.client(), "alias/latticegate-44")
        .await
        .expect("a signer")
        .public_key()
        .thumbprint();
    let error = AwsKmsSigner::builder(stand_in.client(), "alias/latticegate-65")
        .expected_thumbprint(other)
        .build()
        .await
        .expect_err("refused");
    assert!(
        matches!(&error, Error::Configuration(what) if what.contains(&format!("has the thumbprint {thumbprint}"))),
        "{error:?}"
    );
    let malformed = AwsKmsSigner::builder(stand_in.client(), "alias/latticegate-65")
        .expected_thumbprint("short")
        .build()
        .await;
    assert!(matches!(malformed, Err(Error::Configuration(_))));
})
    .await;
}

#[tokio::test]
async fn a_client_without_credentials_is_unavailable_as_in_typescript() {
    common::bounded(async {
        let stand_in = StandIn::start();
        let config = aws_sdk_kms::Config::builder()
            .behavior_version(aws_sdk_kms::config::BehaviorVersion::latest())
            .region(aws_sdk_kms::config::Region::new(stand_in.region.clone()))
            .endpoint_url(&stand_in.endpoint)
            .retry_config(aws_sdk_kms::config::retry::RetryConfig::standard().with_max_attempts(1))
            .build();
        let error = AwsKmsSigner::new(
            aws_sdk_kms::Client::from_conf(config),
            "alias/latticegate-65",
        )
        .await
        .expect_err("refused");
        assert!(matches!(error, Error::SignerUnavailable(_)), "{error:?}");
    })
    .await;
}
