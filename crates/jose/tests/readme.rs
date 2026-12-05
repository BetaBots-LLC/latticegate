//! Keeps the README's size table equal to what `size::jwt_len` computes,
//! and checks that the computed sizes are what signing really produces.

mod common;

use latticegate_jose::jws::Header;
use latticegate_jose::{Algorithm, Audience, Claims, size};

/// A typical OpenID Connect ID token payload (about 360 bytes of JSON), the
/// shape used in this project's research (docs/research/06, Section 2.2).
fn oidc_claims() -> Claims {
    Claims {
        iss: Some("https://id.example.com".into()),
        sub: Some("248289761001".into()),
        aud: Some(Audience::One("s6BhdRkqt3".into())),
        exp: Some(1_796_342_700),
        nbf: Some(1_796_342_400),
        iat: Some(1_796_342_400),
        jti: Some("7f3c1b2e-9a4d-4c6b-8e21-5d0f3a9b7c11".into()),
        ..Claims::default()
    }
    .with("scope", "openid profile email orders:read")
    .with("sid", "08a5019c-17e1-4977-8f42-65a12843ea02")
    .with("email", "jane.doe@example.com")
    .with("name", "Jane Doe")
    .with("auth_time", 1_796_342_390)
    .with("azp", "s6BhdRkqt3")
}

/// The header every row uses: alg, a 43-character kid (the length of an
/// RFC 7638 SHA-256 thumbprint) and typ.
fn header() -> Header {
    Header::jwt().with_key_id("x".repeat(43))
}

fn table() -> String {
    let claims = oidc_claims();
    let payload = serde_json::to_vec(&claims).expect("JSON").len();
    let mut out = String::new();
    out.push_str("| Algorithm | Signature | Public key | JWT | `Authorization: Bearer` header | Fits a 4096-byte cookie |\n");
    out.push_str("| --- | ---: | ---: | ---: | ---: | --- |\n");
    for (alg, public) in [
        (Algorithm::Es256, 64),
        (Algorithm::MlDsa44, 1312),
        (Algorithm::MlDsa65, 1952),
        (Algorithm::MlDsa87, 2592),
    ] {
        let jwt = size::jwt_len(alg, &header(), &claims).expect("size");
        let signature = alg.signature_len().expect("fixed length");
        let bearer = "Authorization: Bearer ".len() + jwt;
        let fits = if jwt <= 4096 { "yes" } else { "**no**" };
        out.push_str(&format!(
            "| {alg} | {signature} B | {public} B | {jwt} B | {bearer} B | {fits} |\n"
        ));
    }
    out.push_str(&format!(
        "\nComputed by `size::jwt_len` for a {payload}-byte OIDC claims set and the header \
         `{{\"alg\", \"kid\" (43 characters), \"typ\": \"JWT\"}}`; `tests/readme.rs` checks this table.\n"
    ));
    out
}

#[test]
fn readme_size_table_is_current() {
    let readme = include_str!("../README.md");
    let table = table();
    assert!(
        readme.contains(&table),
        "README.md size table is out of date; expected:\n{table}"
    );
}

#[test]
fn computed_sizes_match_real_tokens() {
    for alg in Algorithm::POST_QUANTUM {
        let key = common::key(alg, 1).with_kid("x".repeat(43));
        let token = key.sign_jwt(&oidc_claims()).expect("sign");
        assert_eq!(
            token.len(),
            size::jwt_len(alg, &header(), &oidc_claims()).expect("size")
        );
        assert_eq!(token.len(), key.jwt_len(&oidc_claims()).expect("size"));
    }
    // RSA and a key-supplied kid cannot be sized without more information.
    assert!(size::jwt_len(Algorithm::Rs256, &header(), &oidc_claims()).is_err());
    assert!(size::jwt_len(Algorithm::MlDsa65, &Header::jwt(), &oidc_claims()).is_err());
    assert_eq!(size::rsa_signature_len(2048), 256);
    assert_eq!(size::compact_len(0, 0, 0), Some(2));
}

#[test]
fn size_functions_report_overflow_instead_of_wrapping() {
    // A wrapped length could pass a size-limit check; these must not.
    assert_eq!(size::compact_len(usize::MAX, 0, 0), None);
    assert_eq!(size::compact_len(0, usize::MAX, 0), None);
    assert_eq!(size::compact_len(0, 0, usize::MAX), None);
    assert_eq!(size::compact_len(usize::MAX / 2, usize::MAX / 2, 0), None);
    let header = Header::jwt().with_key_id("k");
    let outcome = size::jws_len(Algorithm::MlDsa65, &header, usize::MAX);
    assert!(
        matches!(outcome, Err(latticegate_jose::Error::Configuration(_))),
        "{outcome:?}"
    );
}
