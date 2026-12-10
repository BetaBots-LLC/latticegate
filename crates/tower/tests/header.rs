//! Bearer extraction through the layer (RFC 6750, Section 2.1; RFC 9110,
//! Sections 5.3, 5.5, 11.1 and 11.6.2): every refusal is answered by the
//! layer, with the right challenge, without calling the service.

mod common;

use common::{Calls, Rejections, assert_status, header, request, send, static_layer, valid_token};
use http::{HeaderValue, Request, StatusCode};
use latticegate_tower::{MalformedCredentials, Rejection};

#[tokio::test]
async fn no_authorization_header_is_a_bare_bearer_challenge() {
    let rejections = Rejections::default();
    let calls = Calls::default();
    let response = send(&static_layer(&rejections), &calls, request(None)).await;
    assert_status(&response, StatusCode::UNAUTHORIZED);
    // RFC 6750, Section 3.1: no error code when no credentials were sent.
    assert_eq!(header(&response, "www-authenticate"), Some("Bearer"));
    assert_eq!(header(&response, "cache-control"), Some("no-store"));
    // The body of every latticegate middleware: it never says why.
    assert_eq!(
        header(&response, "content-type"),
        Some("application/json; charset=utf-8")
    );
    assert_eq!(
        response.body(),
        r#"{"error":"unauthorized","message":"Authentication required."}"#
    );
    assert_eq!(calls.count(), 0);
    assert!(matches!(rejections.last(), Rejection::MissingCredentials));
}

#[tokio::test]
async fn another_scheme_is_treated_as_no_bearer_credentials() {
    let rejections = Rejections::default();
    let calls = Calls::default();
    let layer = static_layer(&rejections);
    for value in [
        "Basic dXNlcjpwYXNz",
        "DPoP eyJhbGciOiJNTC1EU0EtNjUifQ.e30.c2ln",
        "Token abc",
        "Bearerabc",
    ] {
        let response = send(&layer, &calls, request(Some(value))).await;
        assert_status(&response, StatusCode::UNAUTHORIZED);
        assert_eq!(
            header(&response, "www-authenticate"),
            Some("Bearer"),
            "{value}"
        );
        assert!(
            matches!(rejections.last(), Rejection::OtherScheme),
            "{value}"
        );
    }
    assert_eq!(calls.count(), 0);
}

#[tokio::test]
async fn the_scheme_is_case_insensitive() {
    let rejections = Rejections::default();
    let calls = Calls::default();
    let layer = static_layer(&rejections);
    let token = valid_token();
    for scheme in ["Bearer", "bearer", "BEARER", "bEaReR"] {
        let response = send(&layer, &calls, request(Some(&format!("{scheme} {token}")))).await;
        assert_status(&response, StatusCode::OK);
    }
    // 1*SP between scheme and token, and optional whitespace around the
    // field value (RFC 9110, Section 5.5).
    for value in [format!("Bearer   {token}"), format!(" \tBearer {token} \t")] {
        assert_status(
            &send(&layer, &calls, request(Some(&value))).await,
            StatusCode::OK,
        );
    }
    assert_eq!(calls.count(), 6);
    assert!(rejections.all().is_empty());
}

async fn assert_invalid_request(value: &[u8], expected: MalformedCredentials) {
    let rejections = Rejections::default();
    let calls = Calls::default();
    let mut request = request(None);
    request.headers_mut().insert(
        http::header::AUTHORIZATION,
        HeaderValue::from_bytes(value).expect("bytes a client can send"),
    );
    let response = send(&static_layer(&rejections), &calls, request).await;
    assert_status(&response, StatusCode::BAD_REQUEST);
    assert_eq!(
        header(&response, "www-authenticate"),
        Some(r#"Bearer error="invalid_request""#)
    );
    assert_eq!(
        response.body(),
        r#"{"error":"invalid_request","message":"Bad request."}"#
    );
    assert_eq!(calls.count(), 0, "{value:?}");
    match rejections.last() {
        Rejection::MalformedCredentials(why) => assert_eq!(why, expected, "{value:?}"),
        other => panic!("{value:?}: {other:?}"),
    }
}

#[tokio::test]
async fn empty_tokens_are_refused() {
    for value in [&b"Bearer"[..], b"Bearer ", b"bearer    "] {
        assert_invalid_request(value, MalformedCredentials::EmptyToken).await;
    }
}

#[tokio::test]
async fn whitespace_inside_the_token_is_refused() {
    let token = valid_token();
    let (head, tail) = token.split_at(100);
    for value in [
        format!("Bearer {head} {tail}"),
        format!("Bearer {head}\t{tail}"),
        format!("Bearer\t{token}"),
        format!("Bearer {token} extra"),
    ] {
        assert_invalid_request(value.as_bytes(), MalformedCredentials::WhitespaceInToken).await;
    }
}

#[tokio::test]
async fn non_ascii_and_non_utf8_values_are_refused() {
    let token = valid_token();
    for value in [
        format!("Bearer {token}\u{e9}").into_bytes(),
        [b"Bearer ".as_slice(), &[0xff, 0xfe], token.as_bytes()].concat(),
        [b"Bearer ".as_slice(), token.as_bytes(), &[0x80]].concat(),
    ] {
        assert_invalid_request(&value, MalformedCredentials::NotVisibleAscii).await;
    }
}

#[tokio::test]
async fn characters_outside_b64token_are_refused() {
    for value in [
        &b"Bearer a,b"[..],
        b"Bearer token=\"abc\"",
        b"Bearer abc;def",
        b"Bearer ====",
        b"Bearer a=b.c",
    ] {
        assert_invalid_request(value, MalformedCredentials::InvalidCharacter).await;
    }
}

#[tokio::test]
async fn two_authorization_headers_are_refused_even_if_both_are_valid() {
    let rejections = Rejections::default();
    let calls = Calls::default();
    let token = valid_token();
    let request = Request::builder()
        .header("authorization", format!("Bearer {token}"))
        .header("authorization", format!("Bearer {token}"))
        .body(String::new())
        .expect("request");
    let response = send(&static_layer(&rejections), &calls, request).await;
    assert_status(&response, StatusCode::BAD_REQUEST);
    assert_eq!(calls.count(), 0);
    assert!(matches!(
        rejections.last(),
        Rejection::MalformedCredentials(MalformedCredentials::MultipleAuthorizationHeaders)
    ));
}

#[tokio::test]
async fn a_token_in_the_query_string_is_ignored() {
    let rejections = Rejections::default();
    let calls = Calls::default();
    let request = Request::builder()
        .uri(format!("/orders?access_token={}", valid_token()))
        .body(String::new())
        .expect("request");
    let response = send(&static_layer(&rejections), &calls, request).await;
    assert_status(&response, StatusCode::UNAUTHORIZED);
    assert_eq!(calls.count(), 0);
}

#[tokio::test]
async fn very_long_values_are_refused_before_any_decoding() {
    let rejections = Rejections::default();
    let calls = Calls::default();
    let layer = static_layer(&rejections);
    // Longer than the verifier's 16 KiB limit, well-formed as a b64token.
    let long = "a".repeat(100_000);
    let response = send(&layer, &calls, request(Some(&format!("Bearer {long}")))).await;
    assert_status(&response, StatusCode::UNAUTHORIZED);
    assert_eq!(
        header(&response, "www-authenticate"),
        Some(r#"Bearer error="invalid_token""#)
    );
    assert!(matches!(
        rejections.last(),
        Rejection::InvalidToken(latticegate_tower::jose::Error::TokenTooLarge { .. })
    ));
    // RFC 9110, Section 5.4: a value longer than the verifier's limit and
    // 64 bytes for the scheme (16,448 bytes) is refused before it is read,
    // whatever it holds, as a token over the limit, as the npm package and
    // the Go middleware refuse it.
    for value in [
        format!("Bearer {long} {long}"),
        format!("Basic {long}"),
        format!("Bearer {}", "a".repeat(16_448 - 7 + 1)),
    ] {
        let response = send(&layer, &calls, request(Some(&value))).await;
        assert_status(&response, StatusCode::UNAUTHORIZED);
        assert!(
            matches!(
                rejections.last(),
                Rejection::InvalidToken(latticegate_tower::jose::Error::TokenTooLarge {
                    len,
                    max: 16_448,
                }) if len == value.len()
            ),
            "{}",
            rejections.last()
        );
    }
    // Within the limit, the value is read: a space inside is malformed.
    let half = "a".repeat(8_000);
    let response = send(
        &layer,
        &calls,
        request(Some(&format!("Bearer {half} {half}"))),
    )
    .await;
    assert_status(&response, StatusCode::BAD_REQUEST);
    assert_eq!(calls.count(), 0);
}

#[tokio::test]
async fn the_length_limit_follows_the_verifiers_token_limit() {
    use latticegate_tower::jose::{Error as JoseError, Issuer, Verifier, profile};
    let rejections = Rejections::default();
    let calls = Calls::default();
    let verifier = Verifier::builder()
        .allow(profile::PQ_WEB)
        .issuer(Issuer::new(common::ISSUER).key(common::issuer_key().verifying_key()))
        .audience(common::AUDIENCE)
        .max_token_len(32_768)
        .build()
        .expect("verifier");
    let layer = latticegate_tower::AuthLayer::builder()
        .verifier(verifier)
        .on_reject(rejections.hook())
        .build()
        .expect("layer");
    // Read, and refused by the verifier as not a JWT.
    let within = format!("Bearer {}", "a".repeat(20_000));
    let response = send(&layer, &calls, request(Some(&within))).await;
    assert_status(&response, StatusCode::UNAUTHORIZED);
    assert!(matches!(
        rejections.last(),
        Rejection::InvalidToken(JoseError::Malformed(_))
    ));
    // Not read: longer than 32,768 bytes and 64.
    let beyond = format!("Bearer {}", "a".repeat(32_768 + 64));
    send(&layer, &calls, request(Some(&beyond))).await;
    assert!(matches!(
        rejections.last(),
        Rejection::InvalidToken(JoseError::TokenTooLarge { max: 32_832, .. })
    ));
    assert_eq!(calls.count(), 0);
}
