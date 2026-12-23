//! Verification through the layer: every refusal is the verifier's (or the
//! scope check's), answered by the layer without calling the service; a
//! success puts the verified token in the request extensions.

mod common;

use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use common::{
    AUDIENCE, Calls, ISSUER, Rejections, assert_status, b64, bearer, claims, expired_claims,
    header, issuer_key, key, send, sign, sign_typed, static_layer, unsigned_token, valid_token,
};
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use latticegate_tower::jose::jws::Header;
use latticegate_tower::jose::{
    Algorithm, Claims, Error as JoseError, Issuer, JwkSet, MigrationPhase, Verifier, profile,
};
use latticegate_tower::{AuthLayer, AuthLayerBuilder, ConfigError, Rejection, VerifiedToken};
use serde::Deserialize;
use tower::{Layer, Service, ServiceExt};

fn builder() -> AuthLayerBuilder {
    AuthLayer::builder()
        .issuer(ISSUER)
        .audience(AUDIENCE)
        .key(issuer_key().verifying_key())
}

async fn refused(layer: &AuthLayer, rejections: &Rejections, token: &str) -> JoseError {
    let calls = Calls::default();
    let response = send(layer, &calls, bearer(token)).await;
    assert_status(&response, StatusCode::UNAUTHORIZED);
    assert_eq!(
        header(&response, "www-authenticate"),
        Some(r#"Bearer error="invalid_token""#)
    );
    assert_eq!(
        response.body(),
        r#"{"error":"invalid_token","message":"The access token is not valid."}"#,
        "the body never says why"
    );
    assert_eq!(calls.count(), 0, "the service is never called on failure");
    match rejections.last() {
        Rejection::InvalidToken(error) => error,
        other => panic!("expected InvalidToken, got {other:?}"),
    }
}

#[tokio::test]
async fn a_valid_token_reaches_the_service_with_its_claims() {
    let rejections = Rejections::default();
    let calls = Calls::default();
    let layer = static_layer(&rejections);
    let response = send(&layer, &calls, bearer(&valid_token())).await;
    assert_status(&response, StatusCode::OK);
    assert_eq!(
        response.body(),
        &format!("user-123|ML-DSA-65|{}|true", issuer_key().kid())
    );
    assert_eq!(calls.count(), 1);
    assert!(rejections.all().is_empty());

    let verified = layer
        .authenticate(bearer(&valid_token()).headers())
        .await
        .expect("valid");
    assert_eq!(verified.claims.sub.as_deref(), Some("user-123"));
    assert_eq!(verified.algorithm, Algorithm::MlDsa65);
    assert!(verified.post_quantum);
    assert_eq!(verified.issuer, ISSUER);
    assert_eq!(verified.key_id.as_deref(), Some(issuer_key().kid()));
}

#[tokio::test]
async fn a_tampered_token_is_refused() {
    let rejections = Rejections::default();
    let layer = static_layer(&rejections);
    let token = valid_token();
    let mut parts: Vec<String> = token.split('.').map(str::to_owned).collect();
    // A different subject under the original signature.
    let forged_claims = serde_json::to_vec(&Claims {
        sub: Some("admin".into()),
        ..claims()
    })
    .expect("json");
    parts[1] = b64(&forged_claims);
    let forged = parts.join(".");
    assert_eq!(
        refused(&layer, &rejections, &forged).await,
        JoseError::InvalidSignature
    );
    // One flipped bit in the signature.
    let mut bytes = token.into_bytes();
    let last = bytes.len() - 10;
    bytes[last] = if bytes[last] == b'A' { b'B' } else { b'A' };
    let flipped = String::from_utf8(bytes).expect("ascii");
    assert_eq!(
        refused(&layer, &rejections, &flipped).await,
        JoseError::InvalidSignature
    );
}

#[tokio::test]
async fn audience_issuer_and_expiry_come_from_the_configuration() {
    let rejections = Rejections::default();
    let layer = static_layer(&rejections);
    let key = issuer_key();

    let other_audience = sign(&key, &Claims::new(ISSUER, "user-123", "billing-api"));
    assert_eq!(
        refused(&layer, &rejections, &other_audience).await,
        JoseError::AudienceMismatch
    );

    let other_issuer = sign(
        &key,
        &Claims::new("https://evil.example", "user-123", AUDIENCE),
    );
    assert!(matches!(
        refused(&layer, &rejections, &other_issuer).await,
        JoseError::UnknownIssuer { .. }
    ));

    let expired = sign(&key, &expired_claims(120));
    assert!(matches!(
        refused(&layer, &rejections, &expired).await,
        JoseError::Expired { .. }
    ));

    // A key the issuer does not have.
    let stranger = sign(&common::key(Algorithm::MlDsa65, 9), &claims());
    assert!(matches!(
        refused(&layer, &rejections, &stranger).await,
        JoseError::KeyNotFound { .. }
    ));
}

#[tokio::test]
async fn access_tokens_are_required_by_default() {
    let rejections = Rejections::default();
    let layer = static_layer(&rejections);
    let calls = Calls::default();
    let key = issuer_key();
    // An ID token, or any JWT that is not typed as an access token, is not
    // one (RFC 9068; RFC 8725, Section 3.11).
    let untyped = key
        .sign_jwt_with_header(&Header::new(), &claims())
        .expect("sign");
    for token in [
        sign_typed(&key, "JWT", &claims()),
        sign_typed(&key, "id_token+jwt", &claims()),
        untyped.clone(),
    ] {
        assert_eq!(
            refused(&layer, &rejections, &token).await,
            JoseError::TypeMismatch
        );
        // The hook gets a reason that says what to do, the safe way first:
        // the issuer issues an access token; the layer changes only if its
        // own configuration is wrong, and the check is never switched off.
        let reason = rejections.last().to_string();
        assert!(
            reason.contains("at+jwt")
                && reason.contains("the issuer must issue")
                && reason.contains("require_type")
                && reason.contains("only if this service's configuration is the mistake")
                && !reason.contains("any_type"),
            "{reason}"
        );
    }
    for typ in ["at+jwt", "AT+JWT", "application/at+jwt"] {
        let token = sign_typed(&key, typ, &claims());
        assert_status(&send(&layer, &calls, bearer(&token)).await, StatusCode::OK);
    }
    // Another type, by name.
    let id_tokens = builder()
        .require_type("JWT")
        .on_reject(rejections.hook())
        .build()
        .expect("build");
    let token = sign_typed(&key, "JWT", &claims());
    assert_status(
        &send(&id_tokens, &calls, bearer(&token)).await,
        StatusCode::OK,
    );
    assert_eq!(
        refused(&id_tokens, &rejections, &sign(&key, &claims())).await,
        JoseError::TypeMismatch
    );
    // Any type, by the opt-out.
    let any = builder().any_type().build().expect("build");
    for token in [
        untyped,
        sign_typed(&key, "JWT", &claims()),
        sign(&key, &claims()),
    ] {
        assert_status(&send(&any, &calls, bearer(&token)).await, StatusCode::OK);
    }
}

#[tokio::test]
async fn classical_algorithms_and_none_are_refused() {
    let rejections = Rejections::default();
    let layer = static_layer(&rejections);
    let kid = issuer_key().kid().to_owned();
    for alg in [
        "ES256",
        "RS256",
        "EdDSA",
        "Ed25519",
        "PS256",
        "HS256",
        "none",
        "ML-DSA-87",
    ] {
        let token = unsigned_token(&format!(r#"{{"alg":"{alg}","kid":"{kid}","typ":"JWT"}}"#));
        let error = refused(&layer, &rejections, &token).await;
        assert!(
            matches!(error, JoseError::AlgorithmNotAllowed { .. }),
            "{alg}: {error:?}"
        );
    }
    // `none` with an empty signature, the classic form.
    let claims_json = serde_json::to_vec(&claims()).expect("json");
    let none = format!("{}.{}.", b64(br#"{"alg":"none"}"#), b64(&claims_json));
    assert!(matches!(
        refused(&layer, &rejections, &none).await,
        JoseError::AlgorithmNotAllowed { .. }
    ));
}

/// Found by the `bearer` fuzz target (fuzz/): an unsigned token whose `typ`
/// has a multi-byte character across its 13th byte panicked the verifier
/// inside the layer. It is refused as an invalid token (401).
#[tokio::test]
async fn a_typ_with_a_multibyte_character_at_the_prefix_boundary_is_refused() {
    let rejections = Rejections::default();
    let layer = static_layer(&rejections);
    let token = unsigned_token(r#"{"alg":"ML-DSA-65","typ":"fuzz-MLRRRRӾ"}"#);
    assert_eq!(
        refused(&layer, &rejections, &token).await,
        JoseError::TypeMismatch
    );
    let token = unsigned_token("{\"alg\":\"ML-DSA-65\",\"typ\":\"aaaaaaaaaaa\u{e9}\"}");
    assert_eq!(
        refused(&layer, &rejections, &token).await,
        JoseError::TypeMismatch
    );
}

#[tokio::test]
async fn the_allow_list_is_pq_web_unless_set() {
    let rejections = Rejections::default();
    let k87 = key(Algorithm::MlDsa87, 3);
    let k44 = key(Algorithm::MlDsa44, 4);
    // Default PQ_WEB: ML-DSA-44 accepted, ML-DSA-87 not.
    let layer = AuthLayer::builder()
        .issuer(ISSUER)
        .audience(AUDIENCE)
        .key(k87.verifying_key())
        .key(k44.verifying_key())
        .on_reject(rejections.hook())
        .build()
        .expect("build");
    let calls = Calls::default();
    assert_status(
        &send(&layer, &calls, bearer(&sign(&k44, &claims()))).await,
        StatusCode::OK,
    );
    assert!(matches!(
        refused(&layer, &rejections, &sign(&k87, &claims())).await,
        JoseError::AlgorithmNotAllowed { .. }
    ));
    // CNSA2: only ML-DSA-87.
    let cnsa = AuthLayer::builder()
        .issuer(ISSUER)
        .audience(AUDIENCE)
        .allow(profile::CNSA2)
        .key(k87.verifying_key())
        .on_reject(rejections.hook())
        .build()
        .expect("build");
    assert_status(
        &send(&cnsa, &calls, bearer(&sign(&k87, &claims()))).await,
        StatusCode::OK,
    );
    assert!(matches!(
        refused(&cnsa, &rejections, &valid_token()).await,
        JoseError::AlgorithmNotAllowed { .. }
    ));
}

#[tokio::test]
async fn missing_scopes_are_403_with_the_required_scope() {
    let rejections = Rejections::default();
    let layer = builder()
        .require_scopes(["orders:read", "orders:write"])
        .on_reject(rejections.hook())
        .build()
        .expect("build");
    let key = issuer_key();
    for (scope, missing) in [
        (None, vec!["orders:read", "orders:write"]),
        (Some("orders:read"), vec!["orders:write"]),
        (Some("orders:readx orders:write"), vec!["orders:read"]),
        (Some("ORDERS:READ orders:write"), vec!["orders:read"]),
    ] {
        let calls = Calls::default();
        let mut claims = claims();
        if let Some(scope) = scope {
            claims = claims.with("scope", scope);
        }
        let response = send(&layer, &calls, bearer(&sign(&key, &claims))).await;
        assert_status(&response, StatusCode::FORBIDDEN);
        assert_eq!(
            header(&response, "www-authenticate"),
            Some(r#"Bearer error="insufficient_scope", scope="orders:read orders:write""#)
        );
        assert_eq!(
            response.body(),
            r#"{"error":"insufficient_scope","message":"The access token does not allow this request."}"#
        );
        assert_eq!(calls.count(), 0);
        match rejections.last() {
            Rejection::InsufficientScope { missing: got, .. } => assert_eq!(got, missing),
            other => panic!("{other:?}"),
        }
    }
    // All scopes, in any order, among others.
    let calls = Calls::default();
    let token = sign(
        &key,
        &claims().with("scope", "profile orders:write orders:read"),
    );
    assert_status(&send(&layer, &calls, bearer(&token)).await, StatusCode::OK);
    let verified = layer
        .authenticate(bearer(&token).headers())
        .await
        .expect("ok");
    assert!(verified.has_scope("orders:read") && verified.has_scope("profile"));
    assert!(!verified.has_scope("orders"));
    // A scope claim that is not a string is an invalid token when scopes
    // are required (RFC 9068, Section 2.2.3).
    let array = sign(
        &key,
        &claims().with("scope", vec!["orders:read", "orders:write"]),
    );
    assert!(matches!(
        refused(&layer, &rejections, &array).await,
        JoseError::InvalidClaim(_)
    ));
    // An invalid token is 401, not 403, even without the scopes.
    let expired = sign(&key, &expired_claims(120));
    assert!(matches!(
        refused(&layer, &rejections, &expired).await,
        JoseError::Expired { .. }
    ));
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
struct OrderClaims {
    sub: String,
    tenant: String,
    #[serde(default)]
    scope: Option<String>,
}

#[tokio::test]
async fn typed_claims_come_from_verify_as() {
    let rejections = Rejections::default();
    let layer = builder()
        .claims::<OrderClaims>()
        .require_scopes(["orders:read"])
        .on_reject(rejections.hook())
        .build()
        .expect("build");
    let key = issuer_key();
    let token = sign(
        &key,
        &claims().with("tenant", "acme").with("scope", "orders:read"),
    );
    let verified = layer
        .authenticate(bearer(&token).headers())
        .await
        .expect("ok");
    assert_eq!(
        verified.claims,
        OrderClaims {
            sub: "user-123".into(),
            tenant: "acme".into(),
            scope: Some("orders:read".into()),
        }
    );
    // The typed token is what the service finds in the extensions.
    let service = layer.layer(tower::service_fn(|request: Request<String>| async move {
        let tenant = request
            .extensions()
            .get::<VerifiedToken<OrderClaims>>()
            .map(|token| token.claims.tenant.clone())
            .unwrap_or_default();
        Ok::<_, Infallible>(Response::new(tenant))
    }));
    let response = service.oneshot(bearer(&token)).await.expect("infallible");
    assert_eq!(response.body(), "acme");
    // Claims that do not fit the type are refused as invalid.
    let no_tenant = sign(&key, &claims().with("scope", "orders:read"));
    let error = layer
        .authenticate(bearer(&no_tenant).headers())
        .await
        .expect_err("no tenant");
    assert!(matches!(
        error,
        Rejection::InvalidToken(JoseError::InvalidClaim(_))
    ));
}

#[tokio::test]
async fn a_caller_built_verifier_is_used_as_is() {
    let k1 = issuer_key();
    let k2 = key(Algorithm::MlDsa65, 2);
    let verifier = Verifier::builder()
        .allow(profile::PQ_WEB)
        .issuer(Issuer::new(ISSUER).key(k1.verifying_key()))
        .issuer(Issuer::new("https://other.example").key(k2.verifying_key()))
        .audience(AUDIENCE)
        .build()
        .expect("verifier");
    let layer = AuthLayer::builder()
        .verifier(verifier)
        .build()
        .expect("build");
    let calls = Calls::default();
    for token in [
        sign(&k1, &claims()),
        sign(&k2, &Claims::new("https://other.example", "u", AUDIENCE)),
    ] {
        assert_status(&send(&layer, &calls, bearer(&token)).await, StatusCode::OK);
    }
}

#[tokio::test]
async fn static_jwk_sets_work_too() {
    let set = JwkSet::from_json(&common::jwks_json(&[&issuer_key()])).expect("set");
    let layer = AuthLayer::builder()
        .issuer(ISSUER)
        .audience(AUDIENCE)
        .key_set(set)
        .build()
        .expect("build");
    let calls = Calls::default();
    assert_status(
        &send(&layer, &calls, bearer(&valid_token())).await,
        StatusCode::OK,
    );
}

fn config_error(builder: AuthLayerBuilder) -> String {
    match builder.build() {
        Ok(_) => panic!("must not build"),
        Err(error) => error.to_string(),
    }
}

#[test]
fn configurations_that_contradict_themselves_do_not_build() {
    let pk = || issuer_key().verifying_key();
    let pq_verifier = || {
        Verifier::builder()
            .allow(profile::PQ_WEB)
            .issuer(Issuer::new(ISSUER).key(pk()))
            .audience(AUDIENCE)
            .build()
            .expect("verifier")
    };
    let cases: Vec<(AuthLayerBuilder, &str)> = vec![
        (
            AuthLayer::builder().issuer(ISSUER).audience(AUDIENCE),
            "no keys",
        ),
        (
            AuthLayer::builder().audience(AUDIENCE).key(pk()),
            "no issuer",
        ),
        (
            builder().issuer("https://second.example"),
            "more than one issuer",
        ),
        (AuthLayer::builder().issuer(ISSUER).key(pk()), "no audience"),
        (
            AuthLayer::builder().issuer("").audience(AUDIENCE).key(pk()),
            "the issuer name is empty: pass the iss",
        ),
        (
            AuthLayer::builder().issuer(ISSUER).audience("").key(pk()),
            "the audience is empty: pass this service's name",
        ),
        (builder().audience(""), "the audience is empty"),
        (
            builder().any_audience(),
            "both .audience(..) and .any_audience()",
        ),
        (builder().allow(&[]), "no algorithms are allowed"),
        (
            builder().allow(&[Algorithm::Es256]),
            "ES256 is quantum-vulnerable; latticegate-tower admits post-quantum",
        ),
        (
            builder().allow(&[Algorithm::MlDsa65, Algorithm::Rs256]),
            "RS256 is quantum-vulnerable; latticegate-tower admits post-quantum",
        ),
        (builder().leeway(-1), "must not be negative"),
        (
            builder().require_type("JWT").any_type(),
            "both .require_type(..) and .any_type()",
        ),
        (
            AuthLayer::builder().verifier(pq_verifier()).any_type(),
            "already fixes the token type",
        ),
        (builder().leeway(60_000), "above the maximum"),
        (
            builder().require_scopes(["orders read"]),
            "not a valid scope",
        ),
        (builder().require_scopes([""]), "not a valid scope"),
        (builder().require_scopes(["a\"b"]), "not a valid scope"),
        (
            builder().verifier(pq_verifier()),
            "more than one key source",
        ),
        (
            AuthLayer::builder()
                .verifier(pq_verifier())
                .verifier(pq_verifier()),
            "more than one key source",
        ),
        (
            AuthLayer::builder()
                .verifier(pq_verifier())
                .audience(AUDIENCE),
            "already fixes audience",
        ),
        (
            AuthLayer::builder().verifier(pq_verifier()).issuer(ISSUER),
            "already fixes issuer",
        ),
        (
            AuthLayer::builder()
                .verifier(pq_verifier())
                .require_type("at+jwt")
                .leeway(5),
            "already fixes the token type, leeway",
        ),
        (
            // Keys the allow-list cannot use.
            AuthLayer::builder()
                .issuer(ISSUER)
                .audience(AUDIENCE)
                .key(key(Algorithm::MlDsa87, 5).verifying_key()),
            "has no key for any allowed algorithm",
        ),
    ];
    for (builder, expected) in cases {
        let message = config_error(builder);
        assert!(
            message.contains(expected),
            "{expected:?} not in {message:?}"
        );
    }
}

#[test]
fn a_verifier_that_accepts_classical_tokens_is_refused() {
    // A migration-phase verifier that allows ES256 (with only an ML-DSA
    // key, so it builds without jose's `classical` feature).
    let verifier = Verifier::builder()
        .allow(profile::PQ_WEB)
        .allow(&[Algorithm::Es256])
        .phase(MigrationPhase::AcceptClassicalAndPostQuantum)
        .issuer(Issuer::new(ISSUER).key(issuer_key().verifying_key()))
        .audience(AUDIENCE)
        .build()
        .expect("a migration verifier");
    let error = AuthLayer::builder()
        .verifier(verifier)
        .build()
        .expect_err("classical verifier");
    assert!(
        matches!(error, ConfigError::Invalid(ref m) if m.contains("ES256")),
        "{error}"
    );
}

/// A service whose readiness belongs to the instance, like `Buffer` or
/// `ConcurrencyLimit`: clones start unready, and `call` without a
/// successful `poll_ready` on the same instance panics.
struct Strict {
    ready: bool,
    allow_ready: Arc<AtomicBool>,
}

impl Clone for Strict {
    fn clone(&self) -> Self {
        Self {
            ready: false,
            allow_ready: self.allow_ready.clone(),
        }
    }
}

impl Service<Request<String>> for Strict {
    type Response = Response<Full<Bytes>>;
    type Error = Infallible;
    type Future = std::future::Ready<Result<Self::Response, Infallible>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        if self.allow_ready.load(Ordering::SeqCst) {
            self.ready = true;
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }

    fn call(&mut self, _request: Request<String>) -> Self::Future {
        assert!(self.ready, "called without poll_ready on this instance");
        self.ready = false;
        std::future::ready(Ok(Response::new(Full::new(Bytes::from_static(b"ok")))))
    }
}

#[tokio::test]
async fn poll_ready_is_forwarded_and_the_ready_instance_is_called() {
    let allow_ready = Arc::new(AtomicBool::new(false));
    let layer = static_layer(&Rejections::default());
    let mut service = layer.layer(Strict {
        ready: false,
        allow_ready: allow_ready.clone(),
    });
    let mut cx = Context::from_waker(Waker::noop());
    assert!(service.poll_ready(&mut cx).is_pending(), "inner not ready");
    allow_ready.store(true, Ordering::SeqCst);
    assert!(matches!(service.poll_ready(&mut cx), Poll::Ready(Ok(()))));
    let response = service.call(bearer(&valid_token())).await.expect("ok");
    assert_eq!(response.status(), StatusCode::OK);
    // A refused request leaves the inner service untouched and ready.
    assert!(matches!(service.poll_ready(&mut cx), Poll::Ready(Ok(()))));
    let refused = service.call(common::request(None)).await.expect("ok");
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    let response = service.call(bearer(&valid_token())).await.expect("ok");
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn works_with_other_body_types() {
    // A plain hyper-style service with Full<Bytes> bodies on both sides.
    let layer = static_layer(&Rejections::default());
    let service = layer.layer(tower::service_fn(
        |request: Request<Full<Bytes>>| async move {
            let sub = request
                .extensions()
                .get::<VerifiedToken>()
                .and_then(|token| token.claims.sub.clone())
                .unwrap_or_default();
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(sub))))
        },
    ));
    let request = Request::builder()
        .header("authorization", format!("Bearer {}", valid_token()))
        .body(Full::new(Bytes::new()))
        .expect("request");
    let response = service.clone().oneshot(request).await.expect("ok");
    assert_eq!(response.status(), StatusCode::OK);
    let refused = service
        .oneshot(Request::new(Full::new(Bytes::new())))
        .await
        .expect("ok");
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_verified_token_planted_by_an_outer_layer_never_reaches_the_service() {
    let rejections = Rejections::default();
    let layer = static_layer(&rejections);
    // A genuine VerifiedToken for another subject, as an outer layer (or a
    // bug in one) could put into every request.
    let admin = sign(
        &issuer_key(),
        &Claims {
            sub: Some("admin".into()),
            ..claims()
        },
    );
    let planted = layer
        .authenticate(bearer(&admin).headers())
        .await
        .expect("valid");
    let calls = Calls::default();
    let protected = common::inner(&calls);
    let stack = tower::service_fn(move |mut request: Request<String>| {
        request.extensions_mut().insert(planted.clone());
        layer.layer(protected.clone()).oneshot(request)
    });
    // Success: the service sees this request's token, not the planted one.
    let response = stack
        .clone()
        .oneshot(bearer(&valid_token()))
        .await
        .expect("infallible");
    assert_status(&response, StatusCode::OK);
    assert!(
        response.body().starts_with("user-123|"),
        "{}",
        response.body()
    );
    // Any rejection: the service is not called at all.
    let expired = sign(&issuer_key(), &expired_claims(120));
    for request in [
        common::request(None),
        common::request(Some("Basic dXNlcjpwYXNz")),
        bearer("not-a-token"),
        bearer(&expired),
    ] {
        let response = stack.clone().oneshot(request).await.expect("infallible");
        assert_ne!(response.status(), StatusCode::OK);
    }
    assert_eq!(calls.count(), 1);
}
