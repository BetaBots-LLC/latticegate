//! Tokens from `latticegate-jose`'s `AccessTokenIssuer` through the layer
//! with its default settings; a key rotation end to end with `RemoteJwks`;
//! and `ServeJwks`, the route that publishes the issuer's keys (feature
//! `axum`): what it serves, what it refuses to serve, and a real
//! connection.

mod common;

use std::sync::{Arc, Mutex};

use common::{
    AUDIENCE, Calls, FakeFetcher, FakeTimer, ISSUER, Rejections, assert_status, bearer, key, ok,
    remote, remote_layer, send,
};
use http::StatusCode;
use latticegate_tower::jose::{
    AccessClaims, AccessTokenIssuer, AccessTokenIssuerBuilder, Algorithm, Claims, Clock as _,
    Error as JoseError, FixedClock, SystemClock,
};
use latticegate_tower::{AuthLayer, DEFAULT_CACHE_LIFETIME, Rejection};

fn base() -> AccessTokenIssuerBuilder {
    AccessTokenIssuer::builder()
        .issuer(ISSUER)
        .audience(AUDIENCE)
}

/// A layer with every default, trusting `key` statically.
fn default_layer(issuer: &AccessTokenIssuer, rejections: &Rejections) -> AuthLayer {
    AuthLayer::builder()
        .issuer(ISSUER)
        .audience(AUDIENCE)
        .key(issuer.verifying_key())
        .on_reject(rejections.hook())
        .build()
        .expect("valid configuration")
}

#[tokio::test]
async fn issuer_tokens_pass_the_layer_with_default_settings() {
    let issuer = base()
        .key(key(Algorithm::MlDsa65, 1))
        .build()
        .expect("issuer");
    let rejections = Rejections::default();
    let layer = default_layer(&issuer, &rejections);
    let calls = Calls::default();
    let token = issuer
        .sign(&AccessClaims::new("user-123").scope("orders:read"))
        .expect("sign");
    let response = send(&layer, &calls, bearer(&token)).await;
    assert_status(&response, StatusCode::OK);
    assert_eq!(
        response.body(),
        &format!("user-123|ML-DSA-65|{}|true", issuer.key_id())
    );
    assert!(rejections.all().is_empty());
}

#[tokio::test]
async fn plain_jwts_are_not_access_tokens() {
    // Issue #11: AccessTokenIssuer writes the typ the layer requires by
    // default; sign_jwt writes typ "JWT", which the layer refuses.
    let signer = key(Algorithm::MlDsa44, 2);
    let layer = AuthLayer::builder()
        .issuer(ISSUER)
        .audience(AUDIENCE)
        .key(signer.verifying_key())
        .build()
        .expect("valid configuration");
    let calls = Calls::default();
    let plain = signer
        .sign_jwt(&Claims::new(ISSUER, "user-123", AUDIENCE))
        .expect("sign");
    assert_status(
        &send(&layer, &calls, bearer(&plain)).await,
        StatusCode::UNAUTHORIZED,
    );
    assert_eq!(calls.count(), 0);
}

#[tokio::test]
async fn a_rotation_end_to_end_with_remote_jwks() {
    // What the issuer serves at its jwks_uri, changed by each deployment.
    let published = Arc::new(Mutex::new(String::new()));
    let served = published.clone();
    let fetcher = FakeFetcher::new(move |_, _| {
        let body = served.lock().expect("lock").clone();
        async move { Ok(ok(body)) }
    });
    let timer = FakeTimer::default();
    let rejections = Rejections::default();
    let layer = remote_layer(remote(&fetcher, &timer), &rejections);
    let calls = Calls::default();
    let old = || key(Algorithm::MlDsa65, 1);
    let new = || key(Algorithm::MlDsa65, 2);
    let claims = AccessClaims::new("user-123");
    let deploy = |issuer: &AccessTokenIssuer| {
        *published.lock().expect("lock") = issuer.jwk_set().to_json();
    };

    // 1. The next key is published next to the current one.
    let step1 = base()
        .key(old())
        .next_key(new().verifying_key())
        .expires_in(3600)
        .build()
        .expect("step 1");
    deploy(&step1);
    let old_token = step1.sign(&claims).expect("sign");
    // A token of the old key that has already expired.
    let stale_token = base()
        .key(old())
        .clock(FixedClock(SystemClock.now() - 1000))
        .build()
        .expect("issuer")
        .sign(&claims)
        .expect("sign");
    assert_status(
        &send(&layer, &calls, bearer(&old_token)).await,
        StatusCode::OK,
    );
    assert_eq!(fetcher.count(), 1);

    // 2. The issuer signs with the next key, and publishes the old one as
    // previous. Verifiers already have the new key: no refetch, no 401.
    let step2 = base()
        .key(new())
        .previous_key(old().verifying_key())
        .build()
        .expect("step 2");
    deploy(&step2);
    let new_token = step2.sign(&claims).expect("sign");
    let response = send(&layer, &calls, bearer(&new_token)).await;
    assert_status(&response, StatusCode::OK);
    assert!(response.body().contains(step2.key_id()));
    assert_eq!(fetcher.count(), 1, "the next key was published before use");
    // Old tokens still verify until they expire.
    assert_status(
        &send(&layer, &calls, bearer(&old_token)).await,
        StatusCode::OK,
    );
    assert_status(
        &send(&layer, &calls, bearer(&stale_token)).await,
        StatusCode::UNAUTHORIZED,
    );
    assert!(matches!(
        rejections.last(),
        Rejection::InvalidToken(JoseError::Expired { .. })
    ));

    // 3. The old key is retired. Until this service refetches, the cached
    // set still has it; after one refetch, its tokens are refused.
    let step3 = base().key(new()).build().expect("step 3");
    deploy(&step3);
    assert_status(
        &send(&layer, &calls, bearer(&old_token)).await,
        StatusCode::OK,
    );
    timer.advance(DEFAULT_CACHE_LIFETIME);
    assert_status(
        &send(&layer, &calls, bearer(&new_token)).await,
        StatusCode::OK,
    );
    assert_eq!(
        fetcher.count(),
        2,
        "one refetch when the cached set expired"
    );
    assert_status(
        &send(&layer, &calls, bearer(&old_token)).await,
        StatusCode::UNAUTHORIZED,
    );
    assert!(matches!(
        rejections.last(),
        Rejection::InvalidToken(JoseError::KeyNotFound { .. })
    ));
}

#[cfg(feature = "axum")]
mod serve_jwks {
    use axum::Router;
    use axum::body::{Body, to_bytes};
    use http::{Method, Request, StatusCode};
    use latticegate_tower::jose::{AccessClaims, AccessTokenIssuer, Algorithm, JwkSet};
    use latticegate_tower::{JWKS_CACHE_CONTROL, JWKS_CONTENT_TYPE, ServeJwks};
    use tower::ServiceExt as _;

    use super::base;
    use crate::common::{
        Calls, FakeFetcher, FakeTimer, Rejections, assert_status, bearer, key, ok, remote,
        remote_layer, send,
    };

    fn rotating_issuer() -> AccessTokenIssuer {
        base()
            .key(key(Algorithm::MlDsa65, 1))
            .next_key(key(Algorithm::MlDsa87, 2).verifying_key())
            .previous_key(key(Algorithm::MlDsa44, 3).verifying_key())
            .build()
            .expect("issuer")
    }

    async fn call(service: ServeJwks, method: Method) -> (http::Response<Body>, String) {
        let request = Request::builder()
            .method(method)
            .uri("/.well-known/jwks.json")
            .body(Body::empty())
            .expect("request");
        let response = service.oneshot(request).await.expect("infallible");
        let (parts, body) = response.into_parts();
        let bytes = to_bytes(body, 1 << 20).await.expect("body");
        (
            http::Response::from_parts(parts, Body::empty()),
            String::from_utf8(bytes.to_vec()).expect("UTF-8"),
        )
    }

    #[tokio::test]
    async fn get_and_head_serve_the_public_set_with_the_kits_headers() {
        let issuer = rotating_issuer();
        let service = ServeJwks::new(&issuer.jwk_set()).expect("servable");
        assert_eq!(service.document(), issuer.jwk_set().to_json());
        for method in [Method::GET, Method::HEAD] {
            let (response, body) = call(service.clone(), method.clone()).await;
            assert_eq!(response.status(), StatusCode::OK, "{method}");
            let headers = response.headers();
            // The values of jwksHeaders in packages/latticegate/src/issuer.ts.
            assert_eq!(headers["content-type"], "application/json; charset=utf-8");
            assert_eq!(headers["cache-control"], "public, max-age=300");
            assert_eq!(headers["x-content-type-options"], "nosniff");
            assert_eq!(JWKS_CONTENT_TYPE, "application/json; charset=utf-8");
            assert_eq!(JWKS_CACHE_CONTROL, "public, max-age=300");
            assert_eq!(body, issuer.jwk_set().to_json());
            assert!(!body.contains("priv"), "{body}");
            let set = JwkSet::from_json(&body).expect("a JWK Set");
            assert_eq!(set.len(), 3);
            assert!(set.skipped().is_empty());
        }
    }

    #[tokio::test]
    async fn other_methods_get_405_with_allow() {
        let service = ServeJwks::new(&rotating_issuer().jwk_set()).expect("servable");
        for method in [Method::POST, Method::PUT, Method::DELETE, Method::OPTIONS] {
            let (response, body) = call(service.clone(), method.clone()).await;
            assert_eq!(
                response.status(),
                StatusCode::METHOD_NOT_ALLOWED,
                "{method}"
            );
            assert_eq!(response.headers()["allow"], "GET, HEAD");
            assert!(body.is_empty());
        }
    }

    #[tokio::test]
    async fn an_axum_route_feeds_a_remote_jwks_end_to_end() {
        let issuer = rotating_issuer();
        let app = Router::new().route_service(
            "/.well-known/jwks.json",
            ServeJwks::new(&issuer.jwk_set()).expect("servable"),
        );
        // The verifier's HTTP client, answered by the issuer's router.
        let fetcher = FakeFetcher::new(move |_, uri| {
            let app = app.clone();
            let request = Request::builder()
                .uri(uri.path())
                .body(Body::empty())
                .expect("request");
            async move {
                let response = app.oneshot(request).await.expect("infallible");
                assert_eq!(response.status(), StatusCode::OK);
                let bytes = to_bytes(response.into_body(), 1 << 20).await.expect("body");
                Ok(ok(bytes.to_vec()))
            }
        });
        let layer = remote_layer(
            remote(&fetcher, &FakeTimer::default()),
            &Rejections::default(),
        );
        let calls = Calls::default();
        let token = issuer.sign(&AccessClaims::new("user-123")).expect("sign");
        assert_status(&send(&layer, &calls, bearer(&token)).await, StatusCode::OK);
        assert_eq!(fetcher.count(), 1);
        assert_eq!(
            fetcher.urls.lock().expect("lock").as_slice(),
            ["https://id.example.com/.well-known/jwks.json"]
        );
    }

    fn served(set: &JwkSet) -> Result<ServeJwks, String> {
        ServeJwks::new(set).map_err(|error| error.to_string())
    }

    #[test]
    fn sets_that_verifiers_would_refuse_are_not_served() {
        let one = key(Algorithm::MlDsa65, 1).verifying_key();
        let other = key(Algorithm::MlDsa65, 2).verifying_key();
        let cases = [
            (JwkSet::new(), "no ML-DSA key"),
            (
                JwkSet::new().with_key(one.clone()).with_key(one.clone()),
                "the key ID",
            ),
            (
                JwkSet::new()
                    .with_key(one.clone().with_kid("k"))
                    .with_key(other.clone().with_kid("k")),
                "the key ID \"k\"",
            ),
            (
                JwkSet::new()
                    .with_key(one.clone().with_kid("k"))
                    .with_key(key(Algorithm::MlDsa44, 3).verifying_key().with_kid("k")),
                "the key ID \"k\"",
            ),
            (many_keys(33), "more than the 32"),
        ];
        for (set, expected) in cases {
            let message = served(&set).expect_err("refused");
            assert!(message.contains(expected), "{expected}: {message}");
        }
        assert!(served(&many_keys(32)).is_ok());
    }

    /// `count` ML-DSA keys of all three parameter sets, each under its own key ID.
    fn many_keys(count: u8) -> JwkSet {
        let algorithms = [Algorithm::MlDsa44, Algorithm::MlDsa65, Algorithm::MlDsa87];
        (0..count).fold(JwkSet::new(), |set, label| {
            let algorithm = algorithms[usize::from(label % 3)];
            set.with_key(key(algorithm, label.wrapping_add(10)).verifying_key())
        })
    }

    /// Whatever ServeJwks agrees to serve, a RemoteJwks with its default
    /// limits installs, and a layer verifies tokens with it.
    #[tokio::test]
    async fn everything_served_is_accepted_by_remote_jwks() {
        let signer = key(Algorithm::MlDsa65, 1);
        let sets = [
            JwkSet::new().with_key(signer.verifying_key()),
            rotating_issuer().jwk_set(),
            many_keys(31).with_key(signer.verifying_key()),
            JwkSet::new().with_key(signer.verifying_key()).with_key(
                key(Algorithm::MlDsa87, 2)
                    .verifying_key()
                    .with_kid("k \"2\" \u{e9}"),
            ),
        ];
        for set in sets {
            let document = served(&set).expect("servable").document().to_owned();
            let fetcher = FakeFetcher::serving(document);
            let layer = latticegate_tower::AuthLayer::builder()
                .issuer(crate::common::ISSUER)
                .audience(crate::common::AUDIENCE)
                .allow(latticegate_tower::jose::profile::ML_DSA_ALL)
                .jwks(remote(&fetcher, &FakeTimer::default()))
                .build()
                .expect("layer");
            let calls = Calls::default();
            let token = crate::common::sign(&signer, &crate::common::claims());
            assert_status(&send(&layer, &calls, bearer(&token)).await, StatusCode::OK);
            assert_eq!(fetcher.count(), 1);
        }
    }

    #[tokio::test]
    async fn a_real_connection_with_a_query_string_and_head() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let issuer = rotating_issuer();
        let service = served(&issuer.jwk_set()).expect("servable");
        let document = service.document().to_owned();
        let app = Router::new().route_service("/.well-known/jwks.json", service);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move { axum::serve(listener, app).await });
        let exchange = |request: &'static str| async move {
            let mut stream = tokio::net::TcpStream::connect(address)
                .await
                .expect("connect");
            stream.write_all(request.as_bytes()).await.expect("write");
            let mut answer = Vec::new();
            stream.read_to_end(&mut answer).await.expect("read");
            String::from_utf8(answer).expect("UTF-8")
        };
        let answer = exchange(
            "GET /.well-known/jwks.json?x=1&callback=f HTTP/1.1\r\nHost: issuer\r\n\
             Connection: close\r\n\r\n",
        )
        .await;
        let (head, body) = answer.split_once("\r\n\r\n").expect("head and body");
        assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
        let head = head.to_ascii_lowercase();
        assert!(
            head.contains("cache-control: public, max-age=300"),
            "{head}"
        );
        assert!(head.contains("x-content-type-options: nosniff"), "{head}");
        assert_eq!(body, document, "the query string changes nothing");
        let answer = exchange(
            "HEAD /.well-known/jwks.json HTTP/1.1\r\nHost: issuer\r\nConnection: close\r\n\r\n",
        )
        .await;
        let (head, body) = answer.split_once("\r\n\r\n").expect("head");
        assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
        assert!(
            head.to_ascii_lowercase()
                .contains(&format!("content-length: {}", document.len())),
            "{head}"
        );
        assert!(body.is_empty(), "HEAD has no body");
        let answer = exchange(
            "POST /.well-known/jwks.json HTTP/1.1\r\nHost: issuer\r\nContent-Length: 0\r\n\
             Connection: close\r\n\r\n",
        )
        .await;
        assert!(answer.starts_with("HTTP/1.1 405"), "{answer}");
    }
}
