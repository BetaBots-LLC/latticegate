//! `RemoteJwks` with a fake HTTP client and a fake clock: the behaviour of
//! the reference cache (examples/tanstack-start-auth, "the orders service's
//! JWK Set cache"), the cases an automated adversarial review raised, and
//! every way a fetched document is refused. No network, no sleeping.

mod common;

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::{
    AUDIENCE, Calls, FakeFetcher, FakeTimer, Gate, ISSUER, JWKS_URL, Rejections, assert_status,
    bearer, claims, header, issuer_key, jwks_json, key, ok, remote, remote_layer, send, settle,
    sign, status, valid_token,
};
use http::StatusCode;
use latticegate_tower::jose::{Algorithm, Error as JoseError};
use latticegate_tower::{
    AuthLayer, ConfigError, DEFAULT_MAX_BODY_LEN, FetchError, KeySetError, Rejection, RemoteJwks,
};
use tower::{Layer, ServiceExt};

const COOLDOWN: Duration = Duration::from_secs(30);

fn forged_token() -> String {
    // A real ML-DSA token from a key the issuer never published: its kid is
    // unknown to the set, as with a made-up key ID.
    sign(&key(Algorithm::MlDsa65, 66), &claims())
}

/// Sends `n` requests concurrently, each on its own task.
async fn concurrently(layer: &AuthLayer, calls: &Calls, token: &str, n: usize) -> Vec<StatusCode> {
    let mut tasks = Vec::new();
    for _ in 0..n {
        let service = layer.layer(common::inner(calls));
        let request = bearer(token);
        tasks.push(tokio::spawn(async move {
            service.oneshot(request).await.expect("infallible").status()
        }));
    }
    let mut statuses = Vec::new();
    for task in tasks {
        statuses.push(task.await.expect("task"));
    }
    statuses
}

fn key_set_error(rejection: Rejection) -> KeySetError {
    match rejection {
        Rejection::KeysUnavailable { error, .. } => error,
        other => panic!("expected KeysUnavailable, got {other:?}"),
    }
}

#[tokio::test]
async fn cold_start_twenty_concurrent_requests_share_one_fetch() {
    let gate = Gate::default();
    let jwks = jwks_json(&[&issuer_key()]);
    let waiting = gate.clone();
    let fetcher = FakeFetcher::new(move |_, _| {
        let (wait, body) = (waiting.wait(), jwks.clone());
        async move {
            wait.await;
            Ok(ok(body))
        }
    });
    let timer = FakeTimer::default();
    let rejections = Rejections::default();
    let layer = remote_layer(remote(&fetcher, &timer), &rejections);
    let calls = Calls::default();
    let token = valid_token();

    let mut tasks = Vec::new();
    for _ in 0..20 {
        let service = layer.layer(common::inner(&calls));
        let request = bearer(&token);
        tasks.push(tokio::spawn(async move {
            service.oneshot(request).await.expect("infallible").status()
        }));
    }
    settle().await;
    // Every request is waiting on the one fetch in flight.
    assert_eq!(fetcher.count(), 1);
    assert_eq!(calls.count(), 0);
    gate.open();
    for task in tasks {
        assert_eq!(task.await.expect("task"), StatusCode::OK);
    }
    assert_eq!(fetcher.count(), 1);
    assert_eq!(calls.count(), 20);
    assert!(rejections.all().is_empty());
}

#[tokio::test]
async fn forged_key_ids_cause_at_most_one_fetch_per_cooldown() {
    let fetcher = FakeFetcher::serving(jwks_json(&[&issuer_key()]));
    let timer = FakeTimer::default();
    let rejections = Rejections::default();
    let layer = remote_layer(remote(&fetcher, &timer), &rejections);
    let calls = Calls::default();
    assert_status(
        &send(&layer, &calls, bearer(&valid_token())).await,
        StatusCode::OK,
    );
    assert_eq!(fetcher.count(), 1);

    // Right after the routine fetch, twenty concurrent made-up key IDs make
    // exactly one refetch, shared...
    let forged = forged_token();
    let statuses = concurrently(&layer, &calls, &forged, 20).await;
    assert!(statuses.iter().all(|s| *s == StatusCode::UNAUTHORIZED));
    assert_eq!(fetcher.count(), 2);
    // ...and none until the cool-down that refetch started is over.
    for step in [1, 5, 10, 13] {
        timer.advance(Duration::from_secs(step));
        concurrently(&layer, &calls, &forged, 20).await;
    }
    assert_eq!(fetcher.count(), 2);
    // After it: exactly one more.
    timer.advance(Duration::from_secs(1));
    let statuses = concurrently(&layer, &calls, &forged, 20).await;
    assert!(statuses.iter().all(|s| *s == StatusCode::UNAUTHORIZED));
    assert_eq!(fetcher.count(), 3);
    concurrently(&layer, &calls, &forged, 20).await;
    assert_eq!(fetcher.count(), 3);
    // Genuine tokens were never affected.
    assert_status(
        &send(&layer, &calls, bearer(&valid_token())).await,
        StatusCode::OK,
    );
    assert_eq!(calls.count(), 2);
    for rejection in rejections.all() {
        assert!(
            matches!(
                rejection,
                Rejection::InvalidToken(JoseError::KeyNotFound { .. })
            ),
            "{rejection:?}"
        );
    }
}

#[tokio::test]
async fn a_rotated_key_is_picked_up_after_one_refetch_and_old_tokens_still_verify() {
    let old = issuer_key();
    let new = key(Algorithm::MlDsa65, 2);
    let newer = key(Algorithm::MlDsa65, 3);
    let sets = [
        jwks_json(&[&old]),
        jwks_json(&[&old, &new]),
        jwks_json(&[&new, &newer]),
    ];
    let fetcher = FakeFetcher::new(move |call, _| {
        let body = sets[(call - 1).min(2)].clone();
        async move { Ok(ok(body)) }
    });
    let timer = FakeTimer::default();
    let layer = remote_layer(remote(&fetcher, &timer), &Rejections::default());
    let calls = Calls::default();
    let old_token = sign(&old, &claims());
    assert_status(
        &send(&layer, &calls, bearer(&old_token)).await,
        StatusCode::OK,
    );
    // A successful routine fetch starts no cool-down: a rotation right
    // after it is picked up at once, with one refetch.
    timer.advance(Duration::from_secs(1));
    let response = send(&layer, &calls, bearer(&sign(&new, &claims()))).await;
    assert_status(&response, StatusCode::OK);
    assert!(response.body().contains(new.kid()));
    assert_eq!(fetcher.count(), 2);
    // Tokens signed with the old key, still published, still verify.
    let response = send(&layer, &calls, bearer(&old_token)).await;
    assert_status(&response, StatusCode::OK);
    assert!(response.body().contains(old.kid()));
    // That refetch started a cool-down: a second rotation within it is
    // refused until it ends, then picked up.
    let newer_token = sign(&newer, &claims());
    assert_status(
        &send(&layer, &calls, bearer(&newer_token)).await,
        StatusCode::UNAUTHORIZED,
    );
    assert_eq!(fetcher.count(), 2);
    timer.advance(COOLDOWN);
    assert_status(
        &send(&layer, &calls, bearer(&newer_token)).await,
        StatusCode::OK,
    );
    assert_eq!(fetcher.count(), 3);
    // The issuer dropped the old key: its tokens are now refused.
    assert_status(
        &send(&layer, &calls, bearer(&old_token)).await,
        StatusCode::UNAUTHORIZED,
    );
}

#[tokio::test]
async fn the_set_is_refreshed_early_and_a_failed_early_refresh_keeps_it() {
    let jwks = jwks_json(&[&issuer_key()]);
    let failing = Arc::new(AtomicBool::new(false));
    let fails = failing.clone();
    let fetcher = FakeFetcher::new(move |_, _| {
        let (body, fail) = (jwks.clone(), fails.load(Ordering::SeqCst));
        async move {
            if fail {
                Ok(status(500, None))
            } else {
                Ok(ok(body))
            }
        }
    });
    let timer = FakeTimer::default();
    let layer = remote_layer(remote(&fetcher, &timer), &Rejections::default());
    let calls = Calls::default();
    let token = valid_token();
    send(&layer, &calls, bearer(&token)).await;
    timer.advance(Duration::from_secs(239));
    send(&layer, &calls, bearer(&token)).await;
    assert_eq!(fetcher.count(), 1);
    // 241 s: in the last min(2 × 30 s, 150 s) of the lifetime, one request
    // refreshes early; the refresh fails, the set is still current.
    failing.store(true, Ordering::SeqCst);
    timer.advance(Duration::from_secs(2));
    assert_status(&send(&layer, &calls, bearer(&token)).await, StatusCode::OK);
    assert_eq!(fetcher.count(), 2);
    timer.advance(Duration::from_secs(10));
    assert_status(&send(&layer, &calls, bearer(&token)).await, StatusCode::OK);
    assert_eq!(fetcher.count(), 2, "cooling down after the failed refresh");
    failing.store(false, Ordering::SeqCst);
    timer.advance(Duration::from_secs(21)); // 272 s
    send(&layer, &calls, bearer(&token)).await;
    assert_eq!(fetcher.count(), 3);
    timer.advance(Duration::from_secs(250)); // the set of 272 s is 250 s old
    send(&layer, &calls, bearer(&token)).await;
    assert_eq!(fetcher.count(), 4, "in its early-refresh window again");
    assert_eq!(calls.count(), 6);
}

#[tokio::test]
async fn other_requests_do_not_wait_for_an_early_refresh() {
    let gate = Gate::default();
    let jwks = jwks_json(&[&issuer_key()]);
    let waiting = gate.clone();
    let fetcher = FakeFetcher::new(move |call, _| {
        let (wait, body) = (waiting.wait(), jwks.clone());
        async move {
            if call > 1 {
                wait.await;
            }
            Ok(ok(body))
        }
    });
    let timer = FakeTimer::default();
    let layer = remote_layer(remote(&fetcher, &timer), &Rejections::default());
    let calls = Calls::default();
    send(&layer, &calls, bearer(&valid_token())).await;
    timer.advance(Duration::from_secs(250));
    let refreshing = tokio::spawn(
        layer
            .layer(common::inner(&calls))
            .oneshot(bearer(&valid_token())),
    );
    settle().await;
    assert_eq!(fetcher.count(), 2);
    assert!(!refreshing.is_finished());
    assert_status(
        &send(&layer, &calls, bearer(&valid_token())).await,
        StatusCode::OK,
    );
    gate.open();
    let response = refreshing.await.expect("task").expect("infallible");
    assert_status(&response, StatusCode::OK);
    assert_eq!(fetcher.count(), 2);
}

#[tokio::test]
async fn failed_fetches_are_rate_limited_and_their_details_stay_in_the_log() {
    let fetcher = FakeFetcher::new(|_, _| async {
        Err(FetchError::new(
            "GET http://10.0.0.7:8443/internal/jwks answered 500",
        ))
    });
    let timer = FakeTimer::default();
    let rejections = Rejections::default();
    let layer = remote_layer(remote(&fetcher, &timer), &rejections);
    let calls = Calls::default();
    let token = valid_token();

    let mut responses = Vec::new();
    for _ in 0..10 {
        responses.push(send(&layer, &calls, bearer(&token)).await);
    }
    assert_eq!(fetcher.count(), 1);
    for response in &responses {
        assert_status(response, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(header(response, "retry-after"), Some("30"));
        assert!(header(response, "www-authenticate").is_none());
        assert_eq!(
            response.body(),
            r#"{"error":"temporarily_unavailable","message":"Try again later."}"#,
            "nothing about the failure leaks"
        );
    }
    let statuses = concurrently(&layer, &calls, &token, 10).await;
    assert!(
        statuses
            .iter()
            .all(|s| *s == StatusCode::SERVICE_UNAVAILABLE)
    );
    assert_eq!(fetcher.count(), 1);
    // The hook has the details.
    let logged = rejections.last();
    assert!(logged.to_string().contains("10.0.0.7"), "{logged}");
    assert!(matches!(key_set_error(logged), KeySetError::Fetch(_)));
    // Retry-After counts down.
    timer.advance(Duration::from_secs(12));
    let response = send(&layer, &calls, bearer(&token)).await;
    assert_eq!(header(&response, "retry-after"), Some("18"));
    assert_eq!(fetcher.count(), 1);
    // After the cool-down, one new attempt.
    timer.advance(Duration::from_secs(19));
    send(&layer, &calls, bearer(&token)).await;
    assert_eq!(fetcher.count(), 2);
    assert_eq!(calls.count(), 0);
}

#[tokio::test]
async fn a_hanging_fetch_times_out_is_cancelled_and_counts_as_a_failure() {
    let dropped = Arc::new(AtomicBool::new(false));
    let flag = dropped.clone();
    let fetcher = FakeFetcher::new(move |_, _| {
        struct OnDrop(Arc<AtomicBool>);
        impl Drop for OnDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let guard = OnDrop(flag.clone());
        async move {
            let _guard = guard;
            std::future::pending::<()>().await;
            unreachable!()
        }
    });
    let timer = FakeTimer::default();
    let rejections = Rejections::default();
    let layer = remote_layer(remote(&fetcher, &timer), &rejections);
    let calls = Calls::default();
    let service = layer.layer(common::inner(&calls));
    let task = tokio::spawn(service.oneshot(bearer(&valid_token())));
    settle().await;
    assert!(!task.is_finished());
    timer.advance(Duration::from_millis(4_999));
    settle().await;
    assert!(!task.is_finished());
    timer.advance(Duration::from_millis(1));
    let response = task.await.expect("task").expect("infallible");
    assert_status(&response, StatusCode::SERVICE_UNAVAILABLE);
    assert!(dropped.load(Ordering::SeqCst), "the fetch was cancelled");
    assert!(matches!(
        key_set_error(rejections.last()),
        KeySetError::TimedOut { .. }
    ));
    // The timeout counts: no new fetch within the cool-down.
    let response = send(&layer, &calls, bearer(&valid_token())).await;
    assert_status(&response, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(header(&response, "retry-after"), Some("25"));
    assert_eq!(fetcher.count(), 1);
}

#[tokio::test]
async fn an_expired_cache_that_cannot_be_refreshed_fails_closed() {
    let jwks = jwks_json(&[&issuer_key()]);
    let fetcher = FakeFetcher::new(move |call, _| {
        let body = jwks.clone();
        async move {
            if call == 1 {
                Ok(ok(body))
            } else {
                Err(FetchError::new("connection refused"))
            }
        }
    });
    let timer = FakeTimer::default();
    let rejections = Rejections::default();
    let layer = remote_layer(remote(&fetcher, &timer), &rejections);
    let calls = Calls::default();
    let token = valid_token();
    assert_status(&send(&layer, &calls, bearer(&token)).await, StatusCode::OK);
    timer.advance(Duration::from_secs(301));
    // The old keys are not trusted beyond the cache lifetime.
    assert_status(
        &send(&layer, &calls, bearer(&token)).await,
        StatusCode::SERVICE_UNAVAILABLE,
    );
    timer.advance(Duration::from_secs(10));
    assert_status(
        &send(&layer, &calls, bearer(&token)).await,
        StatusCode::SERVICE_UNAVAILABLE,
    );
    assert_eq!(fetcher.count(), 2);
    assert_eq!(calls.count(), 1);
}

#[tokio::test]
async fn an_over_long_token_is_refused_before_any_fetch() {
    // An unauthenticated request cannot make the layer fetch the issuer's
    // keys with a token no verifier reads: 401 `TokenTooLarge`, even while
    // the keys cannot be fetched (the npm package, Go and Python answer the
    // same).
    let fetcher = FakeFetcher::new(|_, _| async { Err(FetchError::new("connection refused")) });
    let rejections = Rejections::default();
    let layer = remote_layer(remote(&fetcher, &FakeTimer::default()), &rejections);
    let calls = Calls::default();
    let token = "A".repeat(16_385);
    let response = send(&layer, &calls, bearer(&token)).await;
    assert_status(&response, StatusCode::UNAUTHORIZED);
    assert!(matches!(
        rejections.last(),
        Rejection::InvalidToken(JoseError::TokenTooLarge {
            len: 16_385,
            max: 16_384
        })
    ));
    assert_eq!(fetcher.count(), 0, "no fetch for an over-long token");
    // At the limit, the token is read, and the keys are needed.
    let response = send(&layer, &calls, bearer(&"A".repeat(16_384))).await;
    assert_status(&response, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(fetcher.count(), 1);
    assert_eq!(calls.count(), 0);
}

#[tokio::test]
async fn a_failed_unknown_key_refetch_leaves_the_answer_401() {
    let jwks = jwks_json(&[&issuer_key()]);
    let fetcher = FakeFetcher::new(move |call, _| {
        let body = jwks.clone();
        async move {
            if call == 1 {
                Ok(ok(body))
            } else {
                Err(FetchError::new("connection reset"))
            }
        }
    });
    let timer = FakeTimer::default();
    let rejections = Rejections::default();
    let layer = remote_layer(remote(&fetcher, &timer), &rejections);
    let calls = Calls::default();
    send(&layer, &calls, bearer(&valid_token())).await;
    timer.advance(COOLDOWN);
    let response = send(&layer, &calls, bearer(&forged_token())).await;
    assert_status(&response, StatusCode::UNAUTHORIZED);
    assert_eq!(fetcher.count(), 2);
    assert!(matches!(
        rejections.last(),
        Rejection::InvalidToken(JoseError::KeyNotFound { .. })
    ));
    // The cached set is still current: valid tokens keep working.
    assert_status(
        &send(&layer, &calls, bearer(&valid_token())).await,
        StatusCode::OK,
    );
}

#[tokio::test]
async fn valid_tokens_do_not_wait_for_a_refetch_triggered_by_an_unknown_key() {
    let gate = Gate::default();
    let jwks = jwks_json(&[&issuer_key()]);
    let waiting = gate.clone();
    let fetcher = FakeFetcher::new(move |call, _| {
        let (wait, body) = (waiting.wait(), jwks.clone());
        async move {
            if call > 1 {
                wait.await;
            }
            Ok(ok(body))
        }
    });
    let timer = FakeTimer::default();
    let layer = remote_layer(remote(&fetcher, &timer), &Rejections::default());
    let calls = Calls::default();
    send(&layer, &calls, bearer(&valid_token())).await;
    timer.advance(COOLDOWN);
    let forged = tokio::spawn(
        layer
            .layer(common::inner(&calls))
            .oneshot(bearer(&forged_token())),
    );
    settle().await;
    assert_eq!(fetcher.count(), 2);
    assert!(!forged.is_finished());
    // The refetch hangs, but the cached set is current.
    assert_status(
        &send(&layer, &calls, bearer(&valid_token())).await,
        StatusCode::OK,
    );
    gate.open();
    let response = forged.await.expect("task").expect("infallible");
    assert_status(&response, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_fetch_completes_even_if_the_request_that_started_it_goes_away() {
    let gate = Gate::default();
    let completed = Arc::new(AtomicBool::new(false));
    let jwks = jwks_json(&[&issuer_key()]);
    let (waiting, done) = (gate.clone(), completed.clone());
    let fetcher = FakeFetcher::new(move |_, _| {
        let (wait, body, done) = (waiting.wait(), jwks.clone(), done.clone());
        async move {
            wait.await;
            done.store(true, Ordering::SeqCst);
            Ok(ok(body))
        }
    });
    let timer = FakeTimer::default();
    let layer = remote_layer(remote(&fetcher, &timer), &Rejections::default());
    let calls = Calls::default();
    let first = tokio::spawn(
        layer
            .layer(common::inner(&calls))
            .oneshot(bearer(&valid_token())),
    );
    settle().await;
    // The client goes away (its request future is dropped) mid-fetch.
    first.abort();
    settle().await;
    gate.open();
    settle().await;
    assert!(completed.load(Ordering::SeqCst), "the fetch kept running");
    // Long after the fetch timeout, the cache it filled is used.
    timer.advance(Duration::from_secs(10));
    assert_status(
        &send(&layer, &calls, bearer(&valid_token())).await,
        StatusCode::OK,
    );
    assert_eq!(fetcher.count(), 1);
}

async fn refused_document(fetcher: FakeFetcher) -> KeySetError {
    let rejections = Rejections::default();
    let layer = remote_layer(remote(&fetcher, &FakeTimer::default()), &rejections);
    let calls = Calls::default();
    let response = send(&layer, &calls, bearer(&valid_token())).await;
    assert_status(&response, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response.body(),
        r#"{"error":"temporarily_unavailable","message":"Try again later."}"#
    );
    assert_eq!(calls.count(), 0);
    key_set_error(rejections.last())
}

#[tokio::test]
async fn an_oversized_document_is_refused() {
    // A client that ignores the limit...
    let huge = format!(
        r#"{{"keys":[],"padding":"{}"}}"#,
        "x".repeat(DEFAULT_MAX_BODY_LEN)
    );
    let error = refused_document(FakeFetcher::serving(huge)).await;
    assert!(matches!(error, KeySetError::BodyTooLarge { max } if max == DEFAULT_MAX_BODY_LEN));
    // ...and one that enforces it.
    let error = refused_document(FakeFetcher::new(|_, _| async {
        Err(FetchError::body_too_large(DEFAULT_MAX_BODY_LEN))
    }))
    .await;
    assert!(matches!(error, KeySetError::BodyTooLarge { .. }));
}

#[tokio::test]
async fn documents_that_are_not_jwk_sets_are_refused() {
    let valid_key = issuer_key().verifying_key().to_jwk();
    for body in [
        "{not json".to_owned(),
        "[]".to_owned(),
        r#"{"keys":"none"}"#.to_owned(),
        r#"{"key":[]}"#.to_owned(),
        // Duplicate member names: refused by the strict parser.
        format!(r#"{{"keys":[{valid_key}],"keys":[]}}"#),
        String::from_utf8_lossy(b"{\"keys\":[]}\xff").into_owned(),
    ] {
        let error = refused_document(FakeFetcher::serving(body.clone())).await;
        assert!(
            matches!(error, KeySetError::InvalidDocument(_)),
            "{body}: {error:?}"
        );
    }
    let not_utf8 = FakeFetcher::new(|_, _| async { Ok(ok(b"{\"keys\":[]}\xff".to_vec())) });
    assert!(matches!(
        refused_document(not_utf8).await,
        KeySetError::InvalidDocument(_)
    ));
}

#[tokio::test]
async fn private_or_symmetric_key_material_refuses_the_whole_set() {
    let public = issuer_key().verifying_key().to_jwk();
    let private = key(Algorithm::MlDsa65, 7).to_jwk();
    for (body, index) in [
        (format!(r#"{{"keys":[{public},{}]}}"#, private.as_str()), 1),
        (
            format!(r#"{{"keys":[{{"kty":"oct","kid":"hmac","k":"c2VjcmV0"}},{public}]}}"#),
            0,
        ),
        (
            format!(
                r#"{{"keys":[{public},{{"kty":"EC","crv":"P-256","x":"AA","y":"AA","d":"AA"}}]}}"#
            ),
            1,
        ),
    ] {
        match refused_document(FakeFetcher::serving(body)).await {
            KeySetError::PrivateKeyMaterial { index: got, .. } => assert_eq!(got, index),
            other => panic!("{other:?}"),
        }
    }
}

#[tokio::test]
async fn keys_of_other_algorithms_are_skipped() {
    let public = issuer_key().verifying_key().to_jwk();
    let ec = r#"{"kty":"EC","crv":"P-256","alg":"ES256","kid":"ec-1","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"#;
    let rsa = r#"{"kty":"RSA","alg":"RS256","kid":"rsa-1","n":"AQAB","e":"AQAB"}"#;
    let fetcher = FakeFetcher::serving(format!(r#"{{"keys":[{ec},{rsa},{public}]}}"#));
    let layer = remote_layer(
        remote(&fetcher, &FakeTimer::default()),
        &Rejections::default(),
    );
    let calls = Calls::default();
    assert_status(
        &send(&layer, &calls, bearer(&valid_token())).await,
        StatusCode::OK,
    );

    // Only classical keys: nothing to verify with.
    let error = refused_document(FakeFetcher::serving(format!(r#"{{"keys":[{ec},{rsa}]}}"#))).await;
    assert!(
        matches!(error, KeySetError::NoPostQuantumKey { .. }),
        "{error:?}"
    );
    // Only an ML-DSA-87 key, with the default PQ_WEB allow-list.
    let k87 = key(Algorithm::MlDsa87, 8);
    let error = refused_document(FakeFetcher::serving(jwks_json(&[&k87]))).await;
    assert!(matches!(error, KeySetError::Unusable(_)), "{error:?}");
}

#[tokio::test]
async fn too_many_keys_are_refused() {
    let public = issuer_key().verifying_key().to_jwk();
    let keys = vec![public; 33].join(",");
    let error = refused_document(FakeFetcher::serving(format!(r#"{{"keys":[{keys}]}}"#))).await;
    assert!(
        matches!(error, KeySetError::TooManyKeys { count: 33, max: 32 }),
        "{error:?}"
    );
}

#[tokio::test]
async fn non_200_answers_are_refused() {
    for code in [404, 500, 204, 304] {
        let error = refused_document(FakeFetcher::new(move |_, _| async move {
            Ok(status(code, None))
        }))
        .await;
        assert!(
            matches!(error, KeySetError::Status(s) if s.as_u16() == code),
            "{code}: {error:?}"
        );
    }
}

#[tokio::test]
async fn redirects_are_refused_unless_allowed() {
    let jwks = jwks_json(&[&issuer_key()]);
    let redirecting = move |target: &'static str| {
        let jwks = jwks.clone();
        FakeFetcher::new(move |call, _| {
            let body = jwks.clone();
            async move {
                if call == 1 {
                    Ok(status(302, Some(target)))
                } else {
                    Ok(ok(body))
                }
            }
        })
    };
    let error = refused_document(redirecting("https://keys.example.com/jwks")).await;
    assert!(matches!(error, KeySetError::Redirect { .. }), "{error:?}");

    let allowed = |fetcher: &FakeFetcher| {
        RemoteJwks::builder(JWKS_URL)
            .fetcher(fetcher.clone())
            .timer(FakeTimer::default())
            .allow_redirects()
            .build()
            .expect("build")
    };
    let calls = Calls::default();
    // Allowed: the same origin (scheme, host and port), as an absolute path
    // or an absolute URL.
    for (target, followed) in [
        ("/v2/jwks", "https://id.example.com/v2/jwks"),
        (
            "https://ID.example.com:443/v3/jwks",
            "https://id.example.com:443/v3/jwks",
        ),
    ] {
        let fetcher = redirecting(target);
        let layer = remote_layer(allowed(&fetcher), &Rejections::default());
        assert_status(
            &send(&layer, &calls, bearer(&valid_token())).await,
            StatusCode::OK,
        );
        let urls = fetcher.urls.lock().expect("lock").clone();
        assert_eq!(urls.len(), 2);
        assert_eq!(urls[1].to_ascii_lowercase(), followed.to_ascii_lowercase());
    }
    // Never another origin, never a downgrade to http (loopback included),
    // never a relative path, even when allowed.
    for target in [
        "https://keys.example.com/jwks",
        "https://id.example.com:8443/jwks",
        "http://id.example.com/jwks",
        "http://127.0.0.1:6379/jwks",
        "http://localhost/jwks",
        "jwks2",
    ] {
        let fetcher = redirecting(target);
        let rejections = Rejections::default();
        let layer = remote_layer(allowed(&fetcher), &rejections);
        let response = send(&layer, &calls, bearer(&valid_token())).await;
        assert_status(&response, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            matches!(
                key_set_error(rejections.last()),
                KeySetError::RedirectRefused { .. }
            ),
            "{target}"
        );
        assert_eq!(fetcher.count(), 1, "{target} was fetched");
    }
    // A redirect loop ends.
    let looping = FakeFetcher::new(|_, _| async { Ok(status(307, Some("/again"))) });
    let rejections = Rejections::default();
    let layer = remote_layer(allowed(&looping), &rejections);
    send(&layer, &calls, bearer(&valid_token())).await;
    assert_eq!(looping.count(), 6);
    assert!(matches!(
        key_set_error(rejections.last()),
        KeySetError::RedirectRefused { .. }
    ));
}

fn build_error(builder: latticegate_tower::RemoteJwksBuilder) -> String {
    match builder.build() {
        Ok(_) => panic!("must not build"),
        Err(ConfigError::Invalid(message)) => message,
        Err(other) => panic!("{other:?}"),
    }
}

#[test]
fn urls_and_limits_are_checked_when_built() {
    let fake = || FakeFetcher::serving(String::new());
    let with = |url: &str| RemoteJwks::builder(url).fetcher(fake());
    for (url, expected) in [
        ("http://id.example.com/jwks", "plain http is refused"),
        ("http://10.0.0.7/jwks", "plain http is refused"),
        ("ftp://id.example.com/jwks", "only https"),
        (
            "https://user:secret@id.example.com/jwks",
            "user information",
        ),
        ("/.well-known/jwks.json", "no host"),
        ("not a url", "not a valid URL"),
        // `http::Uri` parses these and reports no port, so the default one
        // would be used in silence. The last ones are passwords.
        ("https://id.example.com:notaport/jwks", "not a port"),
        ("https://id.example.com:99999/jwks", "not a port"),
        ("https://id.example.com:+443/jwks", "not a port"),
        ("http://[::1]:x/jwks", "not a port"),
        (
            "https://user:secret/secret@id.example.com/jwks",
            "not a port",
        ),
        (
            "https://user:secret?secret@id.example.com/jwks",
            "not a port",
        ),
        ("https://user:secret#secret@id.example.com/", "not a port"),
        ("user:secret@id.example.com/jwks", "not a valid URL"),
        ("https:/user:secret@id.example.com/jwks", "not a valid URL"),
        (
            "https:\\\\user:secret@id.example.com/jwks",
            "not a valid URL",
        ),
    ] {
        let printed = format!("{:?}", with(url));
        let message = build_error(with(url));
        assert!(message.contains(expected), "{url}: {message}");
        for text in [printed, message] {
            assert!(!text.contains("secret"), "{url}: {text}");
        }
    }
    for url in [
        "https://id.example.com/jwks",
        "http://localhost:3030/.well-known/jwks.json",
        "http://127.0.0.1:8080/jwks",
        "http://[::1]/jwks",
        "http://[::1]:8080/jwks",
        "https://id.example.com:8443/jwks",
        "https://id.example.com:/jwks",
    ] {
        with(url).build().expect(url);
    }
    with("http://10.0.0.7/jwks")
        .danger_allow_http()
        .build()
        .expect("explicit opt-in");
    let _ = base_limits_at_the_caps(fake());

    let base = || with("https://id.example.com/jwks");
    for (builder, expected) in [
        (
            base().cooldown(Duration::ZERO),
            "cool-down is under one second",
        ),
        (
            base().cooldown(Duration::from_millis(999)),
            "cool-down is under one second",
        ),
        (
            base().cache_lifetime(Duration::from_secs(10)),
            "shorter than the cool-down",
        ),
        (
            base().cooldown(Duration::from_secs(301)),
            "cool-down is over five minutes",
        ),
        (
            base().cache_lifetime(Duration::from_secs(86_401)),
            "cache lifetime is over one day",
        ),
        (
            base().cache_lifetime(Duration::MAX),
            "cache lifetime is over one day",
        ),
        (base().timeout(Duration::ZERO), "timeout"),
        (base().timeout(Duration::from_secs(31)), "timeout"),
        (base().max_body_len(0), "size limits"),
        (base().max_keys(0), "size limits"),
    ] {
        let message = build_error(builder);
        assert!(message.contains(expected), "{message}");
    }
}

#[cfg(not(feature = "fetch"))]
#[test]
fn without_the_fetch_feature_a_fetcher_is_required() {
    let message = build_error(RemoteJwks::builder("https://id.example.com/jwks"));
    assert!(message.contains("enable the `fetch` feature"), "{message}");
}

#[tokio::test]
async fn a_remote_configuration_is_checked_before_the_first_fetch() {
    let fetcher = FakeFetcher::serving(jwks_json(&[&issuer_key()]));
    let timer = FakeTimer::default();
    for builder in [
        AuthLayer::builder()
            .issuer(ISSUER)
            .jwks(remote(&fetcher, &timer)),
        AuthLayer::builder()
            .issuer(ISSUER)
            .audience(AUDIENCE)
            .leeway(601)
            .jwks(remote(&fetcher, &timer)),
        AuthLayer::builder()
            .issuer(ISSUER)
            .audience(AUDIENCE)
            .jwks(remote(&fetcher, &timer))
            .key(issuer_key().verifying_key()),
        AuthLayer::builder()
            .issuer(ISSUER)
            .audience(AUDIENCE)
            .jwks(remote(&fetcher, &timer))
            .jwks(remote(&fetcher, &timer)),
    ] {
        assert!(builder.build().is_err());
    }
    assert_eq!(fetcher.count(), 0);
}

#[tokio::test]
async fn one_remote_set_can_serve_several_layers() {
    let fetcher = FakeFetcher::serving(jwks_json(&[&issuer_key()]));
    let jwks = remote(&fetcher, &FakeTimer::default());
    let orders = remote_layer(jwks.clone(), &Rejections::default());
    let billing = AuthLayer::builder()
        .issuer(ISSUER)
        .audience("billing-api")
        .jwks(jwks.clone())
        .build()
        .expect("build");
    jwks.preload().await.expect("preload");
    assert_eq!(fetcher.count(), 1);
    let calls = Calls::default();
    assert_status(
        &send(&orders, &calls, bearer(&valid_token())).await,
        StatusCode::OK,
    );
    let billing_token = sign(
        &issuer_key(),
        &latticegate_tower::jose::Claims::new(ISSUER, "u", "billing-api"),
    );
    assert_status(
        &send(&billing, &calls, bearer(&billing_token)).await,
        StatusCode::OK,
    );
    assert_status(
        &send(&billing, &calls, bearer(&valid_token())).await,
        StatusCode::UNAUTHORIZED,
    );
    assert_eq!(fetcher.count(), 1);
}

/// Readiness that belongs to the instance, as with `Buffer` or
/// `ConcurrencyLimit`: a clone is not ready, and calling it panics.
struct Strict {
    ready: bool,
}

impl Clone for Strict {
    fn clone(&self) -> Self {
        Self { ready: false }
    }
}

impl tower::Service<http::Request<String>> for Strict {
    type Response = http::Response<String>;
    type Error = std::convert::Infallible;
    type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(
        &mut self,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.ready = true;
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, _request: http::Request<String>) -> Self::Future {
        assert!(self.ready, "called without poll_ready on this instance");
        self.ready = false;
        std::future::ready(Ok(http::Response::new("ok".to_owned())))
    }
}

#[tokio::test]
async fn the_inner_service_is_made_ready_again_after_waiting_for_keys() {
    use tower::Service as _;
    let fetcher = FakeFetcher::serving(jwks_json(&[&issuer_key()]));
    let layer = remote_layer(
        remote(&fetcher, &FakeTimer::default()),
        &Rejections::default(),
    );
    let mut service = layer.layer(Strict { ready: false });
    // Cold cache: the request waits for the fetch without holding the
    // instance poll_ready made ready, then makes a clone ready and calls it.
    let response = service
        .ready()
        .await
        .expect("ready")
        .call(bearer(&valid_token()))
        .await
        .expect("infallible");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(fetcher.count(), 1);
}

// ---------------------------------------------------------------------------
// Regressions from the automated adversarial review
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_panicking_fetch_counts_as_a_failed_attempt_and_the_next_one_recovers() {
    let jwks = jwks_json(&[&issuer_key()]);
    let fetcher = FakeFetcher::new(move |call, _| {
        let body = jwks.clone();
        async move {
            assert!(call != 1, "a bug in a custom JwksFetcher");
            Ok(ok(body))
        }
    });
    let timer = FakeTimer::default();
    let rejections = Rejections::default();
    let layer = remote_layer(remote(&fetcher, &timer), &rejections);
    let calls = Calls::default();
    let request = |layer: &AuthLayer| {
        tokio::spawn(
            layer
                .layer(common::inner(&calls))
                .oneshot(bearer(&valid_token())),
        )
    };
    let first = request(&layer).await.expect("no request panics");
    assert_status(&first.expect("infallible"), StatusCode::SERVICE_UNAVAILABLE);
    let error = key_set_error(rejections.last());
    assert!(matches!(error, KeySetError::Fetch(_)), "{error:?}");
    assert!(error.to_string().contains("panicked"), "{error}");
    // The panic counts as an attempt: nothing new within the cool-down.
    let second = request(&layer).await.expect("no request panics");
    assert_status(
        &second.expect("infallible"),
        StatusCode::SERVICE_UNAVAILABLE,
    );
    assert_eq!(fetcher.count(), 1);
    timer.advance(COOLDOWN);
    let third = request(&layer).await.expect("no request panics");
    assert_status(&third.expect("infallible"), StatusCode::OK);
    assert_eq!(fetcher.count(), 2);
}

/// A timer whose first `sleep` panics.
#[derive(Clone, Default)]
struct PanickyTimer {
    inner: FakeTimer,
    sleeps: Arc<std::sync::atomic::AtomicUsize>,
}

impl latticegate_tower::Timer for PanickyTimer {
    fn now(&self) -> Duration {
        self.inner.now()
    }

    fn sleep(&self, duration: Duration) -> latticegate_tower::BoxFuture<()> {
        assert!(
            self.sleeps.fetch_add(1, Ordering::SeqCst) > 0,
            "a bug in a Timer"
        );
        self.inner.sleep(duration)
    }
}

#[tokio::test]
async fn a_panicking_timer_does_not_poison_the_cache() {
    let fetcher = FakeFetcher::serving(jwks_json(&[&issuer_key()]));
    let timer = PanickyTimer::default();
    let jwks = RemoteJwks::builder(JWKS_URL)
        .fetcher(fetcher.clone())
        .timer(timer.clone())
        .build()
        .expect("build");
    let rejections = Rejections::default();
    let layer = remote_layer(jwks, &rejections);
    let calls = Calls::default();
    let first = tokio::spawn(
        layer
            .layer(common::inner(&calls))
            .oneshot(bearer(&valid_token())),
    )
    .await
    .expect("no request panics")
    .expect("infallible");
    assert_status(&first, StatusCode::SERVICE_UNAVAILABLE);
    timer.inner.advance(COOLDOWN);
    assert_status(
        &send(&layer, &calls, bearer(&valid_token())).await,
        StatusCode::OK,
    );
}

fn duplicate_kid_set() -> String {
    let public = issuer_key().verifying_key().to_jwk();
    format!(r#"{{"keys":[{public},{public}]}}"#)
}

#[tokio::test]
async fn a_set_the_verifier_refuses_does_not_replace_the_cached_one() {
    let rotated = key(Algorithm::MlDsa65, 2);
    let good = jwks_json(&[&issuer_key()]);
    let fixed = jwks_json(&[&issuer_key(), &rotated]);
    let broken = duplicate_kid_set();
    let fetcher = FakeFetcher::new(move |call, _| {
        let body = match call {
            1 => good.clone(),
            2 => broken.clone(),
            _ => fixed.clone(),
        };
        async move { Ok(ok(body)) }
    });
    let timer = FakeTimer::default();
    let rejections = Rejections::default();
    let layer = remote_layer(remote(&fetcher, &timer), &rejections);
    let calls = Calls::default();
    assert_status(
        &send(&layer, &calls, bearer(&valid_token())).await,
        StatusCode::OK,
    );
    // Anyone's made-up key ID makes it fetch the broken set...
    timer.advance(COOLDOWN);
    let response = send(&layer, &calls, bearer(&forged_token())).await;
    assert_status(&response, StatusCode::UNAUTHORIZED);
    assert_eq!(fetcher.count(), 2);
    // ...which is refused: valid tokens keep verifying with the cached set.
    assert_status(
        &send(&layer, &calls, bearer(&valid_token())).await,
        StatusCode::OK,
    );
    // The refusal counts as an attempt; after the cool-down the fixed set,
    // with the issuer's new key, is picked up.
    let new_token = sign(&rotated, &claims());
    assert_status(
        &send(&layer, &calls, bearer(&new_token)).await,
        StatusCode::UNAUTHORIZED,
    );
    assert_eq!(fetcher.count(), 2);
    timer.advance(COOLDOWN);
    assert_status(
        &send(&layer, &calls, bearer(&new_token)).await,
        StatusCode::OK,
    );
    assert_eq!(fetcher.count(), 3);
}

#[tokio::test]
async fn a_refused_set_at_cold_start_is_503_until_the_issuer_fixes_it() {
    let good = jwks_json(&[&issuer_key()]);
    let broken = duplicate_kid_set();
    let fetcher = FakeFetcher::new(move |call, _| {
        let body = if call == 1 {
            broken.clone()
        } else {
            good.clone()
        };
        async move { Ok(ok(body)) }
    });
    let timer = FakeTimer::default();
    let rejections = Rejections::default();
    let layer = remote_layer(remote(&fetcher, &timer), &rejections);
    let calls = Calls::default();
    let response = send(&layer, &calls, bearer(&valid_token())).await;
    assert_status(&response, StatusCode::SERVICE_UNAVAILABLE);
    // Retry-After: when the next fetch is allowed, not when a cache expires.
    assert_eq!(header(&response, "retry-after"), Some("30"));
    assert!(matches!(
        key_set_error(rejections.last()),
        KeySetError::Unusable(_)
    ));
    timer.advance(Duration::from_secs(10));
    let response = send(&layer, &calls, bearer(&valid_token())).await;
    assert_eq!(header(&response, "retry-after"), Some("20"));
    timer.advance(Duration::from_secs(20));
    assert_status(
        &send(&layer, &calls, bearer(&valid_token())).await,
        StatusCode::OK,
    );
    assert_eq!(fetcher.count(), 2);
}

#[tokio::test]
async fn a_request_waiting_for_keys_holds_no_inner_capacity() {
    let gate = Gate::default();
    let jwks = jwks_json(&[&issuer_key()]);
    let waiting = gate.clone();
    let fetcher = FakeFetcher::new(move |call, _| {
        let (wait, body) = (waiting.wait(), jwks.clone());
        async move {
            if call > 1 {
                wait.await;
            }
            Ok(ok(body))
        }
    });
    let timer = FakeTimer::default();
    let layer = remote_layer(remote(&fetcher, &timer), &Rejections::default());
    let calls = Calls::default();
    // At most one request inside the protected service at a time.
    let service = tower::ServiceBuilder::new()
        .layer(layer)
        .concurrency_limit(1)
        .service(common::inner(&calls));
    let response = service
        .clone()
        .oneshot(bearer(&valid_token()))
        .await
        .expect("infallible");
    assert_status(&response, StatusCode::OK);
    timer.advance(COOLDOWN);
    // A made-up key ID parks a request on a refetch that hangs...
    let forged = tokio::spawn(service.clone().oneshot(bearer(&forged_token())));
    settle().await;
    assert!(!forged.is_finished());
    // ...and a valid token still gets through at once.
    let valid = tokio::spawn(service.clone().oneshot(bearer(&valid_token())));
    settle().await;
    assert!(
        valid.is_finished(),
        "a valid request waited behind a forged one"
    );
    gate.open();
    let forged = forged.await.expect("task").expect("infallible");
    assert_status(&forged, StatusCode::UNAUTHORIZED);
    let valid = valid.await.expect("task").expect("infallible");
    assert_status(&valid, StatusCode::OK);
    assert_eq!(calls.count(), 2);
}

#[tokio::test]
async fn keys_are_never_used_at_or_after_the_end_of_their_lifetime() {
    let jwks = jwks_json(&[&issuer_key()]);
    let fetcher = FakeFetcher::new(move |call, _| {
        let body = jwks.clone();
        async move {
            if call == 1 {
                Ok(ok(body))
            } else {
                Err(FetchError::new("connection refused"))
            }
        }
    });
    let timer = FakeTimer::default();
    let layer = remote_layer(remote(&fetcher, &timer), &Rejections::default());
    let calls = Calls::default();
    send(&layer, &calls, bearer(&valid_token())).await;
    // Early refreshes at 240 s and 270 s fail; the set stays in use...
    for at in [240, 270] {
        timer.advance(Duration::from_secs(if at == 240 { 240 } else { 30 }));
        assert_status(
            &send(&layer, &calls, bearer(&valid_token())).await,
            StatusCode::OK,
        );
    }
    assert_eq!(fetcher.count(), 3);
    // ...up to 1 ns before its 300 s are over...
    timer.advance(Duration::from_secs(30) - Duration::from_nanos(1));
    assert_status(
        &send(&layer, &calls, bearer(&valid_token())).await,
        StatusCode::OK,
    );
    assert_eq!(fetcher.count(), 3);
    // ...and not at 300 s.
    timer.advance(Duration::from_nanos(1));
    assert_status(
        &send(&layer, &calls, bearer(&valid_token())).await,
        StatusCode::SERVICE_UNAVAILABLE,
    );
    assert_eq!(fetcher.count(), 4);
}

#[tokio::test]
async fn fetches_again_once_the_lifetime_is_over() {
    let fetcher = FakeFetcher::serving(jwks_json(&[&issuer_key()]));
    let timer = FakeTimer::default();
    let jwks = RemoteJwks::builder(JWKS_URL)
        .fetcher(fetcher.clone())
        .timer(timer.clone())
        .cache_lifetime(Duration::from_secs(60))
        .cooldown(Duration::from_secs(10))
        .build()
        .expect("build");
    let layer = remote_layer(jwks, &Rejections::default());
    let calls = Calls::default();
    send(&layer, &calls, bearer(&valid_token())).await;
    timer.advance(Duration::from_secs(39)); // refresh window from 40 s
    send(&layer, &calls, bearer(&valid_token())).await;
    assert_eq!(fetcher.count(), 1);
    timer.advance(Duration::from_secs(22)); // 61 s: expired
    assert_status(
        &send(&layer, &calls, bearer(&valid_token())).await,
        StatusCode::OK,
    );
    assert_eq!(fetcher.count(), 2);
}

#[tokio::test]
async fn a_timer_that_goes_backwards_neither_panics_nor_extends_the_cache() {
    let jwks = jwks_json(&[&issuer_key()]);
    let fetcher = FakeFetcher::new(move |call, _| {
        let body = jwks.clone();
        async move {
            if call == 1 {
                Err(FetchError::new("connection refused"))
            } else {
                Ok(ok(body))
            }
        }
    });
    let timer = FakeTimer::default();
    timer.advance(Duration::from_secs(1_000));
    let rejections = Rejections::default();
    let layer = remote_layer(remote(&fetcher, &timer), &rejections);
    let calls = Calls::default();
    // A failure, then a success after the cool-down.
    send(&layer, &calls, bearer(&valid_token())).await;
    timer.advance(COOLDOWN);
    assert_status(
        &send(&layer, &calls, bearer(&valid_token())).await,
        StatusCode::OK,
    );
    assert_eq!(fetcher.count(), 2);
    // The clock jumps back before that fetch: the set is not trusted (a
    // clock that goes back must not make it look younger); the success
    // cleared the earlier failure, so a routine fetch is made at once.
    timer.rewind(Duration::from_secs(10));
    assert_status(
        &send(&layer, &calls, bearer(&valid_token())).await,
        StatusCode::OK,
    );
    assert_eq!(fetcher.count(), 3);
    // Forward again: the newest set is used, no fetch.
    timer.advance(Duration::from_secs(20));
    assert_status(
        &send(&layer, &calls, bearer(&valid_token())).await,
        StatusCode::OK,
    );
    assert_eq!(fetcher.count(), 3);
}

/// Runs a future to completion on the current thread, without Tokio.
fn block_on<F: Future>(future: F) -> F::Output {
    use std::task::{Context, Poll, Wake, Waker};
    struct Unpark(std::thread::Thread);
    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    loop {
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(output) => return output,
            Poll::Pending => std::thread::park(),
        }
    }
}

#[test]
fn the_default_timer_without_a_tokio_runtime_is_an_error_not_a_panic() {
    let fetcher = FakeFetcher::serving(jwks_json(&[&issuer_key()]));
    let jwks = RemoteJwks::builder(JWKS_URL)
        .fetcher(fetcher.clone())
        .build()
        .expect("build");
    let layer = remote_layer(jwks, &Rejections::default());
    let headers = bearer(&valid_token()).headers().clone();
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        block_on(layer.authenticate(&headers)).map(|_| ())
    }))
    .expect("no panic");
    match outcome {
        Err(Rejection::KeysUnavailable {
            error: KeySetError::NoRuntime,
            ..
        }) => {}
        other => panic!("{other:?}"),
    }
    assert_eq!(fetcher.count(), 0);
}

#[test]
fn another_executor_works_with_its_own_timer() {
    let fetcher = FakeFetcher::serving(jwks_json(&[&issuer_key()]));
    let layer = remote_layer(
        remote(&fetcher, &FakeTimer::default()),
        &Rejections::default(),
    );
    let headers = bearer(&valid_token()).headers().clone();
    let verified = block_on(layer.authenticate(&headers)).expect("valid");
    assert_eq!(verified.claims.sub.as_deref(), Some("user-123"));
    assert_eq!(fetcher.count(), 1);
}

#[test]
fn urls_never_leak_their_query_or_user_information() {
    let fetcher = FakeFetcher::serving(String::new());
    let jwks = RemoteJwks::builder("https://id.example.com/jwks?api_key=SECRET")
        .fetcher(fetcher)
        .build()
        .expect("build");
    let printed = format!("{jwks:?}");
    assert!(!printed.contains("SECRET"), "{printed}");
    assert!(printed.contains("https://id.example.com/jwks"), "{printed}");
    let builder = RemoteJwks::builder("https://user:SECRET@id.example.com/jwks?token=SECRET");
    let printed = format!("{builder:?}");
    assert!(!printed.contains("SECRET"), "{printed}");
}

#[tokio::test]
async fn redirect_targets_in_errors_are_redacted() {
    let fetcher = FakeFetcher::new(|_, _| async {
        Ok(status(
            302,
            Some("https://evil.example/jwks?session=SECRET"),
        ))
    });
    let rejections = Rejections::default();
    let jwks = RemoteJwks::builder(JWKS_URL)
        .fetcher(fetcher)
        .timer(FakeTimer::default())
        .allow_redirects()
        .build()
        .expect("build");
    let layer = remote_layer(jwks, &rejections);
    send(&layer, &Calls::default(), bearer(&valid_token())).await;
    let error = key_set_error(rejections.last());
    assert!(
        matches!(error, KeySetError::RedirectRefused { .. }),
        "{error:?}"
    );
    for text in [error.to_string(), format!("{error:?}")] {
        assert!(!text.contains("SECRET"), "{text}");
    }
}

fn base_limits_at_the_caps(fetcher: FakeFetcher) -> RemoteJwks {
    RemoteJwks::builder(JWKS_URL)
        .fetcher(fetcher)
        .cooldown(latticegate_tower::MAX_COOLDOWN)
        .cache_lifetime(latticegate_tower::MAX_CACHE_LIFETIME)
        .timeout(latticegate_tower::MIN_COOLDOWN)
        .build()
        .expect("the caps themselves are accepted")
}

#[tokio::test]
async fn a_request_that_waited_never_gets_an_expired_set() {
    use tower::Service as _;
    let old = issuer_key();
    let other = key(Algorithm::MlDsa65, 4);
    let first = jwks_json(&[&old]);
    let second = jwks_json(&[&old, &other]);
    let fetcher = FakeFetcher::new(move |call, _| {
        let body = if call == 1 {
            first.clone()
        } else {
            second.clone()
        };
        async move {
            if call >= 3 {
                Err(FetchError::new("connection refused"))
            } else {
                Ok(ok(body))
            }
        }
    });
    let timer = FakeTimer::default();
    let layer = remote_layer(remote(&fetcher, &timer), &Rejections::default());
    let calls = Calls::default();
    send(&layer, &calls, bearer(&valid_token())).await;
    // A request whose key is not in the first set is set aside, waiting for
    // keys, without being polled yet.
    timer.advance(Duration::from_secs(1));
    let token = sign(&other, &claims());
    let mut service = layer.layer(common::inner(&calls));
    let waiting = service.ready().await.expect("ready").call(bearer(&token));
    // Meanwhile another request installs a second set with that key...
    assert_status(&send(&layer, &calls, bearer(&token)).await, StatusCode::OK);
    assert_eq!(fetcher.count(), 2);
    // ...which then expires, and its refresh fails (the cool-down starts).
    timer.advance(Duration::from_secs(300));
    assert_status(
        &send(&layer, &calls, bearer(&valid_token())).await,
        StatusCode::SERVICE_UNAVAILABLE,
    );
    assert_eq!(fetcher.count(), 3);
    // The waiting request must not be verified with the expired set.
    let response = waiting.await.expect("infallible");
    assert_ne!(response.status(), StatusCode::OK);
    assert_eq!(fetcher.count(), 3);
}
