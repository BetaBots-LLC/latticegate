//! The adapter kit's request cases (`vectors/adapter-cases/cases.json`, read
//! by latticegate-tower's `tests/adapter_cases/`), through actix-web: an
//! `HttpServer` on a loopback socket, with `AuthMiddleware` in front of the
//! route, and with the `Auth` extractor alone; then what only actix-web has
//! to show: a refused request is answered before its body is read.

#[path = "../../tower/tests/adapter_cases/mod.rs"]
mod adapter_cases;

use std::net::SocketAddr;
use std::time::Duration;

use actix_web::dev::{ServerHandle, Service as _};
use actix_web::{App, HttpMessage as _, HttpResponse, HttpServer, web};
use adapter_cases::{Fixture, KIT_CASES, Recorder, Report, send, send_raw};
use latticegate_actix::{Auth, AuthLayer, AuthMiddleware};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// The header in which `/create` returns the subject it saw.
const SUBJECT_HEADER: &str = "x-subject";

/// The protected route: `{"user": <sub>}` of the verified token, recorded.
async fn orders(recorder: web::Data<Recorder>, Auth(token): Auth) -> HttpResponse {
    let subject = token.claims.sub.unwrap_or_default();
    recorder.saw(&subject);
    HttpResponse::Ok().json(serde_json::json!({ "user": subject }))
}

/// A handler that reads a JSON body after the token.
async fn create(Auth(token): Auth, body: web::Json<serde_json::Value>) -> HttpResponse {
    let subject = token.claims.sub.unwrap_or_default();
    HttpResponse::Ok()
        .insert_header((SUBJECT_HEADER, subject))
        .json(body.into_inner())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// `.wrap(AuthMiddleware)`, and `Auth` in the handler.
    Middleware,
    /// `.app_data(AuthMiddleware)`: `Auth` verifies the request itself.
    Extractor,
}

struct Running {
    addr: SocketAddr,
    handle: ServerHandle,
}

impl Running {
    async fn stop(self) {
        self.handle.stop(true).await;
    }
}

/// Serves the fixture's path (every method) and `/create` (POST, JSON) on
/// a loopback port; outside the adapter, middleware plants a verified token
/// for another subject when the case asks for one.
fn start(mode: Mode, layer: AuthLayer, fixture: &Fixture) -> Running {
    let auth = AuthMiddleware::from(layer);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
    let addr = listener.local_addr().expect("address");
    let path = fixture.path.clone();
    let planting = fixture.planting();
    let recorder = web::Data::new(fixture.recorder());
    let server = match mode {
        Mode::Middleware => HttpServer::new(move || {
            let planting = planting.clone();
            App::new()
                .app_data(recorder.clone())
                .route(&path, web::route().to(orders))
                .route("/create", web::post().to(create))
                .wrap(auth.clone())
                // The last `wrap` runs first: the planting comes before the adapter.
                .wrap_fn(move |request, service| {
                    if let Some(token) = planting.get() {
                        request.extensions_mut().insert(token);
                    }
                    service.call(request)
                })
        })
        .workers(1)
        .listen(listener)
        .expect("listen")
        .run(),
        Mode::Extractor => HttpServer::new(move || {
            let planting = planting.clone();
            App::new()
                .app_data(auth.clone())
                .app_data(recorder.clone())
                .route(&path, web::route().to(orders))
                .route("/create", web::post().to(create))
                .wrap_fn(move |request, service| {
                    if let Some(token) = planting.get() {
                        request.extensions_mut().insert(token);
                    }
                    service.call(request)
                })
        })
        .workers(1)
        .listen(listener)
        .expect("listen")
        .run(),
    };
    let handle = server.handle();
    actix_web::rt::spawn(server);
    Running { addr, handle }
}

async fn run_cases(mode: Mode) {
    let fixture = Fixture::new().await;
    let keys = start(mode, fixture.layer(), &fixture);
    let outage = start(mode, fixture.outage_layer().await, &fixture);
    let mut report = Report::new(&format!("actix-web, {mode:?}"));
    for case in fixture.cases() {
        let server = if case.outage { &outage } else { &keys };
        fixture.begin(case);
        let answer = send(server.addr, case).await;
        let observed = fixture.finish(case);
        report.add(case, case.check_http(&fixture, &answer, &observed));
    }
    keys.stop().await;
    outage.stop().await;
    report.finish(KIT_CASES);
}

#[actix_web::test]
async fn the_middleware_answers_every_case_of_the_kit() {
    run_cases(Mode::Middleware).await;
}

#[actix_web::test]
async fn the_extractor_alone_answers_every_case_of_the_kit() {
    run_cases(Mode::Extractor).await;
}

#[actix_web::test]
async fn a_refused_request_is_answered_before_its_body_is_read() {
    let fixture = Fixture::new().await;
    let server = start(Mode::Middleware, fixture.layer(), &fixture);
    let valid = String::from_utf8(
        fixture
            .cases()
            .iter()
            .find(|case| case.status == 200)
            .expect("a valid case")
            .authorization()[0]
            .to_vec(),
    )
    .expect("ASCII");
    let post = |content_type: &'static [u8], body: &'static [u8], token: Option<String>| {
        let addr = server.addr;
        async move {
            let mut headers: Vec<(&str, Vec<u8>)> = vec![("content-type", content_type.to_vec())];
            if let Some(token) = token {
                headers.push(("authorization", token.into_bytes()));
            }
            let headers: Vec<(&str, &[u8])> = headers
                .iter()
                .map(|(name, value)| (*name, value.as_slice()))
                .collect();
            send_raw(addr, "POST", "/create", &headers, body).await
        }
    };
    // Without a token: 401 from the middleware, not the body extractor's
    // 415 (unknown content type) or 400 (malformed JSON).
    for (content_type, body) in [
        (&b"application/x-unknown"[..], &b"hello"[..]),
        (b"application/json", b"{"),
    ] {
        let answer = post(content_type, body, None).await;
        assert_eq!(
            answer.status,
            401,
            "{:?}",
            String::from_utf8_lossy(content_type)
        );
        assert_eq!(answer.header("www-authenticate").as_deref(), Some("Bearer"));
        assert_eq!(
            answer.body,
            br#"{"error":"unauthorized","message":"Authentication required."}"#
        );
        assert_eq!(fixture.finish(&fixture.cases()[0]).codes.len(), 1);
    }
    // With a valid token, the handler's body extractor sees the same bodies
    // and refuses them itself (actix-web's `Json` answers 400 to both).
    for (content_type, body) in [
        (&b"application/x-unknown"[..], &b"hello"[..]),
        (b"application/json", b"{"),
    ] {
        let answer = post(content_type, body, Some(valid.clone())).await;
        assert!(matches!(answer.status, 400 | 415), "{}", answer.status);
        assert_eq!(answer.header("www-authenticate"), None);
        assert!(fixture.finish(&fixture.cases()[0]).codes.is_empty());
    }
    let ok = post(b"application/json", b"{\"n\":1}", Some(valid)).await;
    assert_eq!(ok.status, 200);
    assert_eq!(
        ok.header(SUBJECT_HEADER).as_deref(),
        Some(fixture.subject.as_str())
    );
    assert_eq!(ok.body, b"{\"n\":1}");

    // A body announced and never sent: the refusal does not wait for it.
    let mut stream = tokio::net::TcpStream::connect(server.addr)
        .await
        .expect("connect");
    stream
        .write_all(
            b"POST /create HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\n\
              content-length: 1000\r\n\r\n{",
        )
        .await
        .expect("write");
    let mut head = vec![0; 1024];
    let read = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut head))
        .await
        .expect("an answer without the body")
        .expect("read");
    let head = String::from_utf8_lossy(&head[..read]);
    assert!(head.starts_with("HTTP/1.1 401"), "{head}");
    drop(stream);
    server.stop().await;
}

#[derive(Clone, Debug, serde::Deserialize)]
struct TenantClaims {
    sub: String,
    tenant: String,
}

#[actix_web::test]
async fn typed_claims_and_a_missing_middleware() {
    use actix_web::test::{TestRequest, call_service, init_service, read_body};
    use latticegate_actix::MissingAuthMiddleware;
    use latticegate_actix::jose::{AccessClaims, AccessTokenIssuer, Algorithm, SigningKey};

    async fn typed(Auth(token): Auth<TenantClaims>) -> String {
        format!("{}@{}", token.claims.sub, token.claims.tenant)
    }
    async fn plain(Auth(token): Auth) -> String {
        token.claims.sub.unwrap_or_default()
    }
    let issuer = AccessTokenIssuer::builder()
        .issuer("https://id.example.com")
        .audience("orders-api")
        .key(SigningKey::generate(Algorithm::MlDsa65).expect("key"))
        .build()
        .expect("issuer");
    let auth = AuthMiddleware::builder()
        .issuer("https://id.example.com")
        .audience("orders-api")
        .key(issuer.verifying_key())
        .claims::<TenantClaims>()
        .build()
        .expect("middleware");
    let app = init_service(
        App::new()
            .route("/typed", web::get().to(typed))
            .route("/plain", web::get().to(plain))
            .wrap(auth),
    )
    .await;
    let token = issuer
        .sign(&AccessClaims::new("user-123").with("tenant", "acme"))
        .expect("token");
    let request = |path: &str| {
        TestRequest::get()
            .uri(path)
            .insert_header(("authorization", format!("Bearer {token}")))
            .to_request()
    };
    let response = call_service(&app, request("/typed")).await;
    assert_eq!(response.status(), 200);
    assert_eq!(read_body(response).await, "user-123@acme");
    // A handler asking for another claims type than the middleware's: a
    // configuration error, 500 with the JSON body of every latticegate
    // middleware, which says nothing about it; explained for the logs.
    let response = call_service(&app, request("/plain")).await;
    assert_eq!(response.status(), 500);
    let error = *response
        .response()
        .extensions()
        .get::<MissingAuthMiddleware>()
        .expect("the error, for a logging middleware");
    assert_eq!(
        response
            .headers()
            .get("cache-control")
            .map(|value| value.as_bytes()),
        Some(&b"no-store"[..])
    );
    assert_eq!(
        read_body(response).await,
        r#"{"error":"server_error","message":"Internal error."}"#
    );
    let explanation = error.to_string();
    assert!(
        explanation.contains(std::any::type_name::<latticegate_actix::jose::Claims>())
            && explanation.contains(".wrap(auth.clone())")
            && explanation.contains(".app_data(auth.clone())"),
        "{explanation}"
    );
}

/// The rule of `Auth` when a route has both an `AuthMiddleware` in front of
/// it and one in its app data: the nearest app data always decides, so a
/// request passes both policies unless they are the same value.
#[actix_web::test]
async fn the_nearest_app_data_policy_is_never_skipped() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use actix_web::test::{TestRequest, call_service, init_service, read_body};
    use latticegate_actix::jose::{
        AccessClaims, AccessTokenIssuer, Algorithm, SigningKey, VerifyingKey,
    };

    async fn handler(Auth(token): Auth) -> String {
        token.claims.sub.unwrap_or_default()
    }
    const ISSUER: &str = "https://id.example.com";
    let issuer = AccessTokenIssuer::builder()
        .issuer(ISSUER)
        .audience("orders-api")
        .key(SigningKey::generate(Algorithm::MlDsa65).expect("key"))
        .build()
        .expect("issuer");
    let trusted = issuer.verifying_key();
    let other_key = SigningKey::generate(Algorithm::MlDsa65)
        .expect("key")
        .verifying_key();
    let policy = |audience: &str, key: &VerifyingKey, scopes: &[&str]| {
        AuthMiddleware::builder()
            .issuer(ISSUER)
            .audience(audience)
            .require_scopes(scopes.iter().copied())
            .key(key.clone())
            .build()
            .expect("middleware")
    };
    let lax = || policy("orders-api", &trusted, &[]);
    let reader = issuer
        .sign(&AccessClaims::new("user-1").scope("orders:read"))
        .expect("token");
    let admin = issuer
        .sign(&AccessClaims::new("user-1").scope("admin"))
        .expect("token");
    let request = |token: &str| {
        TestRequest::get()
            .uri("/admin")
            .insert_header(("authorization", format!("Bearer {token}")))
            .to_request()
    };

    // Each stricter policy as the scope's app data: alone, and behind a lax
    // middleware around the whole application. The answer is the same.
    for (name, strict, status, challenge) in [
        (
            "scope",
            policy("orders-api", &trusted, &["admin"]),
            403,
            r#"Bearer error="insufficient_scope", scope="admin""#,
        ),
        (
            "audience",
            policy("admin-api", &trusted, &[]),
            401,
            r#"Bearer error="invalid_token""#,
        ),
        (
            "key",
            policy("orders-api", &other_key, &[]),
            401,
            r#"Bearer error="invalid_token""#,
        ),
    ] {
        let scope = || {
            web::scope("/admin")
                .app_data(strict.clone())
                .route("", web::get().to(handler))
        };
        let alone = init_service(App::new().service(scope())).await;
        let behind = init_service(App::new().wrap(lax()).service(scope())).await;
        for (form, response) in [
            (
                "alone",
                call_service(&alone, request(&reader))
                    .await
                    .map_into_boxed_body(),
            ),
            (
                "behind",
                call_service(&behind, request(&reader))
                    .await
                    .map_into_boxed_body(),
            ),
        ] {
            assert_eq!(response.status(), status, "{name}, {form}");
            let header = response.headers().get("www-authenticate");
            assert_eq!(
                header.map(|value| value.as_bytes()),
                Some(challenge.as_bytes()),
                "{name}, {form}"
            );
        }
        if name == "scope" {
            let response = call_service(&behind, request(&admin)).await;
            assert_eq!(response.status(), 200);
            assert_eq!(read_body(response).await, "user-1");
        }
        // The control: the strict policy as the scope's own middleware.
        let wrapped = web::scope("/admin")
            .wrap(strict.clone())
            .route("", web::get().to(handler));
        let app = init_service(App::new().wrap(lax()).service(wrapped)).await;
        let response = call_service(&app, request(&reader)).await;
        assert_eq!(response.status(), status, "{name}, as .wrap");
    }

    // The reverse nesting: app data of the application, and another policy
    // as the scope's middleware. The request must pass both.
    let strict = || policy("orders-api", &trusted, &["admin"]);
    for (name, data, wrap) in [
        ("strict app data", strict(), lax()),
        ("strict middleware", lax(), strict()),
    ] {
        let scope = web::scope("/admin")
            .wrap(wrap)
            .route("", web::get().to(handler));
        let app = init_service(App::new().app_data(data).service(scope)).await;
        let response = call_service(&app, request(&reader)).await;
        assert_eq!(response.status(), 403, "{name}");
        let response = call_service(&app, request(&admin)).await;
        assert_eq!(response.status(), 200, "{name}");
    }

    // A clone is the same policy: the middleware's token is taken without
    // verifying again. One built from equal settings is another.
    let refusals = Arc::new(AtomicUsize::new(0));
    let hook = |count: &Arc<AtomicUsize>| {
        let count = Arc::clone(count);
        AuthMiddleware::builder()
            .issuer(ISSUER)
            .audience("orders-api")
            .key(trusted.clone())
            .on_reject(move |_| {
                count.fetch_add(1, Ordering::SeqCst);
            })
            .build()
            .expect("middleware")
    };
    let auth = hook(&refusals);
    assert!(auth.layer().is_same_layer(auth.clone().layer()));
    assert!(!auth.layer().is_same_layer(hook(&refusals).layer()));
    // Between the middleware and the extractor the header is removed: only
    // an extractor that verifies again notices.
    for (name, data, status) in [
        ("clone", auth.clone(), 200),
        ("rebuilt", hook(&refusals), 401),
    ] {
        let app = init_service(
            App::new()
                .app_data(data)
                .route("/admin", web::get().to(handler))
                .wrap_fn(|mut request, service| {
                    request
                        .headers_mut()
                        .remove(actix_web::http::header::AUTHORIZATION);
                    service.call(request)
                })
                .wrap(auth.clone()),
        )
        .await;
        let response = call_service(&app, request(&reader)).await;
        assert_eq!(response.status(), status, "{name}");
    }
    assert_eq!(
        refusals.load(Ordering::SeqCst),
        1,
        "one refusal, reported once"
    );
}
