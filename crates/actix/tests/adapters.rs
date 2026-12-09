//! The adapter cases shared by every Rust adapter (latticegate-tower's
//! `tests/adapter_cases/`), through actix-web: an `HttpServer` on a loopback
//! socket, with `AuthMiddleware` in front of the route, and with the `Auth`
//! extractor alone; then what only actix-web has to show: a refused request
//! is answered before its body is read.

#[path = "../../tower/tests/adapter_cases/mod.rs"]
mod adapter_cases;

use std::net::SocketAddr;
use std::time::Duration;

use actix_web::dev::{ServerHandle, Service as _};
use actix_web::{App, HttpMessage as _, HttpResponse, HttpServer, web};
use adapter_cases::{Fixture, Keys, PATH, SUBJECT, SUBJECT_HEADER, send, send_raw};
use latticegate_actix::{Auth, AuthLayer, AuthMiddleware, VerifiedToken};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

async fn orders(Auth(token): Auth) -> HttpResponse {
    let subject = token.claims.sub.unwrap_or_default();
    HttpResponse::Ok()
        .insert_header((SUBJECT_HEADER, subject.clone()))
        .body(subject)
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

/// Serves [`PATH`] (every method) and `/create` (POST, JSON) on a loopback
/// port; outside the adapter, middleware plants a `VerifiedToken` in every
/// request if `planted` is given.
fn start(mode: Mode, layer: AuthLayer, planted: Option<VerifiedToken>) -> Running {
    let auth = AuthMiddleware::from(layer);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
    let addr = listener.local_addr().expect("address");
    let server = match mode {
        Mode::Middleware => HttpServer::new(move || {
            let planted = planted.clone();
            App::new()
                .route(PATH, web::route().to(orders))
                .route("/create", web::post().to(create))
                .wrap(auth.clone())
                // The last `wrap` runs first: the planting comes before the adapter.
                .wrap_fn(move |request, service| {
                    if let Some(token) = &planted {
                        request.extensions_mut().insert(token.clone());
                    }
                    service.call(request)
                })
        })
        .workers(1)
        .listen(listener)
        .expect("listen")
        .run(),
        Mode::Extractor => HttpServer::new(move || {
            let planted = planted.clone();
            App::new()
                .app_data(auth.clone())
                .route(PATH, web::route().to(orders))
                .route("/create", web::post().to(create))
                .wrap_fn(move |request, service| {
                    if let Some(token) = &planted {
                        request.extensions_mut().insert(token.clone());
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
    let fixture = Fixture::new();
    let planted = fixture.planted().await;
    let mut servers = Vec::new();
    for keys in [Keys::Static, Keys::Outage] {
        for plant in [false, true] {
            let running = start(
                mode,
                fixture.layer_for(keys),
                plant.then(|| planted.clone()),
            );
            servers.push(((keys, plant), running));
        }
    }
    let cases = fixture.http_cases();
    assert!(cases.len() > 30, "{} cases", cases.len());
    for case in &cases {
        let (_, server) = servers
            .iter()
            .find(|(key, _)| *key == (case.keys, case.plant))
            .expect("a server for the case");
        let answer = send(server.addr, case).await;
        case.check_http(&answer, &fixture.take_rejections());
    }
    for (_, server) in servers {
        server.stop().await;
    }
}

#[actix_web::test]
async fn the_middleware_answers_every_adapter_case() {
    run_cases(Mode::Middleware).await;
}

#[actix_web::test]
async fn the_extractor_alone_answers_every_adapter_case() {
    run_cases(Mode::Extractor).await;
}

#[actix_web::test]
async fn a_refused_request_is_answered_before_its_body_is_read() {
    let fixture = Fixture::new();
    let server = start(Mode::Middleware, fixture.layer(), None);
    let valid = format!("Bearer {}", fixture.valid());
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
        assert!(answer.body.is_empty());
        assert_eq!(fixture.take_rejections().len(), 1);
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
        assert!(fixture.take_rejections().is_empty());
    }
    let ok = post(b"application/json", b"{\"n\":1}", Some(valid)).await;
    assert_eq!(ok.status, 200);
    assert_eq!(ok.header(SUBJECT_HEADER).as_deref(), Some(SUBJECT));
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
    // configuration error, 500 with an empty body, explained for the logs.
    let response = call_service(&app, request("/plain")).await;
    assert_eq!(response.status(), 500);
    let error = *response
        .response()
        .extensions()
        .get::<MissingAuthMiddleware>()
        .expect("the error, for a logging middleware");
    assert!(read_body(response).await.is_empty());
    let explanation = error.to_string();
    assert!(
        explanation.contains(std::any::type_name::<latticegate_actix::jose::Claims>())
            && explanation.contains(".wrap(auth.clone())")
            && explanation.contains(".app_data(auth.clone())"),
        "{explanation}"
    );
}
