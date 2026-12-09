//! The adapter cases shared by every Rust adapter (`adapter_cases/`),
//! through axum: `AuthLayer` in front of a `Router` served by `axum::serve`
//! on a loopback socket, the `Auth` extractor in the handler, every request
//! written byte for byte by an HTTP/1.1 client.

mod adapter_cases;

use std::net::SocketAddr;

use adapter_cases::{Case, Fixture, Keys, PATH, SUBJECT_HEADER};
use axum::Router;
use axum::body::Body;
use axum::routing::any;
use http::Request;
use latticegate_tower::{Auth, AuthLayer, VerifiedToken};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

async fn orders(Auth(token): Auth) -> ([(&'static str, String); 1], String) {
    let subject = token.claims.sub.unwrap_or_default();
    ([(SUBJECT_HEADER, subject.clone())], subject)
}

/// The route behind the layer and, outside it, middleware that plants a
/// `VerifiedToken` in every request.
fn app(layer: AuthLayer, planted: Option<VerifiedToken>) -> Router {
    let router = Router::new().route(PATH, any(orders)).layer(layer);
    match planted {
        Some(token) => router.layer(tower::util::MapRequestLayer::new(
            move |mut request: Request<Body>| {
                request.extensions_mut().insert(token.clone());
                request
            },
        )),
        None => router,
    }
}

struct Server {
    addr: SocketAddr,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl Server {
    async fn start(app: Router) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a loopback port");
        let addr = listener.local_addr().expect("address");
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = stopped.await;
                })
                .await
                .expect("serve");
        });
        Self { addr, stop, task }
    }

    async fn stop(self) {
        let _ = self.stop.send(());
        self.task.await.expect("the server stops");
    }
}

#[tokio::test]
async fn axum_answers_every_adapter_case() {
    let fixture = Fixture::new();
    let planted = fixture.planted().await;
    let mut servers = Vec::new();
    for keys in [Keys::Static, Keys::Outage] {
        for plant in [false, true] {
            let app = app(fixture.layer_for(keys), plant.then(|| planted.clone()));
            servers.push(((keys, plant), Server::start(app).await));
        }
    }
    let cases = fixture.http_cases();
    assert!(cases.len() > 30, "{} cases", cases.len());
    for case in &cases {
        let server = servers
            .iter()
            .find(|(key, _)| *key == (case.keys, case.plant))
            .map(|(_, server)| server)
            .expect("a server for the case");
        let answer = adapter_cases::send(server.addr, case).await;
        case.check_http(&answer, &fixture.take_rejections());
    }
    for (_, server) in servers {
        server.stop().await;
    }
}

#[tokio::test]
async fn the_same_cases_through_authenticate_values() {
    // The framework-neutral entry point that latticegate-actix uses: the
    // same answers, the same codes, from the header lines alone.
    let fixture = Fixture::new();
    for case in fixture.http_cases() {
        if case.plant || case.query.is_some() || case.method != "GET" {
            continue;
        }
        let layer = fixture.layer_for(case.keys);
        let lines: Vec<&[u8]> = case.authorization.iter().map(Vec::as_slice).collect();
        let outcome = layer.authenticate_values(lines).await;
        let rejections = fixture.take_rejections();
        match outcome {
            Ok(token) => {
                assert_eq!(case.status, 200, "{}", case.name);
                assert_eq!(token.claims.sub.as_deref(), Some(adapter_cases::SUBJECT));
                assert!(rejections.is_empty());
            }
            Err(rejection) => {
                assert_eq!(rejection.status().as_u16(), case.status, "{}", case.name);
                assert_eq!(Some(rejection.code()), case.code, "{}", case.name);
                let challenge = rejection.www_authenticate();
                assert_eq!(
                    challenge
                        .as_ref()
                        .map(|value| value.to_str().expect("ASCII")),
                    case.challenge,
                    "{}",
                    case.name
                );
                assert_eq!(rejections.len(), 1, "{}", case.name);
            }
        }
    }
}

#[test]
fn every_case_is_distinct() {
    let fixture = Fixture::new();
    let mut names: Vec<String> = fixture
        .http_cases()
        .into_iter()
        .map(|case| case.name)
        .collect();
    let all = names.len();
    names.sort();
    names.dedup();
    assert_eq!(names.len(), all, "two cases share a name");
    // gRPC: no query strings, no non-ASCII metadata, and the binary cases.
    let grpc: Vec<Case> = fixture.grpc_cases();
    assert!(grpc.iter().all(|case| case.query.is_none()));
    assert_eq!(grpc.iter().filter(|case| case.binary.is_some()).count(), 2);
}
