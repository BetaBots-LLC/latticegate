//! The adapter kit's request cases (`vectors/adapter-cases/cases.json`, read
//! by `adapter_cases/`), through axum: `AuthLayer` in front of a `Router`
//! served by `axum::serve` on a loopback socket, the `Auth` extractor in the
//! handler, every request written byte for byte by an HTTP/1.1 client.

mod adapter_cases;

use std::net::SocketAddr;

use adapter_cases::{Fixture, KIT_CASES, Planting, Recorder, Report};
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::routing::any;
use http::Request;
use latticegate_tower::{Auth, AuthLayer};
use serde_json::{Value, json};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// The protected route: `{"user": <sub>}` of the verified token, recorded.
async fn orders(
    State(recorder): State<Recorder>,
    Auth(token): Auth,
) -> ([(&'static str, &'static str); 1], String) {
    let subject = token.claims.sub.unwrap_or_default();
    recorder.saw(&subject);
    (
        [("content-type", "application/json")],
        json!({ "user": subject }).to_string(),
    )
}

/// The route behind the layer and, outside it, middleware that plants a
/// verified token for another subject when the case asks for one.
fn app(fixture: &Fixture, layer: AuthLayer) -> Router {
    let planting: Planting = fixture.planting();
    Router::new()
        .route(&fixture.path, any(orders))
        .with_state(fixture.recorder())
        .layer(layer)
        .layer(tower::util::MapRequestLayer::new(
            move |mut request: Request<Body>| {
                if let Some(token) = planting.get() {
                    request.extensions_mut().insert(token);
                }
                request
            },
        ))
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
async fn axum_answers_every_case_of_the_kit() {
    let fixture = Fixture::new().await;
    let keys = Server::start(app(&fixture, fixture.layer())).await;
    let outage = Server::start(app(&fixture, fixture.outage_layer().await)).await;
    let mut report = Report::new("axum");
    for case in fixture.cases() {
        let server = if case.outage { &outage } else { &keys };
        fixture.begin(case);
        let answer = adapter_cases::send(server.addr, case).await;
        let observed = fixture.finish(case);
        report.add(case, case.check_http(&fixture, &answer, &observed));
    }
    keys.stop().await;
    outage.stop().await;
    report.finish(KIT_CASES);
}

#[tokio::test]
async fn the_same_cases_through_authenticate_values() {
    // The framework-neutral entry point that latticegate-actix and the
    // Python package use: the same answers, the same codes and the same
    // bodies, from the header lines alone. Every case whose request is
    // only its header lines: a GET with nothing planted and no query.
    let fixture = Fixture::new().await;
    let layer = fixture.layer();
    let mut report = Report::new("authenticate_values");
    let mut expected = 0;
    for case in fixture.cases() {
        if case.plant || case.outage || case.path.contains('?') || case.method != "GET" {
            continue;
        }
        expected += 1;
        fixture.begin(case);
        let outcome = layer.authenticate_values(case.authorization()).await;
        let observed = fixture.finish(case);
        let mut problems = Vec::new();
        let codes: Vec<&str> = case.code.iter().map(String::as_str).collect();
        if observed.codes != codes {
            problems.push(format!("on_reject received {:?}", observed.codes));
        }
        match outcome {
            Ok(token) if case.status == 200 => {
                if token.claims.sub.as_deref() != Some(fixture.subject.as_str()) {
                    problems.push(format!("verified {:?}", token.claims.sub));
                }
            }
            Ok(_) => problems.push(format!("accepted, expected {}", case.status)),
            Err(rejection) => {
                let response = rejection.response::<String>();
                if response.status().as_u16() != case.status {
                    problems.push(format!("status {}", response.status()));
                }
                if Some(rejection.code()) != case.code.as_deref() {
                    problems.push(format!("code {}", rejection.code()));
                }
                for (name, value) in &case.expect {
                    let actual = response
                        .headers()
                        .get(name.as_str())
                        .map(|v| v.to_str().expect("ASCII"));
                    if actual != value.as_deref() {
                        problems.push(format!("{name}: {actual:?}"));
                    }
                }
                let body: Value = serde_json::from_str(response.body()).unwrap_or(Value::Null);
                if case.check_body && body != case.json {
                    problems.push(format!("body {body}"));
                }
            }
        }
        report.add(case, problems);
    }
    // Every case of the kit but the 14 with another method than GET, the 5
    // with a planted value, the one with a query string and the outage.
    assert_eq!(
        expected,
        KIT_CASES - 21,
        "the kit's cases of header lines alone"
    );
    report.finish(expected);
}
