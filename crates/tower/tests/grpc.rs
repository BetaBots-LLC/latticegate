//! The adapter kit's request cases (`vectors/adapter-cases/cases.json`, read
//! by `adapter_cases/`) that a gRPC client can send, through a real tonic
//! server and client over a loopback socket: the `GrpcAuthLayer` in front
//! of the server, and the `AuthInterceptor` around one service. The
//! protected service is the gRPC health service's generated server
//! (tonic-health), implemented here to return the verified token's subject.
//!
//! The kit's other cases are about HTTP itself: methods other than `GET`, a
//! query string and request bodies (a gRPC call is a `POST` of a message),
//! and bytes that ASCII metadata cannot carry. What only gRPC has, binary
//! `authorization-bin` metadata, is tested here on its own.

mod adapter_cases;

use std::net::SocketAddr;

use adapter_cases::{Fixture, GrpcAnswer, Planting, Recorder, Report, SUBJECT_HEADER};
use latticegate_tower::{AuthLayer, ConfigError, ERROR_CODE_METADATA, VerifiedToken};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::metadata::MetadataValue;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::{Channel, Endpoint, Server};
use tonic::{Code, Status};
use tonic_health::pb::health_check_response::ServingStatus;
use tonic_health::pb::health_client::HealthClient;
use tonic_health::pb::health_server::{Health, HealthServer};
use tonic_health::pb::{HealthCheckRequest, HealthCheckResponse};

/// The protected service: answers with the subject of the verified token in
/// its extensions, recorded, or INTERNAL if there is none (an adapter bug).
struct Orders(Recorder);

#[tonic::async_trait]
impl Health for Orders {
    async fn check(
        &self,
        request: tonic::Request<HealthCheckRequest>,
    ) -> Result<tonic::Response<HealthCheckResponse>, Status> {
        let Some(token) = request.extensions().get::<VerifiedToken>() else {
            return Err(Status::internal("no VerifiedToken in the extensions"));
        };
        let subject = token.claims.sub.clone().unwrap_or_default();
        self.0.saw(&subject);
        let mut response = tonic::Response::new(HealthCheckResponse {
            status: ServingStatus::Serving as i32,
        });
        response.metadata_mut().insert(
            SUBJECT_HEADER,
            MetadataValue::try_from(subject.as_str()).expect("ASCII subject"),
        );
        Ok(response)
    }

    type WatchStream = tokio_stream::Empty<Result<HealthCheckResponse, Status>>;

    async fn watch(
        &self,
        _request: tonic::Request<HealthCheckRequest>,
    ) -> Result<tonic::Response<Self::WatchStream>, Status> {
        Err(Status::unimplemented("not used by these tests"))
    }
}

/// Middleware outside the adapter that plants a verified token for another
/// subject when the case asks for one.
fn plant(
    planting: Planting,
) -> tower::util::MapRequestLayer<
    impl Fn(http::Request<tonic::body::Body>) -> http::Request<tonic::body::Body> + Clone,
> {
    tower::util::MapRequestLayer::new(move |mut request: http::Request<tonic::body::Body>| {
        if let Some(token) = planting.get() {
            request.extensions_mut().insert(token);
        }
        request
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Form {
    /// `Server::builder().layer(auth.grpc())`.
    Layer,
    /// `InterceptedService::new(service, auth.interceptor()?)`.
    Interceptor,
}

struct Running {
    addr: SocketAddr,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

async fn start(form: Form, layer: AuthLayer, fixture: &Fixture) -> Running {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind a loopback port");
    let addr = listener.local_addr().expect("address");
    let incoming = TcpListenerStream::new(listener);
    let (stop, stopped) = oneshot::channel::<()>();
    let shutdown = async {
        let _ = stopped.await;
    };
    // tonic's Server::layer: the first layer added is the outermost, so the
    // planting middleware runs before the adapter.
    let builder = Server::builder().layer(plant(fixture.planting()));
    let orders = Orders(fixture.recorder());
    let task = match form {
        Form::Layer => {
            let router = builder
                .layer(layer.grpc())
                .add_service(HealthServer::new(orders));
            tokio::spawn(async move {
                router
                    .serve_with_incoming_shutdown(incoming, shutdown)
                    .await
                    .expect("serve");
            })
        }
        Form::Interceptor => {
            let interceptor = layer.interceptor().expect("keys held in memory");
            let service = InterceptedService::new(HealthServer::new(orders), interceptor);
            let mut builder = builder;
            let router = builder.add_service(service);
            tokio::spawn(async move {
                router
                    .serve_with_incoming_shutdown(incoming, shutdown)
                    .await
                    .expect("serve");
            })
        }
    };
    Running { addr, stop, task }
}

impl Running {
    async fn client(&self) -> HealthClient<Channel> {
        let channel = Endpoint::from_shared(format!("http://{}", self.addr))
            .expect("endpoint")
            .connect()
            .await
            .expect("connect");
        HealthClient::new(channel)
    }

    async fn stop(self) {
        let _ = self.stop.send(());
        self.task.await.expect("the server stops");
    }
}

/// Sends the case's `authorization` values as ASCII metadata, and `binary`
/// as `authorization-bin` metadata.
async fn call(
    client: &mut HealthClient<Channel>,
    authorization: &[&[u8]],
    binary: Option<&[u8]>,
) -> GrpcAnswer {
    let mut request = tonic::Request::new(HealthCheckRequest::default());
    for line in authorization {
        let text = std::str::from_utf8(line).expect("ASCII metadata");
        request.metadata_mut().append(
            "authorization",
            MetadataValue::try_from(text).expect("a valid metadata value"),
        );
    }
    if let Some(binary) = binary {
        request
            .metadata_mut()
            .append_bin("authorization-bin", MetadataValue::from_bytes(binary));
    }
    let text = |value: Option<&MetadataValue<tonic::metadata::Ascii>>| {
        value.map(|value| value.to_str().expect("ASCII").to_owned())
    };
    match client.check(request).await {
        Ok(response) => GrpcAnswer {
            code: Code::Ok as i32,
            message: String::new(),
            error_code: None,
            retry_after: None,
            subject: text(response.metadata().get(SUBJECT_HEADER)),
        },
        Err(status) => GrpcAnswer {
            code: status.code() as i32,
            message: status.message().to_owned(),
            error_code: text(status.metadata().get(ERROR_CODE_METADATA)),
            retry_after: text(status.metadata().get("retry-after")),
            subject: None,
        },
    }
}

/// The kit's cases a gRPC client can send (`Case::grpc`), through
/// `form`: every one with the interceptor but the outage, which needs a
/// remote JWK Set (`interceptor()` refuses one).
async fn run(form: Form) {
    let fixture = Fixture::new().await;
    let keys = start(form, fixture.layer(), &fixture).await;
    let outage = match form {
        Form::Layer => Some(start(form, fixture.outage_layer().await, &fixture).await),
        Form::Interceptor => None,
    };
    let mut report = Report::new(&format!("tonic, {form:?}"));
    let mut expected = 0;
    for case in fixture.cases() {
        if !case.grpc() || (case.outage && outage.is_none()) {
            continue;
        }
        expected += 1;
        let server = match (&outage, case.outage) {
            (Some(outage), true) => outage,
            _ => &keys,
        };
        let mut client = server.client().await;
        fixture.begin(case);
        let answer = call(&mut client, &case.authorization(), None).await;
        let observed = fixture.finish(case);
        report.add(case, case.check_grpc(&fixture, &answer, &observed));
    }
    keys.stop().await;
    if let Some(outage) = outage {
        outage.stop().await;
    }
    // Every case of the kit but those about HTTP itself (other methods, the
    // query string, bodies) and bytes ASCII metadata cannot carry.
    assert_eq!(
        expected,
        if form == Form::Layer {
            GRPC_CASES
        } else {
            GRPC_CASES - 1
        },
        "the kit's cases for gRPC"
    );
    report.finish(expected);
}

/// The kit's cases a gRPC client can send: [`adapter_cases::KIT_CASES`]
/// but the 14 with another method than `GET`, the one with a query string,
/// the 2 with bytes outside visible ASCII, the one with a tab and the one
/// with trailing spaces.
const GRPC_CASES: usize = adapter_cases::KIT_CASES - 19;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_grpc_layer_answers_every_case_of_the_kit() {
    run(Form::Layer).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_interceptor_answers_every_case_of_the_kit_with_keys_in_memory() {
    run(Form::Interceptor).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn binary_authorization_metadata_is_refused_as_malformed() {
    // gRPC only: `authorization-bin` would carry a credential the ASCII
    // entry does not show, in a form the layer never reads: malformed
    // (`ERR_BEARER_MALFORMED`), alone and next to a valid token.
    let fixture = Fixture::new().await;
    let valid = fixture
        .cases()
        .iter()
        .find(|case| case.status == 200 && case.grpc())
        .expect("a valid case")
        .authorization()[0]
        .to_vec();
    for form in [Form::Layer, Form::Interceptor] {
        let server = start(form, fixture.layer(), &fixture).await;
        for authorization in [vec![], vec![valid.as_slice()]] {
            let mut client = server.client().await;
            fixture.begin(&fixture.cases()[0]);
            let answer = call(&mut client, &authorization, Some(&valid)).await;
            let observed = fixture.finish(&fixture.cases()[0]);
            assert_eq!(
                answer.code,
                Code::Unauthenticated as i32,
                "{form:?}: {answer:?}"
            );
            assert_eq!(answer.error_code.as_deref(), Some("ERR_BEARER_MALFORMED"));
            assert_eq!(answer.subject, None);
            assert_eq!(observed.codes, ["ERR_BEARER_MALFORMED"], "{form:?}");
            assert!(observed.seen.is_empty(), "{form:?}");
        }
        server.stop().await;
    }
}

#[tokio::test]
async fn the_interceptor_refuses_a_remote_key_set_at_start_up() {
    let fixture = Fixture::new().await;
    let error = fixture
        .outage_layer()
        .await
        .interceptor()
        .expect_err("a remote JWK Set");
    let ConfigError::Invalid(message) = &error else {
        panic!("{error:?}");
    };
    assert!(
        message.contains("synchronous") && message.contains(".layer(auth.grpc())"),
        "{message}"
    );
}

#[test]
fn rejections_map_to_grpc_statuses() {
    use latticegate_tower::{MalformedCredentials, Rejection};
    for (rejection, code, error_code) in [
        (
            Rejection::MissingCredentials,
            Code::Unauthenticated,
            "ERR_BEARER_MISSING",
        ),
        (
            Rejection::MalformedCredentials(MalformedCredentials::BinaryAuthorization),
            Code::Unauthenticated,
            "ERR_BEARER_MALFORMED",
        ),
        (
            Rejection::MalformedCredentials(MalformedCredentials::MultipleAuthorizationHeaders),
            Code::Unauthenticated,
            "ERR_BEARER_MULTIPLE",
        ),
        (
            Rejection::MalformedCredentials(MalformedCredentials::MultipleCredentials),
            Code::Unauthenticated,
            "ERR_BEARER_MULTIPLE",
        ),
        (
            Rejection::TestToken,
            Code::Unauthenticated,
            "ERR_JWT_TEST_TOKEN",
        ),
    ] {
        let status = rejection.grpc_status();
        assert_eq!(status.code(), code);
        assert_eq!(
            status
                .metadata()
                .get(ERROR_CODE_METADATA)
                .map(|v| v.to_str().expect("ASCII")),
            Some(error_code)
        );
        assert!(status.message().contains("send") || status.message().contains("obtain"));
        // What the server sends: a trailers-only response.
        let response = rejection.grpc_status().into_http::<()>();
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(response.headers()["content-type"], "application/grpc");
        assert_eq!(response.headers()[ERROR_CODE_METADATA], error_code);
    }
}
