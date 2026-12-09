//! The adapter cases shared by every Rust adapter (`adapter_cases/`),
//! through a real tonic server and client over a loopback socket: the
//! `GrpcAuthLayer` in front of the server, the `AuthInterceptor` around one
//! service, and the plain `AuthLayer` in front of a tonic server. The
//! protected service is the gRPC health service's generated server
//! (tonic-health), implemented here to return the verified token's subject.

mod adapter_cases;

use std::net::SocketAddr;

use adapter_cases::{Case, Fixture, GrpcAnswer, Keys, SUBJECT, SUBJECT_HEADER};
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
/// its extensions, or INTERNAL if there is none (an adapter bug).
struct Orders;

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

/// Middleware outside the adapter that plants a `VerifiedToken` in every
/// request.
fn plant(
    token: VerifiedToken,
) -> tower::util::MapRequestLayer<
    impl Fn(http::Request<tonic::body::Body>) -> http::Request<tonic::body::Body> + Clone,
> {
    tower::util::MapRequestLayer::new(move |mut request: http::Request<tonic::body::Body>| {
        request.extensions_mut().insert(token.clone());
        request
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Form {
    /// `Server::builder().layer(auth.grpc())`.
    Layer,
    /// `InterceptedService::new(service, auth.interceptor()?)`.
    Interceptor,
    /// `Server::builder().layer(auth)`: the HTTP answers, mapped by the
    /// tonic client.
    HttpLayer,
}

struct Running {
    addr: SocketAddr,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

async fn start(form: Form, layer: AuthLayer, planted: Option<VerifiedToken>) -> Running {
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
    let builder = Server::builder().layer(tower::util::option_layer(planted.map(plant)));
    let task = match form {
        Form::Layer => {
            let router = builder
                .layer(layer.grpc())
                .add_service(HealthServer::new(Orders));
            tokio::spawn(async move {
                router
                    .serve_with_incoming_shutdown(incoming, shutdown)
                    .await
                    .expect("serve");
            })
        }
        Form::HttpLayer => {
            let router = builder.layer(layer).add_service(HealthServer::new(Orders));
            tokio::spawn(async move {
                router
                    .serve_with_incoming_shutdown(incoming, shutdown)
                    .await
                    .expect("serve");
            })
        }
        Form::Interceptor => {
            let interceptor = layer.interceptor().expect("keys held in memory");
            let service = InterceptedService::new(HealthServer::new(Orders), interceptor);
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

async fn call(client: &mut HealthClient<Channel>, case: &Case) -> GrpcAnswer {
    let mut request = tonic::Request::new(HealthCheckRequest::default());
    for line in &case.authorization {
        let text = std::str::from_utf8(line).expect("ASCII metadata");
        request.metadata_mut().append(
            "authorization",
            MetadataValue::try_from(text).expect("a valid metadata value"),
        );
    }
    if let Some(binary) = &case.binary {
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

async fn run(form: Form, keys: &[Keys]) {
    let fixture = Fixture::new();
    let planted = fixture.planted().await;
    let mut servers = Vec::new();
    for &keys in keys {
        for plant in [false, true] {
            let running = start(
                form,
                fixture.layer_for(keys),
                plant.then(|| planted.clone()),
            )
            .await;
            servers.push(((keys, plant), running));
        }
    }
    let cases: Vec<Case> = fixture
        .grpc_cases()
        .into_iter()
        .filter(|case| keys.contains(&case.keys))
        .collect();
    assert!(cases.len() > 15, "{} cases", cases.len());
    for case in &cases {
        let (_, server) = servers
            .iter()
            .find(|(key, _)| *key == (case.keys, case.plant))
            .expect("a server for the case");
        let mut client = server.client().await;
        let answer = call(&mut client, case).await;
        case.check_grpc(&answer, &fixture.take_rejections(), &fixture);
    }
    for (_, server) in servers {
        server.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_grpc_layer_answers_every_adapter_case() {
    run(Form::Layer, &[Keys::Static, Keys::Outage]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_interceptor_answers_every_adapter_case_with_keys_in_memory() {
    run(Form::Interceptor, &[Keys::Static]).await;
}

#[tokio::test]
async fn the_interceptor_refuses_a_remote_key_set_at_start_up() {
    let fixture = Fixture::new();
    let error = fixture
        .outage_layer()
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

/// The plain `AuthLayer` in front of a tonic server: it answers with HTTP
/// statuses, which the tonic client maps (401 UNAUTHENTICATED, 403
/// PERMISSION_DENIED, 503 UNAVAILABLE, but 400 INTERNAL), without the error
/// code. Why `auth.grpc()` is the form to use.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_plain_layer_in_front_of_tonic_answers_with_http_statuses() {
    let fixture = Fixture::new();
    let mut by_keys = Vec::new();
    for keys in [Keys::Static, Keys::Outage] {
        by_keys.push((
            keys,
            start(Form::HttpLayer, fixture.layer_for(keys), None).await,
        ));
    }
    for case in fixture.grpc_cases() {
        // The HTTP layer reads the `Authorization` header only: it does not
        // know `authorization-bin` (another reason for `auth.grpc()`).
        if case.plant || case.binary.is_some() {
            continue;
        }
        let (_, server) = by_keys
            .iter()
            .find(|(keys, _)| *keys == case.keys)
            .expect("a server");
        let answer = call(&mut server.client().await, &case).await;
        fixture.take_rejections();
        let expected = match case.status {
            200 => Code::Ok,
            400 => Code::Internal,
            401 => Code::Unauthenticated,
            403 => Code::PermissionDenied,
            _ => Code::Unavailable,
        };
        assert_eq!(answer.code, expected as i32, "{}: {answer:?}", case.name);
        assert_eq!(answer.error_code, None, "{}", case.name);
        if case.status == 200 {
            assert_eq!(answer.subject.as_deref(), Some(SUBJECT));
        }
    }
    for (_, server) in by_keys {
        server.stop().await;
    }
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
