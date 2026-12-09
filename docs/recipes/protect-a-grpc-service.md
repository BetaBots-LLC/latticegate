# Protect a gRPC service (tonic)

**Use it when** a [tonic](https://github.com/hyperium/tonic) gRPC server
must accept only post-quantum access tokens. The `tonic` feature of
`latticegate-tower` gives `AuthLayer` two gRPC forms: `auth.grpc()`, a Tower
layer for the server, and `auth.interceptor()`, a tonic interceptor. Both
read the token from the `authorization` metadata exactly as the HTTP layer
reads the `Authorization` header, verify it with the same checks, put the
verified token in the request's extensions, and refuse with a gRPC status:
`UNAUTHENTICATED` (no, malformed or invalid token), `PERMISSION_DENIED` (a
missing scope) or `UNAVAILABLE` (the issuer's keys cannot be fetched), with
the stable error code in the metadata entry `latticegate-error-code`. The
message never contains the token or a claim; the reason goes to
`on_reject`.

**Not in 0.1.1:** the `tonic` feature is new in 0.2.0.

`Cargo.toml` (`fetch` is the built-in HTTPS client for `RemoteJwks`):

```toml
latticegate-tower = { version = "0.2", features = ["tonic", "fetch"] }
tonic = "0.14"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

## The server

`auth.grpc()` waits for the issuer's JWK Set without blocking: it is the
form to use with `RemoteJwks`, and it works with every key source.

```rust
use latticegate_tower::jose::{AccessClaims, AccessTokenIssuer, Algorithm, SigningKey};
use latticegate_tower::{AuthLayer, ERROR_CODE_METADATA, RemoteJwks, VerifiedToken};
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::{Endpoint, Server};
use tonic::{Code, Request, Response, Status};
use tonic_health::pb::health_check_response::ServingStatus;
use tonic_health::pb::health_client::HealthClient;
use tonic_health::pb::health_server::{Health, HealthServer};
use tonic_health::pb::{HealthCheckRequest, HealthCheckResponse};

/// What a production server builds: the issuer's keys from its JWK Set URL.
fn auth_layer() -> Result<AuthLayer, Box<dyn std::error::Error>> {
    Ok(AuthLayer::builder()
        .issuer("https://id.example.com") // the exact `iss` of the tokens
        .audience("orders-api") // this service; tokens for others are refused
        .require_scopes(["orders:read"]) // otherwise PERMISSION_DENIED
        .jwks(RemoteJwks::new("https://id.example.com/.well-known/jwks.json")?)
        // The reason and its stable code, for your log only.
        .on_reject(|rejection| eprintln!("refused: {} ({rejection})", rejection.code()))
        .build()?)
}

/// Your service. Here the trait that tonic generated for the gRPC health
/// service (tonic-health) stands in for the one it generates from your .proto.
struct Orders;

#[tonic::async_trait]
impl Health for Orders {
    async fn check(
        &self,
        request: Request<HealthCheckRequest>,
    ) -> Result<Response<HealthCheckResponse>, Status> {
        // Runs only for a valid token; the layer put it in the extensions.
        let token = request
            .extensions()
            .get::<VerifiedToken>()
            .ok_or_else(|| Status::internal("server misconfiguration"))?;
        println!("called by {}", token.claims.sub.as_deref().unwrap_or("?"));
        Ok(Response::new(HealthCheckResponse { status: ServingStatus::Serving as i32 }))
    }

    type WatchStream = tokio_stream::Empty<Result<HealthCheckResponse, Status>>;

    async fn watch(
        &self,
        _request: Request<HealthCheckRequest>,
    ) -> Result<Response<Self::WatchStream>, Status> {
        Err(Status::unimplemented("not in this example"))
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Building the production layer fetches nothing; the first call does.
    let _production = auth_layer()?.grpc();

    // Try it without an identity provider: an issuer, and the layer given its public key.
    let issuer = AccessTokenIssuer::builder()
        .issuer("https://id.example.com")
        .audience("orders-api")
        .key(SigningKey::generate(Algorithm::MlDsa65)?) // SigningKey::from_jwk(..) from your secret store
        .build()?;
    let auth = AuthLayer::builder()
        .issuer("https://id.example.com")
        .audience("orders-api")
        .require_scopes(["orders:read"])
        .key(issuer.verifying_key())
        .build()?;

    // A real server and client on a loopback port.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = Server::builder()
        .layer(auth.grpc()) // in front of every service of the server
        .add_service(HealthServer::new(Orders))
        .serve_with_incoming(TcpListenerStream::new(listener));
    tokio::spawn(server);
    let channel = Endpoint::from_shared(format!("http://{address}"))?.connect().await?;
    let mut client = HealthClient::new(channel);

    let good = issuer.sign(&AccessClaims::new("user-123").scope("orders:read"))?;
    let no_scope = issuer.sign(&AccessClaims::new("user-123").scope("orders:write"))?;
    let cases = [
        (Some(good), Code::Ok),
        (None, Code::Unauthenticated),
        (Some("not-a-token".to_owned()), Code::Unauthenticated),
        (Some(no_scope), Code::PermissionDenied),
    ];
    for (token, expected) in cases {
        let mut request = Request::new(HealthCheckRequest::default());
        if let Some(token) = token {
            request.metadata_mut().insert("authorization", format!("Bearer {token}").parse()?);
        }
        let code = match client.check(request).await {
            Ok(_) => Code::Ok,
            Err(status) => {
                // The stable code, for the client's logs; the message says what to do.
                let error_code = status.metadata().get(ERROR_CODE_METADATA);
                println!("{:?} {error_code:?}: {}", status.code(), status.message());
                status.code()
            }
        };
        assert_eq!(code, expected);
    }
    Ok(())
}
```

## The interceptor, for keys held in memory

tonic calls an interceptor as a synchronous function, so it cannot wait for
a JWK Set to be fetched, refreshed or refetched for a new key. The
interceptor is therefore only for a layer whose keys are held in memory
(`.key(..)`, `.key_set(..)` or `.verifier(..)`); `auth.interceptor()` refuses
a layer with a `RemoteJwks` at start-up, with a message that names
`auth.grpc()`.

```rust no-run
use tonic::service::interceptor::InterceptedService;

let protected = InterceptedService::new(HealthServer::new(Orders), auth.interceptor()?);
Server::builder().add_service(protected).serve(address).await?;
```

Its answers are those of `auth.grpc()`. The plain HTTP layer,
`Server::builder().layer(auth)`, works too, but answers with HTTP statuses
that the tonic client maps (a malformed header becomes `INTERNAL`), without
the error code: use `auth.grpc()`.

## What can go wrong

| Symptom | Code (`latticegate-error-code`) | Fix |
| --- | --- | --- |
| `UNAUTHENTICATED` for every token from your issuer | `ERR_JWT_TYPE_MISMATCH` | Issue access tokens: `typ: "at+jwt"` (`AccessTokenIssuer`, `createIssuer`). |
| `UNAUTHENTICATED` although the client sends a token | `ERR_BEARER_MISSING`, `ERR_BEARER_MALFORMED` | Send ASCII metadata `authorization: Bearer <token>`, once; not `authorization-bin`. |
| `UNAVAILABLE` with `retry-after` | `ERR_JWKS_UNAVAILABLE` | The server cannot fetch the JWK Set: check the URL (https) and the network path. |
| `PERMISSION_DENIED` | `ERR_INSUFFICIENT_SCOPE` | The token's `scope` claim lacks a required scope. |
| `auth.interceptor()` fails at start-up | `ConfigError` | The layer has a `RemoteJwks`: use `Server::builder().layer(auth.grpc())`. |
| `INTERNAL` "server misconfiguration" from your service | — | The service runs without the layer or the interceptor in front of it. |
