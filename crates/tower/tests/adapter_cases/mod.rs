//! The requests every Rust adapter of `AuthLayer` must answer alike, in one
//! place: the Tower layer through axum (`tests/adapters.rs`), the gRPC
//! layer and interceptor through tonic (`tests/grpc.rs`), and actix-web's
//! middleware and extractor (`crates/actix/tests/adapters.rs`, which
//! includes this file). A case added here runs against every adapter, so
//! that their answers cannot drift apart.
//!
//! Each adapter's test serves one protected route on a loopback socket,
//! through the real framework, whose handler answers 200 with the verified
//! token's subject in the header `x-subject`; it sends every case with
//! [`send`] (HTTP/1.1, the exact bytes of each header, so that two
//! `Authorization` lines and non-ASCII bytes reach the server as written)
//! or with a tonic client, and checks the answer with [`Case::check_http`]
//! or [`Case::check_grpc`].

#![allow(dead_code, unreachable_pub)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use latticegate_tower::jose::jws::Header;
use latticegate_tower::jose::{Algorithm, Claims, Clock as _, FixedClock, SigningKey, SystemClock};
use latticegate_tower::{
    AuthLayer, BoxFuture, FetchError, JwksFetcher, Rejection, RemoteJwks, VerifiedToken,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

pub const ISSUER: &str = "https://id.example.com";
pub const AUDIENCE: &str = "orders-api";
/// The scope every case's layer requires.
pub const SCOPE: &str = "orders:read";
/// The subject of every token of the cases.
pub const SUBJECT: &str = "user-123";
/// The subject of the token that other middleware plants in the request.
pub const PLANTED_SUBJECT: &str = "admin";
/// The header in which each adapter's handler returns the subject it saw.
pub const SUBJECT_HEADER: &str = "x-subject";
/// The route each adapter protects.
pub const PATH: &str = "/orders";
/// Every method an HTTP adapter must protect alike.
pub const METHODS: [&str; 7] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

/// gRPC status codes (the numbers of the gRPC protocol).
pub const GRPC_OK: i32 = 0;
pub const GRPC_PERMISSION_DENIED: i32 = 7;
pub const GRPC_UNAVAILABLE: i32 = 14;
pub const GRPC_UNAUTHENTICATED: i32 = 16;

/// Which layer answers a case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keys {
    /// [`Fixture::layer`]: the issuer's key held in memory.
    Static,
    /// [`Fixture::outage_layer`]: a remote JWK Set that cannot be fetched.
    Outage,
}

/// The issuer's key, the tokens, and the layers of the cases.
pub struct Fixture {
    key: SigningKey,
    rejections: Arc<Mutex<Vec<Rejection>>>,
}

impl Default for Fixture {
    fn default() -> Self {
        Self::new()
    }
}

impl Fixture {
    pub fn new() -> Self {
        Self {
            key: SigningKey::from_seed(Algorithm::MlDsa65, &[41; 32]).expect("ML-DSA-65"),
            rejections: Arc::default(),
        }
    }

    fn settings(&self) -> latticegate_tower::AuthLayerBuilder {
        let log = Arc::clone(&self.rejections);
        AuthLayer::builder()
            .issuer(ISSUER)
            .audience(AUDIENCE)
            .require_scopes([SCOPE])
            .on_reject(move |rejection: &Rejection| {
                log.lock().expect("lock").push(rejection.clone());
            })
    }

    /// The layer of the [`Keys::Static`] cases: the issuer's key, the scope
    /// [`SCOPE`] required, every refusal recorded.
    pub fn layer(&self) -> AuthLayer {
        self.settings()
            .key(self.key.verifying_key())
            .build()
            .expect("a valid layer")
    }

    /// The layer of the [`Keys::Outage`] case: the same settings, with a
    /// remote JWK Set whose every fetch fails (on the current Tokio
    /// runtime, which every framework here runs on).
    pub fn outage_layer(&self) -> AuthLayer {
        let jwks = RemoteJwks::builder("https://id.example.com/.well-known/jwks.json")
            .fetcher(Unreachable)
            .build()
            .expect("a valid remote configuration");
        self.settings().jwks(jwks).build().expect("a valid layer")
    }

    pub fn layer_for(&self, keys: Keys) -> AuthLayer {
        match keys {
            Keys::Static => self.layer(),
            Keys::Outage => self.outage_layer(),
        }
    }

    /// The refusals recorded since the last call.
    pub fn take_rejections(&self) -> Vec<Rejection> {
        std::mem::take(&mut *self.rejections.lock().expect("lock"))
    }

    /// A genuine `VerifiedToken` for [`PLANTED_SUBJECT`], as other
    /// middleware (or a bug in it) could put into every request. No adapter
    /// may take it as this request's verified token.
    pub async fn planted(&self) -> VerifiedToken {
        let layer = AuthLayer::builder()
            .issuer(ISSUER)
            .audience(AUDIENCE)
            .key(self.key.verifying_key())
            .build()
            .expect("a valid layer");
        let token = self.sign(&self.claims(PLANTED_SUBJECT));
        let line = format!("Bearer {token}");
        layer
            .authenticate_values([line.as_bytes()])
            .await
            .expect("a valid token")
    }

    pub fn key_id(&self) -> &str {
        self.key.kid()
    }

    fn claims(&self, subject: &str) -> Claims {
        Claims::new(ISSUER, subject, AUDIENCE).with("scope", SCOPE)
    }

    fn sign(&self, claims: &Claims) -> String {
        self.sign_typed("at+jwt", claims)
    }

    fn sign_typed(&self, typ: &str, claims: &Claims) -> String {
        self.key
            .sign_jwt_with_header(&Header::jwt().with_type(typ), claims)
            .expect("sign")
    }

    /// A valid access token for [`SUBJECT`] with the scope [`SCOPE`].
    pub fn valid(&self) -> String {
        self.sign(&self.claims(SUBJECT))
    }

    fn tampered(&self) -> String {
        let genuine = self.valid();
        let forged = self.sign(&self.claims(PLANTED_SUBJECT));
        let (signed, _) = forged.rsplit_once('.').expect("compact JWS");
        let (_, signature) = genuine.rsplit_once('.').expect("compact JWS");
        format!("{signed}.{signature}")
    }

    fn expired(&self) -> String {
        let issued = SystemClock.now() - 3_600;
        let claims =
            Claims::new_at(ISSUER, SUBJECT, AUDIENCE, &FixedClock(issued)).with("scope", SCOPE);
        self.sign(&claims)
    }

    /// The HTTP cases: every case but the gRPC-only ones, and each method
    /// with and without a token.
    pub fn http_cases(&self) -> Vec<Case> {
        let mut cases: Vec<Case> = self
            .cases()
            .into_iter()
            .filter(|case| case.binary.is_none())
            .collect();
        for method in METHODS {
            cases.push(
                Case::new(&format!("{method} without a token"), &[])
                    .method(method)
                    .refused(401, Some("Bearer"), "ERR_BEARER_MISSING"),
            );
            cases.push(
                Case::new(
                    &format!("{method} with a valid token"),
                    &[&self.bearer(&self.valid())],
                )
                .method(method),
            );
        }
        cases
    }

    /// The gRPC cases: every case that a gRPC client can send (no query
    /// string, ASCII metadata only), and the binary `authorization-bin`
    /// cases.
    pub fn grpc_cases(&self) -> Vec<Case> {
        self.cases()
            .into_iter()
            .filter(|case| case.query.is_none() && case.authorization.iter().all(|v| v.is_ascii()))
            .collect()
    }

    fn bearer(&self, token: &str) -> Vec<u8> {
        format!("Bearer {token}").into_bytes()
    }

    fn cases(&self) -> Vec<Case> {
        let valid = self.bearer(&self.valid());
        let invalid = |name: &str, token: String, code: &'static str| {
            Case::new(name, &[&self.bearer(&token)]).refused(
                401,
                Some(r#"Bearer error="invalid_token""#),
                code,
            )
        };
        let malformed = |name: &str, lines: &[&[u8]], code: &'static str| {
            Case::new(name, lines).refused(400, Some(r#"Bearer error="invalid_request""#), code)
        };
        let missing = |name: &str, lines: &[&[u8]]| {
            Case::new(name, lines).refused(401, Some("Bearer"), "ERR_BEARER_MISSING")
        };
        let without_scope =
            self.sign(&Claims::new(ISSUER, SUBJECT, AUDIENCE).with("scope", "profile"));
        let id_token = self.sign_typed("JWT", &self.claims(SUBJECT));
        let wrong_audience =
            self.sign(&Claims::new(ISSUER, SUBJECT, "billing-api").with("scope", SCOPE));
        let wrong_issuer =
            self.sign(&Claims::new("https://evil.example", SUBJECT, AUDIENCE).with("scope", SCOPE));
        let mut not_ascii = valid.clone();
        not_ascii.push(0xff);
        vec![
            Case::new("a valid token", &[&valid]),
            Case::new(
                "a valid token, the scheme in lower case",
                &[format!("bearer {}", self.valid()).as_bytes()],
            ),
            missing("no Authorization header", &[]),
            missing("another scheme (Basic)", &[b"Basic dXNlcjpwYXNz"]),
            missing("a token in the query string, none in the header", &[])
                .query(&format!("access_token={}", self.valid())),
            malformed(
                "two Authorization headers, both valid",
                &[&valid, &valid],
                "ERR_BEARER_MULTIPLE",
            ),
            malformed(
                "a second word after the token",
                &[format!("Bearer {} extra", self.valid()).as_bytes()],
                "ERR_BEARER_MALFORMED",
            ),
            malformed("Bearer and no token", &[b"Bearer"], "ERR_BEARER_MALFORMED"),
            malformed(
                "a byte that is not visible ASCII",
                &[&not_ascii],
                "ERR_BEARER_MALFORMED",
            ),
            invalid(
                "a tampered token",
                self.tampered(),
                "ERR_JWT_SIGNATURE_INVALID",
            ),
            invalid(
                "a token for another audience",
                wrong_audience,
                "ERR_JWT_AUDIENCE_MISMATCH",
            ),
            invalid(
                "a token from another issuer",
                wrong_issuer,
                "ERR_JWT_UNKNOWN_ISSUER",
            ),
            invalid("an expired token", self.expired(), "ERR_JWT_EXPIRED"),
            invalid(
                "a JWT that is not an access token (typ JWT)",
                id_token,
                "ERR_JWT_TYPE_MISMATCH",
            ),
            invalid("not a JWT", "abc.def".to_owned(), "ERR_JWT_MALFORMED"),
            Case::new(
                "a valid token without the required scope",
                &[&self.bearer(&without_scope)],
            )
            .refused(
                403,
                Some(r#"Bearer error="insufficient_scope", scope="orders:read""#),
                "ERR_INSUFFICIENT_SCOPE",
            ),
            Case::new(
                "a valid token while the issuer's keys cannot be fetched",
                &[&valid],
            )
            .keys(Keys::Outage)
            .refused(503, None, "ERR_JWKS_UNAVAILABLE"),
            missing("a planted VerifiedToken and no Authorization header", &[]).plant(),
            Case::new("a planted VerifiedToken and a valid token", &[&valid]).plant(),
            invalid(
                "a planted VerifiedToken and an expired token",
                self.expired(),
                "ERR_JWT_EXPIRED",
            )
            .plant(),
            // gRPC only: binary metadata that would carry a second credential.
            Case::new(
                "binary authorization-bin metadata and no authorization",
                &[],
            )
            .binary(&valid)
            .refused(400, None, "ERR_BEARER_MALFORMED"),
            Case::new("authorization-bin next to a valid authorization", &[&valid])
                .binary(&valid)
                .refused(400, None, "ERR_BEARER_MALFORMED"),
        ]
    }
}

/// A JWK Set host that never answers.
struct Unreachable;

impl JwksFetcher for Unreachable {
    fn fetch(
        &self,
        _uri: &http::Uri,
        _max_body_len: usize,
    ) -> BoxFuture<Result<http::Response<Vec<u8>>, FetchError>> {
        Box::pin(async { Err(FetchError::new("connection refused (adapter cases)")) })
    }
}

/// One request and the answer every adapter must give it.
#[derive(Clone, Debug)]
pub struct Case {
    pub name: String,
    pub method: &'static str,
    /// The `Authorization` header lines (gRPC: `authorization` entries).
    pub authorization: Vec<Vec<u8>>,
    /// gRPC only: an `authorization-bin` entry.
    pub binary: Option<Vec<u8>>,
    /// A query string (HTTP only).
    pub query: Option<String>,
    /// Other middleware puts [`Fixture::planted`] into the request before
    /// the adapter runs.
    pub plant: bool,
    pub keys: Keys,
    /// 200, or the status of the refusal.
    pub status: u16,
    /// The `WWW-Authenticate` challenge of the HTTP answer.
    pub challenge: Option<&'static str>,
    /// The stable error code of the refusal.
    pub code: Option<&'static str>,
}

impl Case {
    fn new(name: &str, lines: &[&[u8]]) -> Self {
        Self {
            name: name.to_owned(),
            method: "GET",
            authorization: lines.iter().map(|line| line.to_vec()).collect(),
            binary: None,
            query: None,
            plant: false,
            keys: Keys::Static,
            status: 200,
            challenge: None,
            code: None,
        }
    }

    fn method(mut self, method: &'static str) -> Self {
        self.method = method;
        self
    }

    fn query(mut self, query: &str) -> Self {
        self.query = Some(query.to_owned());
        self
    }

    fn plant(mut self) -> Self {
        self.plant = true;
        self
    }

    fn keys(mut self, keys: Keys) -> Self {
        self.keys = keys;
        self
    }

    fn binary(mut self, value: &[u8]) -> Self {
        self.binary = Some(value.to_vec());
        self
    }

    fn refused(mut self, status: u16, challenge: Option<&'static str>, code: &'static str) -> Self {
        self.status = status;
        self.challenge = challenge;
        self.code = Some(code);
        self
    }

    /// The request target: [`PATH`] and the query string.
    pub fn target(&self) -> String {
        match &self.query {
            Some(query) => format!("{PATH}?{query}"),
            None => PATH.to_owned(),
        }
    }

    /// The gRPC status the case must get.
    pub fn grpc_code(&self) -> i32 {
        match self.status {
            200 => GRPC_OK,
            403 => GRPC_PERMISSION_DENIED,
            503 => GRPC_UNAVAILABLE,
            _ => GRPC_UNAUTHENTICATED,
        }
    }

    /// Checks an HTTP adapter's answer, and the refusal it reported.
    pub fn check_http(&self, answer: &HttpAnswer, rejections: &[Rejection]) {
        let name = &self.name;
        assert_eq!(answer.status, self.status, "{name}: status");
        assert_eq!(
            answer.header("www-authenticate").as_deref(),
            self.challenge,
            "{name}: WWW-Authenticate"
        );
        if self.status == 200 {
            assert_eq!(
                answer.header(SUBJECT_HEADER).as_deref(),
                Some(SUBJECT),
                "{name}: the handler must see this request's token"
            );
            assert!(rejections.is_empty(), "{name}: {rejections:?}");
            return;
        }
        assert_eq!(
            answer.header(SUBJECT_HEADER),
            None,
            "{name}: a refused request never reaches the handler"
        );
        assert!(answer.body.is_empty(), "{name}: the body never says why");
        assert_eq!(
            answer.header("cache-control").as_deref(),
            Some("no-store"),
            "{name}: Cache-Control"
        );
        let retry_after = answer.header("retry-after");
        if self.status == 503 {
            let seconds: u64 = retry_after
                .as_deref()
                .and_then(|value| value.parse().ok())
                .unwrap_or_else(|| panic!("{name}: Retry-After {retry_after:?}"));
            assert!(seconds >= 1, "{name}: Retry-After {seconds}");
        } else {
            assert_eq!(retry_after, None, "{name}: Retry-After");
        }
        self.check_reported(rejections);
    }

    /// Checks a gRPC adapter's answer, and the refusal it reported.
    pub fn check_grpc(&self, answer: &GrpcAnswer, rejections: &[Rejection], fixture: &Fixture) {
        let name = &self.name;
        assert_eq!(
            answer.code,
            self.grpc_code(),
            "{name}: gRPC status ({answer:?})"
        );
        if self.status == 200 {
            assert_eq!(answer.subject.as_deref(), Some(SUBJECT), "{name}: subject");
            assert!(rejections.is_empty(), "{name}: {rejections:?}");
            return;
        }
        assert_eq!(
            answer.subject, None,
            "{name}: the service must not be called"
        );
        assert_eq!(
            answer.error_code.as_deref(),
            self.code,
            "{name}: error code metadata"
        );
        // The message says what to do, and nothing from the request.
        for secret in self
            .authorization
            .iter()
            .chain(self.binary.iter())
            .map(|line| String::from_utf8_lossy(line).into_owned())
            .chain([
                SUBJECT.to_owned(),
                PLANTED_SUBJECT.to_owned(),
                fixture.key_id().to_owned(),
            ])
        {
            let token = secret.trim_start_matches("Bearer ").trim();
            assert!(
                token.len() < 8 || !answer.message.contains(token),
                "{name}: the message repeats {token:?}: {}",
                answer.message
            );
        }
        assert!(!answer.message.is_empty(), "{name}: a message");
        if self.status == 503 {
            assert!(answer.retry_after.is_some(), "{name}: retry-after metadata");
        }
        self.check_reported(rejections);
    }

    fn check_reported(&self, rejections: &[Rejection]) {
        let name = &self.name;
        let [rejection] = rejections else {
            panic!("{name}: exactly one refusal must reach on_reject, got {rejections:?}");
        };
        assert_eq!(Some(rejection.code()), self.code, "{name}: {rejection}");
    }
}

/// What an HTTP server answered.
#[derive(Debug)]
pub struct HttpAnswer {
    pub status: u16,
    /// Names in lower case.
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
}

impl HttpAnswer {
    /// The value of the one header `name` (`None` if absent; two are an error).
    pub fn header(&self, name: &str) -> Option<String> {
        let mut values = self.headers.iter().filter(|(n, _)| n == name);
        let (_, value) = values.next()?;
        assert!(values.next().is_none(), "two {name} headers");
        Some(String::from_utf8(value.clone()).expect("ASCII header"))
    }
}

/// What a gRPC server answered, as the tonic client saw it.
#[derive(Debug)]
pub struct GrpcAnswer {
    pub code: i32,
    pub message: String,
    /// The `latticegate-error-code` metadata.
    pub error_code: Option<String>,
    /// The `retry-after` metadata.
    pub retry_after: Option<String>,
    /// The subject the service saw (OK only).
    pub subject: Option<String>,
}

/// Sends a case to an HTTP server on `addr`.
pub async fn send(addr: SocketAddr, case: &Case) -> HttpAnswer {
    let headers: Vec<(&str, &[u8])> = case
        .authorization
        .iter()
        .map(|line| ("authorization", line.as_slice()))
        .collect();
    send_raw(addr, case.method, &case.target(), &headers, b"").await
}

/// One HTTP/1.1 request, written byte for byte, and its answer read until
/// the server closes the connection.
pub async fn send_raw(
    addr: SocketAddr,
    method: &str,
    target: &str,
    headers: &[(&str, &[u8])],
    body: &[u8],
) -> HttpAnswer {
    let mut request =
        format!("{method} {target} HTTP/1.1\r\nhost: {addr}\r\nconnection: close\r\n").into_bytes();
    for (name, value) in headers {
        request.extend_from_slice(name.as_bytes());
        request.extend_from_slice(b": ");
        request.extend_from_slice(value);
        request.extend_from_slice(b"\r\n");
    }
    if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
        request.extend_from_slice(format!("content-length: {}\r\n", body.len()).as_bytes());
    }
    request.extend_from_slice(b"\r\n");
    request.extend_from_slice(body);

    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    stream.write_all(&request).await.expect("write");
    let mut response = Vec::new();
    if let Err(error) = stream.read_to_end(&mut response).await {
        // A server may reset a connection whose request it did not read to
        // the end, after it answered (Windows reports it either way).
        assert!(
            !response.is_empty()
                && matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ),
            "read: {error}"
        );
    }
    parse(&response, method == "HEAD")
}

fn parse(response: &[u8], head: bool) -> HttpAnswer {
    let end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap_or_else(|| {
            panic!(
                "no response head in {:?}",
                String::from_utf8_lossy(response)
            )
        });
    let text = std::str::from_utf8(&response[..end]).expect("ASCII head");
    let mut lines = text.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status = status_line
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or_else(|| panic!("status line {status_line:?}"));
    let headers: Vec<(String, Vec<u8>)> = lines
        .map(|line| {
            let (name, value) = line.split_once(':').expect("header line");
            (name.to_ascii_lowercase(), value.trim().as_bytes().to_vec())
        })
        .collect();
    let rest = &response[end + 4..];
    let chunked = headers
        .iter()
        .any(|(name, value)| name == "transfer-encoding" && value.eq_ignore_ascii_case(b"chunked"));
    let body = if head {
        Vec::new()
    } else if chunked {
        dechunk(rest)
    } else {
        rest.to_vec()
    };
    HttpAnswer {
        status,
        headers,
        body,
    }
}

fn dechunk(mut rest: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    loop {
        let line_end = rest
            .windows(2)
            .position(|window| window == b"\r\n")
            .expect("chunk size line");
        let size = usize::from_str_radix(
            std::str::from_utf8(&rest[..line_end])
                .expect("ASCII")
                .split(';')
                .next()
                .expect("size"),
            16,
        )
        .expect("hex chunk size");
        rest = &rest[line_end + 2..];
        if size == 0 {
            return body;
        }
        body.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}
