//! The adapter kit's request cases for every Rust adapter of `AuthLayer`:
//! the Tower layer through axum (`tests/adapters.rs`), the gRPC layer and
//! interceptor through tonic (`tests/grpc.rs`), and actix-web's middleware
//! and extractor (`crates/actix/tests/adapters.rs`, which includes this
//! file).
//!
//! There is no list of cases here. The cases are read from
//! `vectors/adapter-cases/cases.json`, the npm package's kit (`adapterCases`
//! in `packages/latticegate/src/testing.ts`) exported as data, which the Go
//! and Python middleware run too: a case added to the kit runs against every
//! adapter of every language. The file holds no token (`vectors/README.md`):
//! the keys are made, and the tokens signed, here when the tests run.
//!
//! Each adapter's test serves the fixture's path on a loopback socket
//! through the real framework, behind a route that answers
//! `{"user": <sub>}` with the verified token's subject; sends each case with
//! [`send`] (HTTP/1.1, the exact bytes of each header line, so that two
//! `Authorization` lines and non-ASCII bytes reach the server as written) or
//! a tonic client; and checks the answer as the kit's `checkAdapter` does,
//! with [`Case::check_http`] or [`Case::check_grpc`]. A [`Report`] collects
//! the problems of every case and fails once, naming them all.

#![allow(dead_code, unreachable_pub)]

use std::collections::HashMap;
use std::hash::{BuildHasher as _, Hasher as _};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use latticegate_tower::jose::jws::{self, Header};
use latticegate_tower::jose::{Algorithm, JwkSet, SigningKey};
use latticegate_tower::{
    AuthLayer, BoxFuture, FetchError, JwksFetcher, Rejection, RemoteJwks, TestIssuer, Timer,
    VerifiedToken,
};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// The case file, from the crate's directory (`crates/tower` or
/// `crates/actix`).
pub const CASE_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../vectors/adapter-cases/cases.json"
);
/// The format this module reads.
pub const FORMAT: &str = "latticegate-adapter-cases/v1";
/// The number of cases of the kit: a file with another number is stale or
/// truncated, and every runner checks that it ran the cases it should.
pub const KIT_CASES: usize = 57;

/// The header in which the gRPC service returns the subject it saw.
pub const SUBJECT_HEADER: &str = "x-subject";

/// gRPC status codes (the numbers of the gRPC protocol).
pub const GRPC_OK: i32 = 0;
pub const GRPC_PERMISSION_DENIED: i32 = 7;
pub const GRPC_UNAVAILABLE: i32 = 14;
pub const GRPC_UNAUTHENTICATED: i32 = 16;

/// One request of the kit and the answer every adapter must give it.
#[derive(Clone, Debug)]
pub struct Case {
    pub name: String,
    pub method: String,
    /// The path and query string.
    pub path: String,
    /// The header lines, in order, names in lower case; values as bytes
    /// (characters outside ASCII as their UTF-8 bytes).
    pub headers: Vec<(String, Vec<u8>)>,
    /// Other middleware puts a verified token for another subject where the
    /// adapter keeps its result before the adapter runs.
    pub plant: bool,
    /// The request body, sent as it is.
    pub body: Option<String>,
    /// 200, or the status of the refusal.
    pub status: u16,
    /// Header fields the answer must have with exactly these values, or
    /// must not have (`None`).
    pub expect: Vec<(String, Option<String>)>,
    /// Whether the body is compared (not for `HEAD`).
    pub check_body: bool,
    /// The JSON body the answer must have.
    pub json: Value,
    /// The code `on_reject` must receive exactly once; `None` where the
    /// route runs.
    pub code: Option<String>,
    /// The case runs while the issuer's JWK Set cannot be fetched.
    pub outage: bool,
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
    /// The values of header `name`, joined with ", " (`None` if absent).
    pub fn header(&self, name: &str) -> Option<String> {
        let values: Vec<String> = self
            .headers
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, value)| String::from_utf8_lossy(value).into_owned())
            .collect();
        (!values.is_empty()).then(|| values.join(", "))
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

/// What the adapter did while one case ran: the codes `on_reject` received
/// and the subjects the route saw.
#[derive(Debug, Default)]
pub struct Observed {
    pub codes: Vec<&'static str>,
    pub seen: Vec<String>,
}

#[derive(Default)]
struct Log {
    codes: Vec<&'static str>,
    seen: Vec<String>,
}

/// The route's handle on the fixture: it records the subject it saw.
#[derive(Clone)]
pub struct Recorder(Arc<Mutex<Log>>);

impl Recorder {
    pub fn saw(&self, subject: &str) {
        self.0.lock().expect("lock").seen.push(subject.to_owned());
    }
}

/// The planting middleware's handle: the verified token to plant in the
/// current request, if the case plants one.
#[derive(Clone)]
pub struct Planting(Arc<Mutex<Option<VerifiedToken>>>);

impl Planting {
    pub fn get(&self) -> Option<VerifiedToken> {
        self.0.lock().expect("lock").clone()
    }
}

/// The clock and the state of the issuer's JWK Set endpoint of the outage
/// layer.
#[derive(Default)]
struct Endpoint {
    now: Duration,
    down: bool,
}

/// The issuer's keys, the cases with their tokens signed, and the layers
/// the adapters under test are built from.
pub struct Fixture {
    pub issuer: String,
    pub audience: String,
    pub scopes: Vec<String>,
    pub path: String,
    pub subject: String,
    jwks_uri: String,
    jwks_status: u16,
    advance: Duration,
    after: Duration,
    must_not_contain: Vec<String>,
    jwks: Vec<u8>,
    published: JwkSet,
    cases: Vec<Case>,
    log: Arc<Mutex<Log>>,
    endpoint: Arc<Mutex<Endpoint>>,
    planting: Arc<Mutex<Option<VerifiedToken>>>,
    planted: Option<VerifiedToken>,
}

fn text<'a>(value: &'a Value, what: &str) -> &'a str {
    value
        .as_str()
        .unwrap_or_else(|| panic!("{CASE_FILE}: {what} is not a string"))
}

fn object<'a>(value: &'a Value, what: &str) -> &'a Map<String, Value> {
    value
        .as_object()
        .unwrap_or_else(|| panic!("{CASE_FILE}: {what} is not an object"))
}

fn seconds(value: &Value, what: &str) -> Duration {
    Duration::from_secs(
        value
            .as_u64()
            .unwrap_or_else(|| panic!("{CASE_FILE}: {what} is not whole seconds")),
    )
}

fn algorithm(name: &str) -> Algorithm {
    match name {
        "ML-DSA-44" => Algorithm::MlDsa44,
        "ML-DSA-65" => Algorithm::MlDsa65,
        "ML-DSA-87" => Algorithm::MlDsa87,
        other => panic!("{CASE_FILE}: unknown algorithm {other}"),
    }
}

/// Base64url without padding (RFC 4648, Section 5).
fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0_u32, |n, (i, byte)| n | u32::from(*byte) << (16 - 8 * i));
        for c in 0..=chunk.len() {
            out.push(char::from(ALPHABET[(n >> (18 - 6 * c)) as usize & 63]));
        }
    }
    out
}

/// Decodes base64url without padding.
fn from_base64url(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut bits, mut pending) = (0_u32, 0_u32);
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            other => panic!("not base64url: {other:?}"),
        };
        bits = (bits << 6) | u32::from(value);
        pending += 6;
        if pending >= 8 {
            pending -= 8;
            out.push(u8::try_from((bits >> pending) & 0xff).expect("a byte"));
        }
    }
    out
}

/// 16 bytes that differ on every call (`RandomState` is seeded randomly),
/// for a `jti`.
fn random_jti() -> String {
    let mut bytes = Vec::with_capacity(16);
    for _ in 0..2 {
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u8(0);
        bytes.extend_from_slice(&hasher.finish().to_le_bytes());
    }
    base64url(&bytes)
}

fn unix_now() -> i64 {
    let elapsed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("a clock after 1970");
    i64::try_from(elapsed.as_secs()).expect("seconds fit in i64")
}

/// Signs every token of the file, now (`vectors/README.md`, "A token is
/// either signed or derived").
fn sign_tokens(
    specs: &Map<String, Value>,
    keys: &HashMap<String, SigningKey>,
) -> HashMap<String, String> {
    fn sign(
        id: &str,
        specs: &Map<String, Value>,
        keys: &HashMap<String, SigningKey>,
        now: i64,
        signed: &mut HashMap<String, String>,
    ) -> String {
        if let Some(token) = signed.get(id) {
            return token.clone();
        }
        let spec = object(
            specs
                .get(id)
                .unwrap_or_else(|| panic!("{CASE_FILE}: no token {id}")),
            id,
        );
        let token = if let Some(from) = spec.get("from") {
            let original = sign(text(from, "from"), specs, keys, now, signed);
            match text(&spec["change"], "change") {
                "signature-first-character" => {
                    let dot = original.rfind('.').expect("a compact JWS");
                    let first = if original[dot + 1..].starts_with('A') {
                        'B'
                    } else {
                        'A'
                    };
                    format!("{}{first}{}", &original[..=dot], &original[dot + 2..])
                }
                "claims" => {
                    let mut parts = original.split('.');
                    let (header, payload, signature) = (
                        parts.next().expect("a header"),
                        parts.next().expect("a payload"),
                        parts.next().expect("a signature"),
                    );
                    let mut claims: Map<String, Value> =
                        serde_json::from_slice(&from_base64url(payload)).expect("JSON claims");
                    for (name, value) in object(&spec["claims"], "claims") {
                        claims.insert(name.clone(), value.clone());
                    }
                    let payload = base64url(&serde_json::to_vec(&claims).expect("JSON"));
                    format!("{header}.{payload}.{signature}")
                }
                other => panic!("{CASE_FILE}: {id}: unknown change {other}"),
            }
        } else {
            let key_id = |value: &Value| -> Value {
                match value.get("keyIdOf") {
                    Some(name) => {
                        let key = &keys[text(name, "keyIdOf")];
                        Value::String(key.kid().to_owned())
                    }
                    None => value.clone(),
                }
            };
            let mut claims = object(&spec["claims"], "claims").clone();
            let times = object(&spec["times"], "times");
            for name in ["iat", "exp"] {
                let offset = times[name].as_i64().expect("an offset in seconds");
                claims.insert(name.to_owned(), json!(now + offset));
            }
            if spec["jti"] == Value::Bool(true) {
                claims.insert("jti".to_owned(), Value::String(random_jti()));
            }
            let payload = serde_json::to_vec(&claims).expect("JSON");
            let header_spec = object(&spec["header"], "header");
            match spec.get("signature") {
                // Signed by nobody: the header and the signature as given.
                Some(signature) => {
                    let header: Map<String, Value> = header_spec
                        .iter()
                        .map(|(name, value)| (name.clone(), key_id(value)))
                        .collect();
                    format!(
                        "{}.{}.{}",
                        base64url(&serde_json::to_vec(&header).expect("JSON")),
                        base64url(&payload),
                        text(signature, "signature")
                    )
                }
                None => {
                    let key = &keys[text(&spec["key"], "key")];
                    let mut header = Header::new();
                    for (name, value) in header_spec {
                        header = if name == "typ" {
                            header.with_type(text(value, "typ"))
                        } else {
                            header
                                .with_member(name, key_id(value))
                                .expect("a header member")
                        };
                    }
                    jws::sign(key, &header, &payload).expect("sign")
                }
            }
        };
        signed.insert(id.to_owned(), token.clone());
        token
    }
    let now = unix_now();
    let mut signed = HashMap::new();
    for id in specs.keys() {
        sign(id, specs, keys, now, &mut signed);
    }
    signed
}

/// A header value or path: a string, or a list of text and token parts.
fn resolve(value: &Value, tokens: &HashMap<String, String>) -> Vec<u8> {
    if let Some(text) = value.as_str() {
        return text.as_bytes().to_vec();
    }
    let mut out = Vec::new();
    for part in value.as_array().expect("text or a list of parts") {
        if let Some(text) = part.as_str() {
            out.extend_from_slice(text.as_bytes());
            continue;
        }
        let token = &tokens[text(&part["token"], "token")];
        let index = |name: &str, default: usize| {
            part.get(name)
                .and_then(Value::as_u64)
                .map_or(default, |n| usize::try_from(n).expect("an index"))
        };
        out.extend_from_slice(&token.as_bytes()[index("from", 0)..index("to", token.len())]);
    }
    out
}

impl Fixture {
    /// Reads the case file, makes the keys and signs the tokens.
    pub async fn new() -> Self {
        let text_of_file = std::fs::read_to_string(CASE_FILE).unwrap_or_else(|error| {
            panic!(
                "{CASE_FILE}: {error}; export it with node \
                 packages/latticegate/scripts/export-adapter-cases.mjs"
            )
        });
        let file: Value = serde_json::from_str(&text_of_file).expect("the case file is JSON");
        assert_eq!(
            file["format"], FORMAT,
            "{CASE_FILE} has another format than {FORMAT}"
        );
        let fixture = object(&file["fixture"], "fixture");
        let outage = object(&fixture["outage"], "outage");
        let mut keys = HashMap::new();
        let mut published = JwkSet::new();
        for (name, spec) in object(&file["keys"], "keys") {
            let key = SigningKey::generate(algorithm(text(&spec["algorithm"], "algorithm")))
                .expect("key");
            if spec["published"] == Value::Bool(true) {
                published = published.with_key(key.verifying_key());
            }
            keys.insert(name.clone(), key);
        }
        let tokens = sign_tokens(object(&file["tokens"], "tokens"), &keys);
        let cases: Vec<Case> = file["cases"]
            .as_array()
            .expect("cases")
            .iter()
            .map(|case| {
                let request = &case["request"];
                let headers = request["headers"]
                    .as_array()
                    .expect("headers")
                    .iter()
                    .map(|pair| {
                        (
                            text(&pair[0], "a header name").to_owned(),
                            resolve(&pair[1], &tokens),
                        )
                    })
                    .collect();
                let path = String::from_utf8(resolve(&request["path"], &tokens)).expect("a path");
                Case {
                    name: text(&case["name"], "name").to_owned(),
                    method: text(&request["method"], "method").to_owned(),
                    path,
                    headers,
                    plant: !request.get("plant").is_none_or(Value::is_null),
                    body: request
                        .get("body")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    status: u16::try_from(case["status"].as_u64().expect("status"))
                        .expect("a status"),
                    expect: object(&case["headers"], "headers")
                        .iter()
                        .map(|(name, value)| (name.clone(), value.as_str().map(str::to_owned)))
                        .collect(),
                    check_body: case["checkBody"] == Value::Bool(true),
                    json: case.get("body").cloned().unwrap_or(Value::Null),
                    code: case["code"].as_str().map(str::to_owned),
                    outage: case["outage"] == Value::Bool(true),
                }
            })
            .collect();
        assert_eq!(
            cases.len(),
            KIT_CASES,
            "{CASE_FILE} has {} cases; the kit has {KIT_CASES}. Export it again with node \
             packages/latticegate/scripts/export-adapter-cases.mjs",
            cases.len()
        );
        let mut fixture = Self {
            issuer: text(&fixture["issuer"], "issuer").to_owned(),
            audience: text(&fixture["audience"], "audience").to_owned(),
            scopes: fixture["scopes"]
                .as_array()
                .expect("scopes")
                .iter()
                .map(|scope| text(scope, "a scope").to_owned())
                .collect(),
            path: text(&fixture["path"], "path").to_owned(),
            subject: text(&fixture["subject"], "subject").to_owned(),
            jwks_uri: text(&fixture["jwksUri"], "jwksUri").to_owned(),
            jwks_status: u16::try_from(outage["jwksStatus"].as_u64().expect("jwksStatus"))
                .expect("a status"),
            advance: seconds(&outage["advanceSeconds"], "advanceSeconds"),
            after: seconds(&outage["afterSeconds"], "afterSeconds"),
            must_not_contain: file["refusalMustNotContain"]
                .as_array()
                .expect("refusalMustNotContain")
                .iter()
                .map(|word| text(word, "a word").to_owned())
                .collect(),
            jwks: published.to_json().into_bytes(),
            published,
            cases,
            log: Arc::default(),
            endpoint: Arc::default(),
            planting: Arc::default(),
            planted: None,
        };
        fixture.planted = Some(fixture.plant_token(&file, &keys).await);
        fixture
    }

    /// The verified token other middleware plants: a genuine one, for the
    /// subject of the kit's planted value.
    async fn plant_token(&self, file: &Value, keys: &HashMap<String, SigningKey>) -> VerifiedToken {
        let subject = file["cases"]
            .as_array()
            .expect("cases")
            .iter()
            .find_map(|case| case["request"]["plant"]["claims"]["sub"].as_str())
            .unwrap_or("mallory");
        let now = unix_now();
        let mut claims = Map::new();
        claims.insert("iss".to_owned(), json!(self.issuer));
        claims.insert("aud".to_owned(), json!(self.audience));
        claims.insert("sub".to_owned(), json!(subject));
        claims.insert("scope".to_owned(), json!(self.scopes.join(" ")));
        claims.insert(
            latticegate_tower::TEST_TOKEN_CLAIM.to_owned(),
            Value::Bool(true),
        );
        claims.insert("iat".to_owned(), json!(now));
        claims.insert("exp".to_owned(), json!(now + 300));
        let key = &keys["fixture"];
        let token = jws::sign(
            key,
            &Header::new().with_type("at+jwt"),
            &serde_json::to_vec(&claims).expect("JSON"),
        )
        .expect("sign");
        let line = format!("Bearer {token}");
        let planted = self
            .layer()
            .authenticate_values([line.as_bytes()])
            .await
            .expect("the planted token verifies");
        self.log.lock().expect("lock").codes.clear();
        planted
    }

    /// The cases, in the kit's order.
    pub fn cases(&self) -> &[Case] {
        &self.cases
    }

    fn builder(&self) -> latticegate_tower::AuthLayerBuilder {
        let log = Arc::clone(&self.log);
        // Only `TestIssuer` builds a layer that accepts tokens with the
        // test marker, which the kit's tokens carry: its own key is trusted
        // too, and used by no case.
        TestIssuer::new(self.issuer.clone(), self.audience.clone())
            .layer_builder()
            .require_scopes(self.scopes.clone())
            .on_reject(move |rejection: &Rejection| {
                log.lock().expect("lock").codes.push(rejection.code());
            })
    }

    /// The layer of every case but the outage: the issuer's published keys,
    /// the kit's scopes, every refusal recorded.
    pub fn layer(&self) -> AuthLayer {
        self.builder()
            .key_set(self.published.clone())
            .build()
            .expect("a valid layer")
    }

    /// The layer of the outage case: the same settings, with the issuer's
    /// JWK Set behind a `RemoteJwks` whose clock and endpoint the fixture
    /// controls, its set already fetched. It does not accept the kit's
    /// tokens (only a layer with keys held in memory can be built to), and
    /// never needs to: in the outage, no token is verified.
    pub async fn outage_layer(&self) -> AuthLayer {
        let endpoint = KitEndpoint {
            uri: self.jwks_uri.clone(),
            document: self.jwks.clone(),
            status: self.jwks_status,
            state: Arc::clone(&self.endpoint),
        };
        let jwks = RemoteJwks::builder(&self.jwks_uri)
            .fetcher(endpoint.clone())
            .timer(endpoint)
            .build()
            .expect("a valid remote configuration");
        jwks.preload().await.expect("the fixture's JWK Set");
        let log = Arc::clone(&self.log);
        AuthLayer::builder()
            .issuer(self.issuer.clone())
            .audience(self.audience.clone())
            .require_scopes(self.scopes.clone())
            .on_reject(move |rejection: &Rejection| {
                log.lock().expect("lock").codes.push(rejection.code());
            })
            .jwks(jwks)
            .build()
            .expect("a valid layer")
    }

    /// The route's recorder.
    pub fn recorder(&self) -> Recorder {
        Recorder(Arc::clone(&self.log))
    }

    /// The planting middleware's handle.
    pub fn planting(&self) -> Planting {
        Planting(Arc::clone(&self.planting))
    }

    /// Prepares the fixture for `case`: the planted value, the outage.
    pub fn begin(&self, case: &Case) {
        *self.log.lock().expect("lock") = Log::default();
        *self.planting.lock().expect("lock") = if case.plant {
            self.planted.clone()
        } else {
            None
        };
        if case.outage {
            // The cached set is past its lifetime, and the endpoint fails.
            let mut endpoint = self.endpoint.lock().expect("lock");
            endpoint.down = true;
            endpoint.now += self.advance;
        }
    }

    /// What the adapter did while `case` ran.
    pub fn finish(&self, case: &Case) -> Observed {
        if case.outage {
            let mut endpoint = self.endpoint.lock().expect("lock");
            endpoint.down = false;
            // Past the cool-down, so that the next request fetches again.
            endpoint.now += self.after;
        }
        *self.planting.lock().expect("lock") = None;
        let log = std::mem::take(&mut *self.log.lock().expect("lock"));
        Observed {
            codes: log.codes,
            seen: log.seen,
        }
    }

    /// The text of the answer, lower-cased, for the checks that a refusal
    /// says nothing about why and repeats nothing of the request.
    fn leaks(&self, case: &Case, everything: &str) -> Vec<String> {
        let mut problems = Vec::new();
        let said: Vec<&str> = self
            .must_not_contain
            .iter()
            .map(String::as_str)
            .filter(|word| everything.contains(word))
            .collect();
        if !said.is_empty() {
            problems.push(format!(
                "the answer says why ({said:?}); a refusal must not"
            ));
        }
        let sent = case
            .headers
            .iter()
            .filter(|(name, _)| name != "content-type")
            .map(|(_, value)| value.as_slice())
            .chain(case.body.iter().map(String::as_bytes));
        let echoes = sent.into_iter().any(|value| {
            let value = String::from_utf8_lossy(value).to_lowercase();
            let value = value.as_bytes();
            (0..)
                .step_by(16)
                .take_while(|i| i + 16 <= value.len())
                .any(|i| {
                    std::str::from_utf8(&value[i..i + 16])
                        .is_ok_and(|window| everything.contains(window))
                })
        });
        if echoes {
            problems.push(
                "the answer repeats part of the request (a header or the body); a refusal must \
                 not echo the request"
                    .to_owned(),
            );
        }
        problems
    }

    /// The problems of `observed` against `case`: the code `on_reject`
    /// received, and whether the route ran with this request's token.
    fn observed(&self, case: &Case, observed: &Observed) -> Vec<String> {
        let mut problems = Vec::new();
        let expected: Vec<&str> = case.code.iter().map(String::as_str).collect();
        if observed.codes != expected {
            problems.push(format!(
                "on_reject received {:?}, expected {expected:?}",
                observed.codes
            ));
        }
        let ran: Vec<&str> = observed.seen.iter().map(String::as_str).collect();
        if case.code.is_none() && ran != [self.subject.as_str()] {
            problems.push(format!(
                "the route must run once with the verified token (sub {:?}); it saw {ran:?}",
                self.subject
            ));
        }
        if case.code.is_some() && !ran.is_empty() {
            problems.push(format!("the route ran after a refusal, with {ran:?}"));
        }
        problems
    }
}

/// The issuer's JWK Set endpoint and the clock of the outage layer's
/// `RemoteJwks`.
#[derive(Clone)]
struct KitEndpoint {
    uri: String,
    document: Vec<u8>,
    status: u16,
    state: Arc<Mutex<Endpoint>>,
}

impl JwksFetcher for KitEndpoint {
    fn fetch(
        &self,
        uri: &http::Uri,
        _max_body_len: usize,
    ) -> BoxFuture<Result<http::Response<Vec<u8>>, FetchError>> {
        let down = self.state.lock().expect("lock").down;
        let answer = if uri.to_string() != self.uri {
            Err(FetchError::new(format!(
                "the fixture serves only {}",
                self.uri
            )))
        } else if down {
            let mut response = http::Response::new(b"down".to_vec());
            *response.status_mut() = http::StatusCode::from_u16(self.status).expect("a status");
            Ok(response)
        } else {
            let mut response = http::Response::new(self.document.clone());
            response.headers_mut().insert(
                http::header::CONTENT_TYPE,
                http::HeaderValue::from_static("application/json"),
            );
            Ok(response)
        };
        Box::pin(async move { answer })
    }
}

impl Timer for KitEndpoint {
    fn now(&self) -> Duration {
        self.state.lock().expect("lock").now
    }

    fn sleep(&self, duration: Duration) -> BoxFuture<()> {
        Box::pin(tokio::time::sleep(duration))
    }
}

impl Case {
    /// The values of the `Authorization` lines.
    pub fn authorization(&self) -> Vec<&[u8]> {
        self.headers
            .iter()
            .filter(|(name, _)| name == "authorization")
            .map(|(_, value)| value.as_slice())
            .collect()
    }

    /// Whether a gRPC client can send this case: gRPC calls are `POST`s
    /// without a query string, so only the kit's `GET` cases without one
    /// (the others are about HTTP methods, query strings and bodies); and
    /// ASCII metadata values are visible ASCII and spaces without leading
    /// or trailing whitespace (gRPC over HTTP/2, `ASCII-Value`; RFC 9113,
    /// Section 8.2.1), so no case with another byte there.
    pub fn grpc(&self) -> bool {
        self.method == "GET"
            && !self.path.contains('?')
            && self.body.is_none()
            && self.headers.iter().all(|(name, value)| {
                name == "authorization"
                    && value.iter().all(|byte| (0x20..=0x7e).contains(byte))
                    && value.first() != Some(&b' ')
                    && value.last() != Some(&b' ')
            })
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

    fn expected(&self, name: &str) -> Option<Option<&str>> {
        self.expect
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, value)| value.as_deref())
    }

    /// The problems of an HTTP adapter's answer, as the kit's
    /// `checkAdapter` reports them; empty when the answer is right.
    pub fn check_http(
        &self,
        fixture: &Fixture,
        answer: &HttpAnswer,
        observed: &Observed,
    ) -> Vec<String> {
        let mut problems = Vec::new();
        if answer.status != self.status {
            problems.push(format!(
                "answered {}, expected {}",
                answer.status, self.status
            ));
        }
        problems.extend(fixture.observed(self, observed));
        for (name, value) in &self.expect {
            let actual = answer.header(name);
            match (value, &actual) {
                (None, Some(actual)) => problems.push(format!(
                    "sent {name}: {actual}, which this answer must not have"
                )),
                (Some(value), _) if actual.as_ref() != Some(value) => problems.push(format!(
                    "sent {}, expected {name}: {value}",
                    actual.map_or_else(|| format!("no {name}"), |a| format!("{name}: {a}"))
                )),
                _ => {}
            }
        }
        if self.check_body {
            let body: Value = if answer.body.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&answer.body).unwrap_or_else(|_| {
                    Value::String(String::from_utf8_lossy(&answer.body).into_owned())
                })
            };
            if body != self.json {
                problems.push(format!("answered the body {body}, expected {}", self.json));
            }
        }
        if self.code.is_some() {
            let mut everything = format!("{} ", answer.status);
            for (name, value) in &answer.headers {
                everything.push_str(&format!("{name}: {} ", String::from_utf8_lossy(value)));
            }
            everything.push_str(&String::from_utf8_lossy(&answer.body));
            problems.extend(fixture.leaks(self, &everything.to_lowercase()));
        }
        problems
    }

    /// The problems of a gRPC adapter's answer: the status that the case's
    /// HTTP status maps to, the error code in `latticegate-error-code`,
    /// `retry-after` as the HTTP answer's `Retry-After`, and a message that
    /// repeats nothing of the request. (A gRPC refusal carries its error
    /// code by design, so the words of a reason are not looked for.)
    pub fn check_grpc(
        &self,
        fixture: &Fixture,
        answer: &GrpcAnswer,
        observed: &Observed,
    ) -> Vec<String> {
        let mut problems = Vec::new();
        if answer.code != self.grpc_code() {
            problems.push(format!(
                "gRPC status {} ({:?}), expected {}",
                answer.code,
                answer.message,
                self.grpc_code()
            ));
        }
        problems.extend(fixture.observed(self, observed));
        if self.status == 200 {
            if answer.subject.as_deref() != Some(fixture.subject.as_str()) {
                problems.push(format!(
                    "the service answered for {:?}, expected {:?}",
                    answer.subject, fixture.subject
                ));
            }
            return problems;
        }
        if answer.error_code.as_deref() != self.code.as_deref() {
            problems.push(format!(
                "latticegate-error-code {:?}, expected {:?}",
                answer.error_code, self.code
            ));
        }
        if let Some(retry_after) = self.expected("retry-after")
            && answer.retry_after.as_deref() != retry_after
        {
            problems.push(format!(
                "retry-after {:?}, expected {retry_after:?}",
                answer.retry_after
            ));
        }
        if answer.message.is_empty() {
            problems.push("no status message".to_owned());
        }
        let mut leaks = fixture.leaks(self, &answer.message.to_lowercase());
        leaks.retain(|problem| problem.contains("repeats"));
        problems.extend(leaks);
        problems
    }
}

/// The outcome of every case of one adapter: fails once, naming every case
/// whose answer was wrong.
pub struct Report {
    adapter: String,
    ran: usize,
    failed: Vec<String>,
}

impl Report {
    pub fn new(adapter: &str) -> Self {
        Self {
            adapter: adapter.to_owned(),
            ran: 0,
            failed: Vec::new(),
        }
    }

    pub fn add(&mut self, case: &Case, problems: Vec<String>) {
        self.ran += 1;
        if !problems.is_empty() {
            self.failed
                .push(format!("FAIL {}: {}", case.name, problems.join("; ")));
        }
    }

    /// Panics unless exactly `expected` cases ran and every one passed.
    pub fn finish(self, expected: usize) {
        assert!(
            self.failed.is_empty() && self.ran == expected,
            "{}: {} of {} cases passed (expected {expected} cases)\n{}",
            self.adapter,
            self.ran - self.failed.len(),
            self.ran,
            self.failed.join("\n")
        );
    }
}

/// Sends a case to an HTTP server on `addr`.
pub async fn send(addr: SocketAddr, case: &Case) -> HttpAnswer {
    let headers: Vec<(&str, &[u8])> = case
        .headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_slice()))
        .collect();
    let body = case.body.as_deref().unwrap_or("");
    send_raw(addr, &case.method, &case.path, &headers, body.as_bytes()).await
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
