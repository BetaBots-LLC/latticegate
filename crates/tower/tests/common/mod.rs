//! Helpers shared by the integration tests: keys and tokens, an inner
//! service that counts its calls, a fake clock and a fake HTTP client.

#![allow(dead_code, unreachable_pub)]

use std::convert::Infallible;
use std::future::{Future, poll_fn};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Poll, Waker};
use std::time::Duration;

use http::{HeaderValue, Request, Response, StatusCode, Uri};
use latticegate_tower::jose::jws::Header;
use latticegate_tower::jose::{
    Algorithm, Claims, Clock as _, FixedClock, JwkSet, SigningKey, SystemClock,
};
use latticegate_tower::{
    AuthLayer, BoxFuture, FetchError, JwksFetcher, Rejection, RemoteJwks, Timer, VerifiedToken,
};
use tower::ServiceExt as _;
use tower_layer::Layer as _;

pub const ISSUER: &str = "https://id.example.com";
pub const AUDIENCE: &str = "orders-api";
pub const JWKS_URL: &str = "https://id.example.com/.well-known/jwks.json";

/// A deterministic ML-DSA key per label.
pub fn key(alg: Algorithm, label: u8) -> SigningKey {
    SigningKey::from_seed(alg, &[label; 32]).expect("ML-DSA algorithm")
}

/// The issuer's usual key.
pub fn issuer_key() -> SigningKey {
    key(Algorithm::MlDsa65, 1)
}

/// Claims valid now for the test issuer and audience.
pub fn claims() -> Claims {
    Claims::new(ISSUER, "user-123", AUDIENCE)
}

/// An access token (`typ` `at+jwt`, RFC 9068), what the layer requires
/// by default.
pub fn sign(key: &SigningKey, claims: &Claims) -> String {
    sign_typed(key, "at+jwt", claims)
}

pub fn sign_typed(key: &SigningKey, typ: &str, claims: &Claims) -> String {
    key.sign_jwt_with_header(&Header::jwt().with_type(typ), claims)
        .expect("sign")
}

/// A valid token from the issuer's usual key.
pub fn valid_token() -> String {
    sign(&issuer_key(), &claims())
}

/// Claims that expired `ago` seconds ago (beyond any leeway).
pub fn expired_claims(ago: i64) -> Claims {
    let issued = SystemClock.now() - ago - 300;
    Claims::new_at(ISSUER, "user-123", AUDIENCE, &FixedClock(issued))
}

/// The public JWK Set of these keys.
pub fn jwks_json(keys: &[&SigningKey]) -> String {
    keys.iter()
        .fold(JwkSet::new(), |set, key| set.with_key(key.verifying_key()))
        .to_json()
}

/// base64url without padding (RFC 7515, Section 2), for hand-made tokens.
pub fn b64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let chars = chunk.len() + 1;
        for i in 0..chars {
            let index = (n >> (18 - 6 * i)) & 63;
            out.push(char::from(ALPHABET[index as usize]));
        }
    }
    out
}

/// A token with this header and the standard claims, and a junk signature.
pub fn unsigned_token(header_json: &str) -> String {
    let claims = serde_json::to_string(&claims()).expect("claims");
    format!(
        "{}.{}.{}",
        b64(header_json.as_bytes()),
        b64(claims.as_bytes()),
        b64(&[7u8; 64])
    )
}

// ---------------------------------------------------------------------------
// The protected service
// ---------------------------------------------------------------------------

/// Counts calls and answers 200 with the token's subject.
#[derive(Clone, Default)]
pub struct Calls(pub Arc<AtomicUsize>);

impl Calls {
    pub fn count(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

pub type Inner = tower::util::BoxCloneSyncService<Request<String>, Response<String>, Infallible>;

pub fn inner(calls: &Calls) -> Inner {
    let calls = calls.clone();
    tower::util::BoxCloneSyncService::new(tower::service_fn(move |request: Request<String>| {
        let calls = calls.clone();
        async move {
            calls.0.fetch_add(1, Ordering::SeqCst);
            let token = request.extensions().get::<VerifiedToken>();
            let body = match token {
                Some(token) => format!(
                    "{}|{}|{}|{}",
                    token.claims.sub.as_deref().unwrap_or(""),
                    token.algorithm,
                    token.key_id.as_deref().unwrap_or(""),
                    token.post_quantum
                ),
                None => String::new(),
            };
            Ok::<_, Infallible>(Response::new(body))
        }
    }))
}

/// Records every rejection passed to `on_reject`.
#[derive(Clone, Default)]
pub struct Rejections(pub Arc<Mutex<Vec<Rejection>>>);

impl Rejections {
    pub fn hook(&self) -> impl Fn(&Rejection) + Send + Sync + 'static {
        let log = self.0.clone();
        move |rejection: &Rejection| log.lock().expect("lock").push(rejection.clone())
    }

    pub fn all(&self) -> Vec<Rejection> {
        self.0.lock().expect("lock").clone()
    }

    pub fn last(&self) -> Rejection {
        self.all().pop().expect("a rejection was reported")
    }
}

pub fn request(authorization: Option<&str>) -> Request<String> {
    let mut request = Request::builder().uri("/orders");
    if let Some(value) = authorization {
        request = request.header(http::header::AUTHORIZATION, value);
    }
    request.body(String::new()).expect("request")
}

pub fn bearer(token: &str) -> Request<String> {
    request(Some(&format!("Bearer {token}")))
}

/// Sends one request through `layer` in front of a counting service.
pub async fn send(layer: &AuthLayer, calls: &Calls, request: Request<String>) -> Response<String> {
    layer
        .layer(inner(calls))
        .oneshot(request)
        .await
        .expect("infallible")
}

pub fn header<'a>(response: &'a Response<String>, name: &str) -> Option<&'a str> {
    response
        .headers()
        .get(name)
        .map(|value| value.to_str().expect("ASCII header"))
}

pub fn assert_status(response: &Response<String>, status: StatusCode) {
    assert_eq!(response.status(), status, "body: {}", response.body());
}

/// A layer with the issuer's usual key as a static key.
pub fn static_layer(rejections: &Rejections) -> AuthLayer {
    AuthLayer::builder()
        .issuer(ISSUER)
        .audience(AUDIENCE)
        .key(issuer_key().verifying_key())
        .on_reject(rejections.hook())
        .build()
        .expect("valid configuration")
}

// ---------------------------------------------------------------------------
// A fake clock
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
pub struct FakeTimer(Arc<Mutex<TimerState>>);

#[derive(Default)]
struct TimerState {
    now: Duration,
    sleepers: Vec<Waker>,
}

impl FakeTimer {
    pub fn advance(&self, by: Duration) {
        let sleepers = {
            let mut state = self.0.lock().expect("lock");
            state.now += by;
            std::mem::take(&mut state.sleepers)
        };
        for waker in sleepers {
            waker.wake();
        }
    }

    /// Moves the clock back, as a broken time source might.
    pub fn rewind(&self, by: Duration) {
        let mut state = self.0.lock().expect("lock");
        state.now = state.now.saturating_sub(by);
    }
}

impl Timer for FakeTimer {
    fn now(&self) -> Duration {
        self.0.lock().expect("lock").now
    }

    fn sleep(&self, duration: Duration) -> BoxFuture<()> {
        let deadline = self.now() + duration;
        let state = self.0.clone();
        Box::pin(poll_fn(move |cx| {
            let mut state = state.lock().expect("lock");
            if state.now >= deadline {
                Poll::Ready(())
            } else {
                state.sleepers.push(cx.waker().clone());
                Poll::Pending
            }
        }))
    }
}

// ---------------------------------------------------------------------------
// A fake HTTP client
// ---------------------------------------------------------------------------

pub type FetchResult = Result<Response<Vec<u8>>, FetchError>;
type Responder = Arc<dyn Fn(usize, &Uri) -> BoxFuture<FetchResult> + Send + Sync>;

/// Answers with `responder(call number, URL)`, counting calls (1-based).
#[derive(Clone)]
pub struct FakeFetcher {
    pub calls: Arc<AtomicUsize>,
    pub urls: Arc<Mutex<Vec<String>>>,
    responder: Responder,
}

impl FakeFetcher {
    pub fn new<F, Fut>(responder: F) -> Self
    where
        F: Fn(usize, &Uri) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = FetchResult> + Send + 'static,
    {
        Self {
            calls: Arc::default(),
            urls: Arc::default(),
            responder: Arc::new(move |call, uri| Box::pin(responder(call, uri))),
        }
    }

    /// Always the same JWK Set.
    pub fn serving(jwks: String) -> Self {
        Self::new(move |_, _| {
            let body = jwks.clone();
            async move { Ok(ok(body)) }
        })
    }

    pub fn count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl JwksFetcher for FakeFetcher {
    fn fetch(&self, uri: &Uri, _max_body_len: usize) -> BoxFuture<FetchResult> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        self.urls.lock().expect("lock").push(uri.to_string());
        (self.responder)(call, uri)
    }
}

pub fn ok(body: impl Into<Vec<u8>>) -> Response<Vec<u8>> {
    Response::new(body.into())
}

pub fn status(code: u16, location: Option<&str>) -> Response<Vec<u8>> {
    let mut response = Response::new(Vec::new());
    *response.status_mut() = StatusCode::from_u16(code).expect("status");
    if let Some(location) = location {
        response.headers_mut().insert(
            http::header::LOCATION,
            HeaderValue::from_str(location).expect("location"),
        );
    }
    response
}

pub fn remote(fetcher: &FakeFetcher, timer: &FakeTimer) -> RemoteJwks {
    RemoteJwks::builder(JWKS_URL)
        .fetcher(fetcher.clone())
        .timer(timer.clone())
        .build()
        .expect("valid remote configuration")
}

pub fn remote_layer(jwks: RemoteJwks, rejections: &Rejections) -> AuthLayer {
    AuthLayer::builder()
        .issuer(ISSUER)
        .audience(AUDIENCE)
        .jwks(jwks)
        .on_reject(rejections.hook())
        .build()
        .expect("valid configuration")
}

/// A gate that fake fetches wait on, opened by the test.
#[derive(Clone)]
pub struct Gate(Arc<tokio::sync::watch::Sender<bool>>);

impl Default for Gate {
    fn default() -> Self {
        Self(Arc::new(tokio::sync::watch::channel(false).0))
    }
}

impl Gate {
    pub fn open(&self) {
        self.0.send_replace(true);
    }

    pub fn wait(&self) -> impl Future<Output = ()> + Send + use<> {
        let mut receiver = self.0.subscribe();
        async move {
            let _ = receiver.wait_for(|open| *open).await;
        }
    }
}

/// Lets every spawned task run until it blocks.
pub async fn settle() {
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
}
