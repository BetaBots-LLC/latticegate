//! The `telemetry` feature, against a recording `metrics` recorder and a
//! recording `tracing` subscriber installed for this test binary:
//!
//! * the exact instruments, units, descriptions, spans, attribute keys and
//!   attribute values, against docs/telemetry.json (the list the npm
//!   package's test and the documentation are checked against too);
//! * planted values (the token and its parts, every claim value, the key
//!   ID, the key, the JWK Set URL with its query, the `Authorization`
//!   header, every error message) appear nowhere in what was recorded;
//! * ten thousand made-up `alg` values cannot create a new attribute set;
//! * a recorder and a subscriber that panic change no answer;
//! * the migration verifier's classical tokens are counted as accepted and
//!   classical (with the `exchange` feature, which enables classical
//!   verification in latticegate-jose).

mod common;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use common::{
    AUDIENCE, Calls, FakeFetcher, FakeTimer, ISSUER, Rejections, b64, bearer, key, ok, request,
    send, settle, status,
};
use http::{HeaderMap, HeaderValue, StatusCode};
use latticegate_tower::jose::{Algorithm, Claims, FixedClock, JwkSet, SigningKey, SystemClock};
use latticegate_tower::jose::{Clock as _, jws::Header};
use latticegate_tower::telemetry;
use latticegate_tower::{AuthLayer, RemoteJwks};
use metrics::{
    Counter, CounterFn, Gauge, Histogram, HistogramFn, Key, KeyName, Metadata, Recorder,
    SharedString, Unit,
};
use serde_json::{Value, json};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Subscriber};

// ---------------------------------------------------------------------------
// What the recorder and the subscriber received
// ---------------------------------------------------------------------------

/// One measurement: instrument kind and name, and its labels.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Measurement {
    kind: &'static str,
    name: String,
    labels: Vec<(String, String)>,
    value: String,
}

#[derive(Clone, Debug)]
struct Description {
    kind: &'static str,
    name: String,
    unit: Option<Unit>,
    text: String,
}

#[derive(Clone, Debug, Default)]
struct SpanRecord {
    name: String,
    target: String,
    /// Every field with a value, in the order recorded.
    fields: Vec<(String, String)>,
    closed: bool,
}

#[derive(Default)]
struct Recorded {
    descriptions: Vec<Description>,
    measurements: Vec<Measurement>,
    spans: BTreeMap<u64, SpanRecord>,
    events: Vec<Vec<(String, String)>>,
}

impl Recorded {
    /// Everything received, as text: what the planted values are searched in.
    fn everything(&self) -> String {
        let mut text = String::new();
        for d in &self.descriptions {
            text.push_str(&format!("{} {} {:?} {}\n", d.kind, d.name, d.unit, d.text));
        }
        for m in &self.measurements {
            text.push_str(&format!(
                "{} {} {:?} {}\n",
                m.kind, m.name, m.labels, m.value
            ));
        }
        for s in self.spans.values() {
            text.push_str(&format!("span {} {} {:?}\n", s.name, s.target, s.fields));
        }
        for e in &self.events {
            text.push_str(&format!("event {e:?}\n"));
        }
        text
    }

    fn named(&self, name: &str) -> Vec<&Measurement> {
        self.measurements
            .iter()
            .filter(|m| m.name == name)
            .collect()
    }

    fn spans_named(&self, name: &str) -> Vec<&SpanRecord> {
        self.spans.values().filter(|s| s.name == name).collect()
    }
}

static RECORDED: Mutex<Recorded> = Mutex::new(Recorded {
    descriptions: Vec::new(),
    measurements: Vec::new(),
    spans: BTreeMap::new(),
    events: Vec::new(),
});
/// When set, the recorder and the subscriber panic on every call.
static PANIC: AtomicBool = AtomicBool::new(false);
static NEXT_SPAN: AtomicU64 = AtomicU64::new(1);

fn recorded() -> MutexGuard<'static, Recorded> {
    RECORDED.lock().unwrap_or_else(PoisonError::into_inner)
}

fn fail_if_asked() {
    if PANIC.load(Ordering::SeqCst) {
        panic!("telemetry backend failure (planted by the test)");
    }
}

struct RecordingRecorder;

struct Handle {
    kind: &'static str,
    name: String,
    labels: Vec<(String, String)>,
}

impl Handle {
    fn push(&self, value: String) {
        fail_if_asked();
        recorded().measurements.push(Measurement {
            kind: self.kind,
            name: self.name.clone(),
            labels: self.labels.clone(),
            value,
        });
    }
}

impl CounterFn for Handle {
    fn increment(&self, value: u64) {
        self.push(value.to_string());
    }

    fn absolute(&self, value: u64) {
        self.push(format!("absolute {value}"));
    }
}

impl HistogramFn for Handle {
    fn record(&self, value: f64) {
        self.push(format!("{value:e}"));
    }
}

fn handle(kind: &'static str, key: &Key) -> Arc<Handle> {
    fail_if_asked();
    Arc::new(Handle {
        kind,
        name: key.name().to_owned(),
        labels: key
            .labels()
            .map(|label| (label.key().to_owned(), label.value().to_owned()))
            .collect(),
    })
}

impl Recorder for RecordingRecorder {
    fn describe_counter(&self, key: KeyName, unit: Option<Unit>, description: SharedString) {
        describe("counter", &key, unit, &description);
    }

    fn describe_gauge(&self, key: KeyName, unit: Option<Unit>, description: SharedString) {
        describe("gauge", &key, unit, &description);
    }

    fn describe_histogram(&self, key: KeyName, unit: Option<Unit>, description: SharedString) {
        describe("histogram", &key, unit, &description);
    }

    fn register_counter(&self, key: &Key, _metadata: &Metadata<'_>) -> Counter {
        Counter::from_arc(handle("counter", key))
    }

    fn register_gauge(&self, key: &Key, _metadata: &Metadata<'_>) -> Gauge {
        recorded().measurements.push(Measurement {
            kind: "gauge",
            name: key.name().to_owned(),
            labels: Vec::new(),
            value: String::new(),
        });
        Gauge::noop()
    }

    fn register_histogram(&self, key: &Key, _metadata: &Metadata<'_>) -> Histogram {
        Histogram::from_arc(handle("histogram", key))
    }
}

fn describe(kind: &'static str, key: &KeyName, unit: Option<Unit>, description: &str) {
    fail_if_asked();
    recorded().descriptions.push(Description {
        kind,
        name: key.as_str().to_owned(),
        unit,
        text: description.to_owned(),
    });
}

/// Every field value as text: strings as they are, the rest as Debug.
struct Fields<'a>(&'a mut Vec<(String, String)>);

impl Visit for Fields<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.push((field.name().to_owned(), value.to_owned()));
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.0.push((field.name().to_owned(), format!("{value:?}")));
    }
}

struct RecordingSubscriber;

impl Subscriber for RecordingSubscriber {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        fail_if_asked();
        let id = NEXT_SPAN.fetch_add(1, Ordering::SeqCst);
        let mut record = SpanRecord {
            name: span.metadata().name().to_owned(),
            target: span.metadata().target().to_owned(),
            ..SpanRecord::default()
        };
        span.record(&mut Fields(&mut record.fields));
        recorded().spans.insert(id, record);
        Id::from_u64(id)
    }

    fn record(&self, span: &Id, values: &Record<'_>) {
        fail_if_asked();
        let mut fields = Vec::new();
        values.record(&mut Fields(&mut fields));
        if let Some(record) = recorded().spans.get_mut(&span.into_u64()) {
            record.fields.extend(fields);
        }
    }

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut fields = Vec::new();
        event.record(&mut Fields(&mut fields));
        recorded().events.push(fields);
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}

    fn try_close(&self, id: Id) -> bool {
        fail_if_asked();
        if let Some(record) = recorded().spans.get_mut(&id.into_u64()) {
            record.closed = true;
        }
        true
    }
}

/// Installs the recorder and subscriber once, serializes the tests (they
/// share them) and starts each with nothing recorded.
async fn start() -> tokio::sync::MutexGuard<'static, ()> {
    static INSTALL: OnceLock<()> = OnceLock::new();
    static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    INSTALL.get_or_init(|| {
        metrics::set_global_recorder(RecordingRecorder).expect("one recorder per test binary");
        tracing::subscriber::set_global_default(RecordingSubscriber)
            .expect("one subscriber per test binary");
    });
    let guard = SERIAL.lock().await;
    PANIC.store(false, Ordering::SeqCst);
    *recorded() = Recorded::default();
    guard
}

/// The shared list: docs/telemetry.json.
fn signals() -> Value {
    serde_json::from_str(include_str!("../../../docs/telemetry.json")).expect("docs/telemetry.json")
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .expect("array")
        .iter()
        .map(|v| v.as_str().expect("string").to_owned())
        .collect()
}

fn values_of(signals: &Value, attribute: &str) -> Vec<String> {
    strings(&signals["attributes"][attribute]["values"])
}

// ---------------------------------------------------------------------------
// Planted values and the scenarios that exercise every signal
// ---------------------------------------------------------------------------

const PLANTED_ISSUER: &str = "https://planted-issuer-7f3a9c.example/tenant-0d1e";
const PLANTED_AUDIENCE: &str = "planted-audience-5b8e21";
const PLANTED_SUBJECT: &str = "planted-subject-c4e19a77";
const PLANTED_JTI: &str = "planted-jti-9e2f60b1";
const PLANTED_CLAIM: &str = "planted-claim-value-31d7c0";
const PLANTED_SCOPE: &str = "planted:scope-a90b";
const PLANTED_URL: &str =
    "https://planted-jwks-6c2d.example/keys/jwks.json?planted_query=s3cret-4b1f9e";

fn planted_claims(clock: Option<i64>) -> Claims {
    let mut claims = match clock {
        Some(at) => Claims::new_at(
            PLANTED_ISSUER,
            PLANTED_SUBJECT,
            PLANTED_AUDIENCE,
            &FixedClock(at),
        ),
        None => Claims::new(PLANTED_ISSUER, PLANTED_SUBJECT, PLANTED_AUDIENCE),
    };
    claims.jti = Some(PLANTED_JTI.to_owned());
    claims.extra.insert("org".to_owned(), json!(PLANTED_CLAIM));
    claims
        .extra
        .insert("scope".to_owned(), json!(PLANTED_SCOPE));
    claims
}

fn sign(signing: &SigningKey, header: Header, claims: &Claims) -> String {
    signing
        .sign_jwt_with_header(&header.with_type("at+jwt"), claims)
        .expect("sign")
}

fn layer(jwks: RemoteJwks, rejections: &Rejections) -> AuthLayer {
    AuthLayer::builder()
        .issuer(PLANTED_ISSUER)
        .audience(PLANTED_AUDIENCE)
        .jwks(jwks)
        .on_reject(rejections.hook())
        .build()
        .expect("valid configuration")
}

/// Runs every scenario: an accepted token, the refusals, a rotation, a
/// failed and a refused fetch. Returns the values that must appear nowhere.
async fn run_scenarios() -> Vec<String> {
    let signing = key(Algorithm::MlDsa65, 41);
    let other = key(Algorithm::MlDsa65, 42);
    let jwk_json = signing.verifying_key().to_jwk();
    let jwk: Value = serde_json::from_str(&jwk_json).expect("jwk");
    let set = JwkSet::new().with_key(signing.verifying_key()).to_json();
    // Fetch 1 serves the set; 2 (an unknown kid) fails with 500; 3 serves a
    // set with private key material; later ones the set again.
    let private = format!(
        r#"{{"keys":[{{"kty":"AKP","alg":"ML-DSA-65","pub":"{}","priv":"planted-private-c0ffee"}}]}}"#,
        jwk["pub"].as_str().expect("pub")
    );
    let fetcher = FakeFetcher::new(move |call, _| {
        let set = set.clone();
        let private = private.clone();
        async move {
            Ok(match call {
                2 => status(500, None),
                3 => ok(private),
                _ => ok(set),
            })
        }
    });
    let timer = FakeTimer::default();
    let jwks = RemoteJwks::builder(PLANTED_URL)
        .fetcher(fetcher.clone())
        .timer(timer.clone())
        .build()
        .expect("remote");
    let rejections = Rejections::default();
    let layer = layer(jwks, &rejections);
    let calls = Calls::default();

    let valid = sign(&signing, Header::jwt(), &planted_claims(None));
    let expired = sign(
        &signing,
        Header::jwt(),
        &planted_claims(Some(SystemClock.now() - 7200)),
    );
    let tampered = {
        let (rest, signature) = valid.rsplit_once('.').expect("JWS");
        let flipped = if signature.starts_with('A') { "B" } else { "A" };
        format!("{rest}.{flipped}{}", &signature[1..])
    };
    let unknown_kid = sign(
        &other,
        Header::jwt().with_key_id("planted-kid-unknown-77aa"),
        &planted_claims(None),
    );
    let classical = format!(
        "{}.{}.{}",
        b64(br#"{"alg":"ES256","kid":"planted-kid-es256-0f0f","typ":"at+jwt"}"#),
        b64(serde_json::to_string(&planted_claims(None))
            .expect("claims")
            .as_bytes()),
        b64(&[9u8; 64])
    );
    let made_up = format!(
        "{}.{}.{}",
        b64(br#"{"alg":"planted-alg-1d2c3b","typ":"at+jwt"}"#),
        b64(serde_json::to_string(&planted_claims(None))
            .expect("claims")
            .as_bytes()),
        b64(&[9u8; 64])
    );

    // 1. Accepted (the first request loads the set: fetch 1).
    let response = send(&layer, &calls, bearer(&valid)).await;
    assert_eq!(response.status(), StatusCode::OK);
    // 2. Refusals with the set cached.
    for (token, expected) in [
        (&expired, StatusCode::UNAUTHORIZED),
        (&tampered, StatusCode::UNAUTHORIZED),
        (&classical, StatusCode::UNAUTHORIZED),
        (&made_up, StatusCode::UNAUTHORIZED),
    ] {
        assert_eq!(send(&layer, &calls, bearer(token)).await.status(), expected);
    }
    for value in [
        None,
        Some("Basic cGxhbnRlZC1iYXNpYy11c2VyOnBhc3M="),
        Some("Bearer planted,comma"),
    ] {
        let status = send(&layer, &calls, request(value)).await.status();
        assert!(status == StatusCode::UNAUTHORIZED || status == StatusCode::BAD_REQUEST);
    }
    // 3. An unknown kid: a refetch (fetch 2) that fails; the answer stays 401.
    let response = send(&layer, &calls, bearer(&unknown_kid)).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    // 4. After the cool-down and the cache lifetime: fetch 3 is refused, 503.
    timer.advance(Duration::from_secs(301));
    let response = send(&layer, &calls, bearer(&valid)).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    // 5. After the cool-down: fetch 4 serves the set again, and authenticate()
    //    (the path without a Tower service) is counted too.
    timer.advance(Duration::from_secs(31));
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {valid}")).expect("header"),
    );
    layer.authenticate(&headers).await.expect("accepted");
    // 6. The early refresh: in the last minute of the set's lifetime.
    timer.advance(Duration::from_secs(250));
    layer.authenticate(&headers).await.expect("accepted");
    settle().await;
    assert_eq!(fetcher.count(), 5, "load, unknown_kid, load, load, refresh");

    let mut planted: Vec<String> = vec![
        PLANTED_ISSUER,
        PLANTED_AUDIENCE,
        PLANTED_SUBJECT,
        PLANTED_JTI,
        PLANTED_CLAIM,
        PLANTED_SCOPE,
        PLANTED_URL,
        "planted-jwks-6c2d",
        "planted_query",
        "s3cret-4b1f9e",
        "planted-kid-unknown-77aa",
        "planted-kid-es256-0f0f",
        "planted-alg-1d2c3b",
        "planted-private-c0ffee",
        "cGxhbnRlZC1iYXNpYy11c2VyOnBhc3M=",
        "planted,comma",
        "planted",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    for token in [
        &valid,
        &expired,
        &tampered,
        &unknown_kid,
        &classical,
        &made_up,
    ] {
        planted.push(token.clone());
        planted.push(format!("Bearer {token}"));
        planted.extend(token.split('.').map(str::to_owned));
    }
    // The key: its JWK, every member value, its kid and its bytes.
    planted.push(jwk_json.clone());
    for (_, value) in jwk.as_object().expect("JWK") {
        if let Some(text) = value.as_str() {
            if text.len() > 8 {
                planted.push(text.to_owned());
                planted.push(text[..40.min(text.len())].to_owned());
            }
        }
    }
    planted.push(signing.verifying_key().kid().to_owned());
    planted.push(b64(&signing.verifying_key().to_bytes())[..48].to_owned());
    // Every error message the layer reported.
    let messages: Vec<String> = rejections.all().iter().map(ToString::to_string).collect();
    assert!(messages.len() >= 8, "{messages:?}");
    planted.extend(messages);
    planted
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn no_token_claim_key_url_or_message_reaches_the_recorder_or_the_subscriber() {
    let _serial = start().await;
    let planted = run_scenarios().await;
    let everything = recorded().everything();
    assert!(everything.contains("latticegate.verifications"));
    assert!(everything.contains("latticegate.jwks.fetch"));
    // Words of the attribute vocabulary that a planted message may contain
    // too ("the", "expired" …) are not searched: only planted values and
    // the messages' long words.
    let vocabulary: HashSet<String> = recorded()
        .measurements
        .iter()
        .flat_map(|m| m.labels.iter().map(|(_, v)| v.clone()))
        .collect();
    let mut found = Vec::new();
    for value in &planted {
        if value.is_empty() || vocabulary.contains(value) {
            continue;
        }
        if everything.contains(value.as_str()) {
            found.push(value.clone());
        }
    }
    assert!(
        found.is_empty(),
        "planted values were recorded: {found:?}\n{everything}"
    );
    assert!(
        recorded().events.is_empty(),
        "no tracing events are emitted"
    );
}

#[tokio::test]
async fn the_instruments_spans_and_attributes_are_exactly_the_documented_ones() {
    let _serial = start().await;
    let _ = run_scenarios().await;
    let signals = signals();
    let recorded = recorded();

    // The constants of the module are the documented closed sets.
    let consts: [(&str, Vec<String>); 6] = [
        (
            "latticegate.verification.outcome",
            telemetry::OUTCOMES.map(String::from).to_vec(),
        ),
        (
            "latticegate.algorithm.name",
            telemetry::ALGORITHM_NAMES.map(String::from).to_vec(),
        ),
        (
            "latticegate.algorithm.class",
            telemetry::ALGORITHM_CLASSES.map(String::from).to_vec(),
        ),
        (
            "error.type",
            telemetry::ERROR_TYPES.map(String::from).to_vec(),
        ),
        (
            "latticegate.jwks.fetch.outcome",
            telemetry::FETCH_OUTCOMES.map(String::from).to_vec(),
        ),
        (
            "latticegate.jwks.fetch.reason",
            telemetry::FETCH_REASONS.map(String::from).to_vec(),
        ),
    ];
    for (attribute, values) in &consts {
        assert_eq!(&values_of(&signals, attribute), values, "{attribute}");
    }
    let keys: BTreeSet<String> = signals["attributes"]
        .as_object()
        .expect("attributes")
        .keys()
        .cloned()
        .collect();
    assert_eq!(
        keys,
        [
            telemetry::OUTCOME,
            telemetry::ALGORITHM_NAME,
            telemetry::ALGORITHM_CLASS,
            telemetry::ERROR_TYPE,
            telemetry::FETCH_OUTCOME,
            telemetry::FETCH_REASON,
        ]
        .map(String::from)
        .into_iter()
        .collect()
    );

    // Instruments: names, kinds, units and descriptions, as described.
    let metrics = signals["metrics"].as_array().expect("metrics");
    let described: BTreeMap<String, (&'static str, Option<Unit>, String)> = recorded
        .descriptions
        .iter()
        .map(|d| (d.name.clone(), (d.kind, d.unit, d.text.clone())))
        .collect();
    assert_eq!(described.len(), metrics.len(), "{described:?}");
    for metric in metrics {
        let name = metric["name"].as_str().expect("name");
        let (kind, unit, text) = described.get(name).unwrap_or_else(|| panic!("{name}"));
        assert_eq!(
            *kind,
            metric["instrument"].as_str().expect("kind"),
            "{name}"
        );
        assert_eq!(
            unit.map(|u| u.as_str()),
            metric["rustUnit"].as_str(),
            "{name}"
        );
        assert_eq!(
            text,
            metric["description"].as_str().expect("description"),
            "{name}"
        );
    }
    assert_eq!(
        [
            telemetry::VERIFICATIONS,
            telemetry::VERIFICATION_DURATION,
            telemetry::JWKS_FETCHES
        ]
        .map(String::from)
        .to_vec(),
        metrics
            .iter()
            .map(|m| m["name"].as_str().expect("name").to_owned())
            .collect::<Vec<_>>()
    );

    // Every measurement: a documented instrument, exactly its attribute
    // keys, every value from the closed set.
    let names: BTreeSet<&str> = recorded
        .measurements
        .iter()
        .map(|m| m.name.as_str())
        .collect();
    assert_eq!(
        names,
        metrics
            .iter()
            .map(|m| m["name"].as_str().expect("name"))
            .collect(),
        "every instrument was recorded, and nothing else"
    );
    for measurement in &recorded.measurements {
        let metric = metrics
            .iter()
            .find(|m| m["name"] == measurement.name.as_str())
            .expect("documented");
        assert_eq!(
            measurement.kind,
            metric["instrument"].as_str().expect("kind")
        );
        check_attributes(
            &signals,
            &metric["attributes"],
            metric.get("errorTypes"),
            &measurement.labels,
            &measurement.name,
        );
    }
    let sets = |name: &str| {
        recorded
            .named(name)
            .iter()
            .map(|m| m.labels.clone())
            .collect::<BTreeSet<_>>()
    };
    for metric in metrics {
        let name = metric["name"].as_str().expect("name");
        let bound = metric["maxAttributeSets"].as_u64().expect("bound");
        assert!(sets(name).len() as u64 <= bound);
    }
    // The scenarios cover every fetch outcome and reason.
    let fetches = sets(telemetry::JWKS_FETCHES);
    for (outcome, reason) in [
        ("fetched", "load"),
        ("failed", "unknown_kid"),
        ("refused", "load"),
        ("fetched", "refresh"),
    ] {
        assert!(
            fetches.iter().any(|labels| labels
                .contains(&(telemetry::FETCH_OUTCOME.into(), outcome.into()))
                && labels.contains(&(telemetry::FETCH_REASON.into(), reason.into()))),
            "{outcome}/{reason}: {fetches:?}"
        );
    }

    // Spans: the documented names, exactly their fields, an error status
    // unless accepted or fetched, and every span closed.
    let spans = signals["spans"].as_array().expect("spans");
    let span_names: BTreeSet<&str> = recorded.spans.values().map(|s| s.name.as_str()).collect();
    assert_eq!(
        span_names,
        spans
            .iter()
            .map(|s| s["name"].as_str().expect("name"))
            .collect()
    );
    assert_eq!(
        [telemetry::VERIFY_SPAN, telemetry::JWKS_FETCH_SPAN]
            .map(String::from)
            .to_vec(),
        spans
            .iter()
            .map(|s| s["name"].as_str().expect("name").to_owned())
            .collect::<Vec<_>>()
    );
    for span in recorded.spans.values() {
        let documented = spans
            .iter()
            .find(|s| s["name"] == span.name.as_str())
            .expect("documented");
        assert!(span.closed, "{span:?}");
        assert_eq!(span.target, "latticegate_tower::telemetry");
        let mut attributes = Vec::new();
        let mut kind = None;
        let mut status = None;
        for (field, value) in &span.fields {
            match field.as_str() {
                "otel.kind" => kind = Some(value.clone()),
                "otel.status_code" => status = Some(value.clone()),
                _ => attributes.push((field.clone(), value.clone())),
            }
        }
        assert_eq!(kind.as_deref(), documented["kind"].as_str(), "{span:?}");
        let succeeded = attributes.iter().any(|(k, v)| {
            (k == telemetry::OUTCOME && v == "accepted")
                || (k == telemetry::FETCH_OUTCOME && v == "fetched")
        });
        assert_eq!(
            status.as_deref(),
            (!succeeded).then_some("error"),
            "{span:?}"
        );
        check_attributes(
            &signals,
            &documented["attributes"],
            documented.get("errorTypes"),
            &attributes,
            &span.name,
        );
    }
    let verify_spans = recorded.spans_named(telemetry::VERIFY_SPAN).len();
    assert_eq!(verify_spans, recorded.named(telemetry::VERIFICATIONS).len());
}

/// The labels of one measurement or span: exactly the documented keys
/// (`error.type` only unless the outcome is accepted or fetched), every
/// value from the attribute's closed set, the class that of the name.
fn check_attributes(
    signals: &Value,
    documented: &Value,
    error_types: Option<&Value>,
    labels: &[(String, String)],
    what: &str,
) {
    let documented = documented.as_object().expect("attributes");
    let succeeded = labels
        .iter()
        .any(|(_, v)| v == "accepted" || v == "fetched");
    let mut expected: Vec<&str> = documented
        .iter()
        .filter(|(_, rule)| *rule == "always" || !succeeded)
        .map(|(key, _)| key.as_str())
        .collect();
    expected.sort_unstable();
    let mut keys: Vec<&str> = labels.iter().map(|(k, _)| k.as_str()).collect();
    keys.sort_unstable();
    assert_eq!(keys, expected, "{what}: {labels:?}");
    for (key, value) in labels {
        let allowed = match (key.as_str(), error_types) {
            ("error.type", Some(subset)) => strings(subset),
            _ => values_of(signals, key),
        };
        assert!(allowed.contains(value), "{what}: {key} = {value:?}");
        assert!(value.len() <= 32 && value.is_ascii(), "{value:?}");
    }
    let name = labels.iter().find(|(k, _)| k == telemetry::ALGORITHM_NAME);
    let class = labels.iter().find(|(k, _)| k == telemetry::ALGORITHM_CLASS);
    if let (Some((_, name)), Some((_, class))) = (name, class) {
        let expected = match name.as_str() {
            n if n.starts_with("ML-DSA-") => "post-quantum",
            n if n.starts_with("HS") => "symmetric",
            "none" => "none",
            "other" => "unknown",
            _ => "classical",
        };
        assert_eq!(class, expected, "{what}");
    }
}

/// A small seeded generator, so that a failure can be replayed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % (n as u64)).expect("small")
    }
}

/// Ten thousand made-up `alg` values: random printable text, control
/// characters, Unicode, long strings, near misses of real names, names of
/// object properties, and values that are not strings.
fn made_up_algorithms() -> Vec<Value> {
    let mut rng = Rng(0x5eed_1a77_1ce9_a7e5);
    let near = [
        "ml-dsa-65",
        "ML-DSA-65 ",
        " ML-DSA-65",
        "ML-DSA-650",
        "ML-DSA-6",
        "ML\u{2010}DSA\u{2010}65",
        "ＭＬ-DSA-65",
        "ML-DSA-65\u{0}",
        "rs256",
        "ES256\n",
        "NONE",
        "None",
        "nOnE",
        "__proto__",
        "constructor",
        "toString",
        "hasOwnProperty",
        "other",
        "Other",
        "OTHER",
        "_OTHER",
        "",
    ];
    let unicode = [
        "é",
        "日本",
        "😀",
        "\u{202e}",
        "\u{0301}",
        "\u{feff}",
        "\u{10ffff}",
        "𝔄",
    ];
    let mut values = Vec::with_capacity(10_000);
    for i in 0..10_000 {
        let value = match i % 7 {
            0 => json!(near[rng.below(near.len())]),
            1 => {
                let len = 1 + rng.below(24);
                json!(
                    (0..len)
                        .map(|_| char::from(u8::try_from(0x21 + rng.below(94)).expect("ASCII")))
                        .collect::<String>()
                )
            }
            2 => {
                let len = 1 + rng.below(16);
                json!(
                    (0..len)
                        .map(|_| char::from(u8::try_from(rng.below(32)).expect("control")))
                        .collect::<String>()
                )
            }
            3 => {
                let len = 1 + rng.below(8);
                json!(
                    (0..len)
                        .map(|_| unicode[rng.below(unicode.len())])
                        .collect::<String>()
                )
            }
            4 => {
                // Long: past the header limit, some past the token limit.
                let len = 256 + rng.below(20_000);
                json!("A".repeat(len))
            }
            5 => match rng.below(6) {
                0 => json!(rng.next()),
                1 => json!(null),
                2 => json!(true),
                3 => json!(["ML-DSA-65"]),
                4 => json!({ "name": "ML-DSA-65" }),
                _ => json!(1.5),
            },
            _ => json!(format!("made-up-{}-{}", i, rng.next())),
        };
        values.push(value);
    }
    values
}

#[tokio::test]
async fn ten_thousand_made_up_algorithms_cannot_create_an_attribute_set() {
    let _serial = start().await;
    let signing = common::issuer_key();
    let layer = AuthLayer::builder()
        .issuer(ISSUER)
        .audience(AUDIENCE)
        .key(signing.verifying_key())
        .build()
        .expect("layer");
    let claims = serde_json::to_string(&common::claims()).expect("claims");
    let made_up = made_up_algorithms();
    assert_eq!(made_up.len(), 10_000);
    let distinct: HashSet<String> = made_up.iter().map(Value::to_string).collect();
    assert!(distinct.len() > 5_000, "{}", distinct.len());
    for alg in &made_up {
        let header = json!({ "alg": alg, "typ": "at+jwt" }).to_string();
        let token = format!(
            "{}.{}.{}",
            b64(header.as_bytes()),
            b64(claims.as_bytes()),
            b64(&[7u8; 64])
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).expect("visible ASCII"),
        );
        assert!(layer.authenticate(&headers).await.is_err());
    }
    let recorded = recorded();
    let counted = recorded.named(telemetry::VERIFICATIONS);
    assert_eq!(counted.len(), 10_000);
    let sets: BTreeSet<&Vec<(String, String)>> = counted.iter().map(|m| &m.labels).collect();
    let bound = signals()["metrics"][0]["maxAttributeSets"]
        .as_u64()
        .expect("bound");
    assert!((sets.len() as u64) <= bound);
    // Stronger: every made-up value is `other`, so at most the two codes a
    // made-up alg can meet (not allowed, too large) make distinct sets.
    let names: BTreeSet<&str> = counted
        .iter()
        .flat_map(|m| m.labels.iter())
        .filter(|(k, _)| k == telemetry::ALGORITHM_NAME)
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(names, BTreeSet::from(["other"]), "{sets:?}");
    assert!(sets.len() <= 3, "{sets:?}");
    for span in recorded.spans.values() {
        for (_, value) in &span.fields {
            assert!(value.len() <= 32 && value.is_ascii(), "{value:?}");
        }
    }
}

#[tokio::test]
async fn a_recorder_and_a_subscriber_that_panic_change_no_answer() {
    let _serial = start().await;
    let signing = common::issuer_key();
    let build = || {
        AuthLayer::builder()
            .issuer(ISSUER)
            .audience(AUDIENCE)
            .key(signing.verifying_key())
            .build()
            .expect("layer")
    };
    let calls = Calls::default();
    let valid = common::valid_token();
    let cases = |layer: AuthLayer| {
        let calls = calls.clone();
        let valid = valid.clone();
        async move {
            let mut statuses = Vec::new();
            for request in [
                bearer(&valid),
                bearer("not-a-token"),
                request(None),
                request(Some("Bearer a,b")),
            ] {
                statuses.push(send(&layer, &calls, request).await.status());
            }
            statuses
        }
    };
    let quiet = cases(build()).await;
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    PANIC.store(true, Ordering::SeqCst);
    let layer = build();
    let failing = cases(layer).await;
    PANIC.store(false, Ordering::SeqCst);
    std::panic::set_hook(hook);
    assert_eq!(quiet, failing);
    assert_eq!(
        quiet,
        [
            StatusCode::OK,
            StatusCode::UNAUTHORIZED,
            StatusCode::UNAUTHORIZED,
            StatusCode::BAD_REQUEST
        ]
    );
    assert_eq!(calls.count(), 2);
}

#[cfg(feature = "exchange")]
#[tokio::test]
async fn the_migration_verifier_counts_classical_tokens_as_accepted_and_classical() {
    use latticegate_tower::jose::{Issuer, MigrationPhase, Verifier, classical, profile};

    let _serial = start().await;
    // RFC 7515, Appendix A.3: an ES256 JWS of issuer "joe" (expiring at
    // 1300819380), and its public key.
    const ES256_JWS: &str = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";
    const ES256_JWK: &str = r#"{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"#;
    let clock = FixedClock(1_300_819_000);
    let pq = key(Algorithm::MlDsa65, 7);
    let verifier = Verifier::builder()
        .allow(profile::PQ_WEB)
        .allow(&[Algorithm::Es256])
        .phase(MigrationPhase::AcceptClassicalAndPostQuantum)
        .issuer(
            Issuer::new("joe")
                .key(pq.verifying_key())
                .classical_key(classical::from_jwk_as(ES256_JWK, Algorithm::Es256).expect("key")),
        )
        .any_audience()
        .clock(clock)
        .build()
        .expect("migration verifier");
    let pq_token = pq
        .sign_jwt(&Claims::new_at("joe", "u", "api", &clock))
        .expect("sign");
    telemetry::verify::<Claims>(&verifier, ES256_JWS).expect("classical accepted");
    telemetry::verify::<Claims>(&verifier, &pq_token).expect("post-quantum accepted");
    assert!(telemetry::verify::<Claims>(&verifier, "x.y.z").is_err());
    let recorded = recorded();
    let counted: Vec<Vec<(String, String)>> = recorded
        .named(telemetry::VERIFICATIONS)
        .iter()
        .map(|m| m.labels.clone())
        .collect();
    let label = |k: &str, v: &str| (k.to_owned(), v.to_owned());
    assert_eq!(
        counted,
        vec![
            vec![
                label(telemetry::OUTCOME, "accepted"),
                label(telemetry::ALGORITHM_NAME, "ES256"),
                label(telemetry::ALGORITHM_CLASS, "classical"),
            ],
            vec![
                label(telemetry::OUTCOME, "accepted"),
                label(telemetry::ALGORITHM_NAME, "ML-DSA-65"),
                label(telemetry::ALGORITHM_CLASS, "post-quantum"),
            ],
            vec![
                label(telemetry::OUTCOME, "refused"),
                label(telemetry::ALGORITHM_NAME, "other"),
                label(telemetry::ALGORITHM_CLASS, "unknown"),
                label(telemetry::ERROR_TYPE, "ERR_JWT_MALFORMED"),
            ],
        ]
    );
    assert_eq!(verifier.metrics().classical, 1);
}

#[tokio::test]
async fn units_and_descriptions_can_be_given_again_to_a_recorder_installed_late() {
    let _serial = start().await;
    telemetry::describe();
    let names: Vec<String> = recorded()
        .descriptions
        .iter()
        .map(|d| d.name.clone())
        .collect();
    assert_eq!(
        names,
        [
            telemetry::VERIFICATIONS,
            telemetry::VERIFICATION_DURATION,
            telemetry::JWKS_FETCHES
        ]
    );
}
