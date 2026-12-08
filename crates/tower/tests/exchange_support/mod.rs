//! The Rust side of the token-exchange cases shared with the npm package
//! (`tests/exchange-cases/cases.json`): builds a `TokenExchange` from a
//! case's setup, with a fake provider and a manual clock, runs its steps and
//! reports outcomes in the shape the TypeScript driver
//! (`packages/latticegate/test/exchange-cases.ts`) reports them.

#![allow(dead_code, reason = "each test binary uses part of this module")]

use std::collections::HashSet;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, Uri};
use http_body_util::Full;
use latticegate_tower::exchange::{
    Actors, ExchangeOptions, TokenExchange, TokenExchangeBuilder, Upstream,
};
use latticegate_tower::jose::{Algorithm, Clock, FixedClock, Issuer, SigningKey, Verifier};
use latticegate_tower::{BoxFuture, FetchError, JwksFetcher, Timer};
use serde_json::{Map, Value, json};

/// The shared case file, as checked in: its provider tokens are stored in
/// parts (see [`resolve_case_file`]).
pub(crate) const CASES: &str = include_str!("../exchange-cases/cases.json");

/// The case file as checked in, placeholders and all.
pub(crate) fn raw_file() -> Value {
    serde_json::from_str(CASES).expect("cases.json is JSON")
}

/// The case file every test runs: [`raw_file`] with its tokens put back.
pub(crate) fn file() -> Value {
    resolve_case_file(raw_file())
}

/// Puts the provider tokens back. The file holds no compact JWS, because
/// secret scanners (GitHub's push protection, and those of anyone who
/// vendors the crate) read a token whose `iss` is a real identity
/// provider's as a leaked credential: each token is stored once, in the
/// table `tokens`, as its header and payload JSON texts and its signature
/// (a segment that is not canonical base64url as the hex of its
/// characters), and the strings that held it hold `{{jws:<index>}}`. This is
/// `resolveCaseFile` of `packages/latticegate/test/exchange-cases.ts`: the
/// table is removed and every placeholder replaced, byte for byte.
pub(crate) fn resolve_case_file(mut file: Value) -> Value {
    let tokens: Vec<String> = file
        .as_object_mut()
        .and_then(|members| members.remove("tokens"))
        .map(|table| {
            table
                .as_array()
                .expect("tokens is an array")
                .iter()
                .map(rebuild_token)
                .collect()
        })
        .unwrap_or_default();
    resolve(&mut file, &tokens);
    file
}

/// The compact JWS a stored token stands for.
pub(crate) fn rebuild_token(token: &Value) -> String {
    let segment = |name: &str| -> String {
        if let Some(text) = token.get(name).and_then(Value::as_str) {
            return b64url(text.as_bytes());
        }
        let hex = token
            .get(format!("{name}SegmentHex"))
            .and_then(Value::as_str)
            .expect("a stored token has the JSON text or the hex of each segment");
        (0..hex.len())
            .step_by(2)
            .map(|i| char::from(u8::from_str_radix(&hex[i..i + 2], 16).expect("hex")))
            .collect()
    };
    format!(
        "{}.{}.{}",
        segment("header"),
        segment("payload"),
        token["signature"].as_str().expect("signature")
    )
}

fn resolve(value: &mut Value, tokens: &[String]) {
    match value {
        Value::String(text) if text.contains("{{jws:") => *text = substitute(text, tokens),
        Value::Array(items) => items.iter_mut().for_each(|item| resolve(item, tokens)),
        Value::Object(members) => members.values_mut().for_each(|item| resolve(item, tokens)),
        _ => {}
    }
}

/// `text` with each `{{jws:<index>}}` replaced by that token.
fn substitute(text: &str, tokens: &[String]) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find("{{jws:") {
        let after = &rest[at + "{{jws:".len()..];
        let digits = after
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(after.len());
        out.push_str(&rest[..at]);
        if digits > 0 && after[digits..].starts_with("}}") {
            let index: usize = after[..digits].parse().expect("index");
            out.push_str(
                tokens
                    .get(index)
                    .unwrap_or_else(|| panic!("cases.json: no token {index} in the table")),
            );
            rest = &after[digits + 2..];
        } else {
            out.push_str("{{jws:");
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// Unpadded base64url.
pub(crate) fn b64url(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..=chunk.len() {
            out.push(char::from(TABLE[((n >> (18 - 6 * i)) & 0x3f) as usize]));
        }
    }
    out
}

/// Whether a segment looks like an encoded JSON object to a token scanner:
/// it begins with `eyJ`, or it is base64url (unused bits ignored) of UTF-8
/// text that parses as a JSON object, after a byte order mark if there is
/// one.
fn object_segment(segment: &str) -> bool {
    if segment.starts_with("eyJ") {
        return true;
    }
    if segment.is_empty() || segment.len() % 4 == 1 {
        return false;
    }
    try_unb64(segment)
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .and_then(|text| {
            serde_json::from_str::<Value>(text.strip_prefix('\u{feff}').unwrap_or(&text)).ok()
        })
        .is_some_and(|value| value.is_object())
}

/// The first compact JWS in `text`, as `findCompactJws` of the TypeScript
/// driver finds it: in a run of base64url characters and dots, three
/// consecutive segments whose second looks like an encoded JSON object and
/// whose first does too, or from one of its four-character boundaries on.
/// No string of the checked-in case file may contain one.
pub(crate) fn find_compact_jws(text: &str) -> Option<(usize, usize)> {
    let is_run = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.');
    let mut start = 0;
    while start < text.len() {
        let Some(begin) = text[start..].find(is_run).map(|i| start + i) else {
            break;
        };
        let end = text[begin..]
            .find(|c: char| !is_run(c))
            .map_or(text.len(), |i| begin + i);
        let segments: Vec<&str> = text[begin..end].split('.').collect();
        let mut offset = begin;
        for window in segments.windows(3) {
            let (first, second, third) = (window[0], window[1], window[2]);
            let first_looks = (0..first.len())
                .step_by(4)
                .any(|from| object_segment(&first[from..]));
            if first_looks && object_segment(second) {
                return Some((
                    offset,
                    offset + first.len() + second.len() + third.len() + 2,
                ));
            }
            offset += first.len() + 1;
        }
        start = end;
    }
    None
}

/// Every string of `value`, object member names included.
pub(crate) fn strings_of(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(text) => out.push(text.clone()),
        Value::Array(items) => items.iter().for_each(|item| strings_of(item, out)),
        Value::Object(members) => {
            for (name, item) in members {
                out.push(name.clone());
                strings_of(item, out);
            }
        }
        _ => {}
    }
}

/// A clock both the exchange (seconds) and the key cache (a monotonic
/// timer) read, moved by hand.
#[derive(Clone, Debug)]
pub(crate) struct ManualClock(Arc<AtomicI64>);

impl ManualClock {
    pub(crate) fn new(now: i64) -> Self {
        Self(Arc::new(AtomicI64::new(now)))
    }

    pub(crate) fn advance(&self, seconds: i64) {
        self.0.fetch_add(seconds, Ordering::SeqCst);
    }

    pub(crate) fn seconds(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

impl Clock for ManualClock {
    fn now(&self) -> i64 {
        self.seconds()
    }
}

impl Timer for ManualClock {
    fn now(&self) -> Duration {
        Duration::from_secs(u64::try_from(self.seconds()).unwrap_or(0))
    }

    fn sleep(&self, _: Duration) -> BoxFuture<()> {
        Box::pin(std::future::pending())
    }
}

/// A fake identity provider: answers its JWK Set URL as the case says,
/// counting fetches.
#[derive(Debug)]
pub(crate) struct Provider {
    keys: Map<String, Value>,
    answer: Mutex<Value>,
    pub(crate) fetches: AtomicUsize,
    pub(crate) urls: Mutex<Vec<String>>,
}

impl Provider {
    pub(crate) fn set(&self, answer: &Value) {
        *self.answer.lock().expect("lock") = answer.clone();
    }

    fn respond(&self) -> Response<Vec<u8>> {
        let answer = self.answer.lock().expect("lock").clone();
        let (status, body) = match &answer {
            Value::Array(names) => {
                let keys: Vec<Value> = names
                    .iter()
                    .map(|name| self.keys[name.as_str().expect("key name")].clone())
                    .collect();
                (200, json!({ "keys": keys }).to_string())
            }
            Value::Object(spec) if spec.contains_key("document") => {
                (200, spec["document"].to_string())
            }
            Value::Object(spec) if spec.contains_key("text") => {
                (200, spec["text"].as_str().expect("text").to_owned())
            }
            Value::Object(spec) => (
                u16::try_from(spec["status"].as_u64().expect("status")).expect("status"),
                spec.get("body")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            ),
            other => panic!("unknown provider answer {other}"),
        };
        let mut response = Response::new(body.into_bytes());
        *response.status_mut() = http::StatusCode::from_u16(status).expect("status");
        response
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Fake(pub(crate) Arc<Provider>);

impl JwksFetcher for Fake {
    fn fetch(&self, uri: &Uri, _: usize) -> BoxFuture<Result<Response<Vec<u8>>, FetchError>> {
        self.0.fetches.fetch_add(1, Ordering::SeqCst);
        self.0.urls.lock().expect("lock").push(uri.to_string());
        let response = self.0.respond();
        Box::pin(async move { Ok(response) })
    }
}

/// What the exchange's hooks saw.
#[derive(Debug, Default)]
pub(crate) struct Records {
    pub(crate) reported: Mutex<Vec<String>>,
    pub(crate) reported_messages: Mutex<Vec<String>>,
    pub(crate) events: Mutex<Vec<Value>>,
}

/// An exchange built from a case's setup, with its provider, clock and
/// records.
pub(crate) struct Built {
    pub(crate) exchange: TokenExchange,
    pub(crate) provider: Arc<Provider>,
    pub(crate) clock: ManualClock,
    pub(crate) records: Arc<Records>,
    pub(crate) edge: String,
}

pub(crate) fn upstream(
    preset: &str,
    options: &Value,
) -> Result<Upstream, latticegate_tower::ConfigError> {
    let mut builder = Upstream::preset(preset);
    for (name, value) in options.as_object().expect("options") {
        builder = builder.option(name, value.clone());
    }
    builder.build()
}

/// A builder from `setup`, without building, so that a test can change it.
pub(crate) fn builder(
    file: &Value,
    setup: &Value,
) -> (
    TokenExchangeBuilder,
    Arc<Provider>,
    ManualClock,
    Arc<Records>,
) {
    let now = file["now"].as_i64().expect("now");
    let clock = ManualClock::new(now);
    let provider = Arc::new(Provider {
        keys: file["keys"].as_object().expect("keys").clone(),
        answer: Mutex::new(setup["jwks"].clone()),
        fetches: AtomicUsize::new(0),
        urls: Mutex::new(Vec::new()),
    });
    let records = Arc::new(Records::default());
    let upstream = upstream(setup["preset"].as_str().expect("preset"), &setup["options"])
        .expect("the case's upstream builds");
    let mut builder = TokenExchange::builder()
        .upstream(upstream)
        .issuer(file["edge"].as_str().expect("edge"))
        .key(SigningKey::generate(Algorithm::MlDsa65).expect("key"))
        .fetcher(Fake(Arc::clone(&provider)))
        .timer(clock.clone())
        .clock(clock.clone());
    let audiences = setup
        .get("audiences")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_else(|| vec![json!("orders-api")]);
    for audience in audiences {
        builder = builder.audience(audience.as_str().expect("audience"));
    }
    if let Some(seconds) = setup.get("expiresIn").and_then(Value::as_i64) {
        builder = builder.expires_in(seconds);
    }
    if let Some(seconds) = setup.get("clockTolerance").and_then(Value::as_i64) {
        builder = builder.clock_tolerance(seconds);
    }
    if setup.get("actors").and_then(Value::as_str) == Some("refuse") {
        builder = builder.actors(Actors::Refuse);
    }
    builder = scopes(builder, setup.get("scopes"));
    if let Some(map) = setup.get("mapClaims") {
        let map = map.clone();
        builder =
            builder.map_claims(
                move |_claims| match (map.get("returns"), map.get("throws")) {
                    (Some(Value::Object(claims)), _) => Ok(claims.clone()),
                    (_, Some(Value::String(message))) => Err(message.clone()),
                    _ => panic!("a mapClaims a Rust function cannot return: {map}"),
                },
            );
    }
    if setup.get("onExchange").and_then(Value::as_str) == Some("refuseRepeats") {
        let records = Arc::clone(&records);
        let seen = Arc::new(Mutex::new(HashSet::new()));
        builder = builder.on_exchange(move |event| {
            records.events.lock().expect("lock").push(json!({
                "id": event.id,
                "issuer": event.issuer,
                "subject": event.subject,
                "actor": event.actor,
                "audience": event.audience,
                "expiresAt": event.expires_at,
            }));
            let fresh = seen.lock().expect("lock").insert(event.id.clone());
            async move {
                if fresh {
                    Ok(())
                } else {
                    Err("this token was exchanged before")
                }
            }
        });
    }
    let reported = Arc::clone(&records);
    builder = builder.on_error(move |error, _request| {
        reported
            .reported
            .lock()
            .expect("lock")
            .push(error.code().as_str().to_owned());
        reported
            .reported_messages
            .lock()
            .expect("lock")
            .push(error.message().to_owned());
    });
    (builder, provider, clock, records)
}

fn scopes(builder: TokenExchangeBuilder, scopes: Option<&Value>) -> TokenExchangeBuilder {
    let strings = |value: &Value| -> Vec<String> {
        value
            .as_array()
            .expect("a list")
            .iter()
            .map(|item| item.as_str().expect("a string").to_owned())
            .collect()
    };
    match scopes {
        None => builder,
        Some(list @ Value::Array(_)) => builder.scopes(strings(list)),
        Some(Value::Object(spec)) => {
            if let Some(returned) = spec.get("returns") {
                let returned = strings(returned);
                builder.scopes_with(move |_| Ok::<_, String>(returned.clone()))
            } else if let Some(Value::String(message)) = spec.get("throws") {
                let message = message.clone();
                builder.scopes_with(move |_| Err::<Vec<String>, _>(message.clone()))
            } else {
                let claim = spec["fromClaim"].as_str().expect("fromClaim").to_owned();
                builder.scopes_with(move |claims| {
                    Ok::<_, String>(match claims.get(&claim) {
                        Some(Value::String(text)) => text.split(' ').map(str::to_owned).collect(),
                        _ => Vec::new(),
                    })
                })
            }
        }
        Some(other) => panic!("unknown scopes {other}"),
    }
}

pub(crate) fn build(file: &Value, setup: &Value) -> Built {
    let (builder, provider, clock, records) = builder(file, setup);
    Built {
        exchange: builder.build().expect("the case's exchange builds"),
        provider,
        clock,
        records,
        edge: file["edge"].as_str().expect("edge").to_owned(),
    }
}

/// The payload of a minted token, after verifying it as a service would.
fn verified_claims(built: &Built, token: &str, audience: &str) -> Value {
    let verifier = Verifier::builder()
        .allow(&[Algorithm::MlDsa65])
        .issuer(Issuer::new(built.edge.clone()).key_set(built.exchange.jwk_set()))
        .audience(audience)
        .require_type("at+jwt")
        .clock(FixedClock(built.clock.seconds()))
        .build()
        .expect("verifier");
    verifier.verify(token).expect("the minted token verifies");
    let payload = token.split('.').nth(1).expect("payload");
    serde_json::from_slice(&unb64(payload)).expect("payload JSON")
}

pub(crate) fn unb64(text: &str) -> Vec<u8> {
    try_unb64(text).expect("base64url")
}

/// Base64url without padding, or `None` for anything else.
pub(crate) fn try_unb64(text: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = Vec::new();
    let (mut bits, mut value) = (0u32, 0u32);
    for byte in text.bytes() {
        let index = ALPHABET.iter().position(|&a| a == byte)?;
        value = ((value << 6) | u32::try_from(index).ok()?) & 0xffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((value >> bits) & 0xff).ok()?);
        }
    }
    Some(out)
}

/// Runs one step: a request step gives an outcome (as the TypeScript
/// driver's `Outcome`), the others change the setup's state.
pub(crate) async fn step(built: &Built, step: &Value) -> Option<Value> {
    if let Some(seconds) = step.get("advance").and_then(Value::as_i64) {
        built.clock.advance(seconds);
        return None;
    }
    if let Some(answer) = step.get("provider") {
        built.provider.set(answer);
        return None;
    }
    built.records.reported.lock().expect("lock").clear();
    built
        .records
        .reported_messages
        .lock()
        .expect("lock")
        .clear();
    let reported = |built: &Built| json!(built.records.reported.lock().expect("lock").clone());
    if let Some(request) = step.get("exchange") {
        let mut options = ExchangeOptions::new();
        if let Some(audience) = request.get("audience").and_then(Value::as_str) {
            options = options.audience(audience);
        }
        if let Some(scope) = request.get("scope").and_then(Value::as_str) {
            options = options.scope(scope);
        }
        let token = request["token"].as_str().expect("token");
        return Some(match built.exchange.exchange(token, &options).await {
            Ok(minted) => {
                let claims = verified_claims(built, &minted.access_token, &minted.audience);
                json!({
                    "ok": true,
                    "result": {
                        "subject": minted.subject,
                        "actor": minted.actor,
                        "scope": minted.scope,
                        "expiresIn": minted.expires_in,
                        "expiresAt": minted.expires_at,
                        "audience": minted.audience,
                        "upstream": {
                            "issuer": minted.upstream.issuer,
                            "algorithm": minted.upstream.algorithm.name(),
                        },
                    },
                    "claims": claims,
                    "reported": reported(built),
                    "reportedMessages": built.records.reported_messages.lock().expect("lock").clone(),
                })
            }
            Err(error) => {
                let failure = built.exchange.failure(&error);
                let mut outcome = json!({
                    "ok": false,
                    "code": error.code().as_str(),
                    "message": error.message(),
                    "status": failure.status().as_u16(),
                    "error": failure.error(),
                    "reported": reported(built),
                    "reportedMessages": built.records.reported_messages.lock().expect("lock").clone(),
                });
                if let Some(seconds) = failure.retry_after() {
                    outcome["retryAfter"] = json!(seconds);
                }
                outcome
            }
        });
    }
    let request = &step["http"];
    let method = request["method"].as_str().expect("method");
    let url = format!(
        "{}{}",
        built.edge,
        request
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or("/oauth/token")
    );
    let body: Vec<u8> = match (request.get("bodyHex"), request.get("body")) {
        (Some(Value::String(hex)), _) => (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
            .collect(),
        (_, Some(Value::String(text))) => text.clone().into_bytes(),
        _ => Vec::new(),
    };
    let mut http_request = Request::builder().method(method).uri(url);
    for pair in request["headers"].as_array().expect("headers") {
        http_request = http_request.header(
            pair[0].as_str().expect("name"),
            pair[1].as_str().expect("value"),
        );
    }
    let http_request = http_request
        .body(Full::new(Bytes::from(body)))
        .expect("request");
    let response = built.exchange.handle(http_request).await;
    let status = response.status().as_u16();
    let mut headers = Map::new();
    for (name, value) in response.headers() {
        headers.insert(name.to_string(), json!(value.to_str().expect("header")));
    }
    let text = response.into_body();
    let body: Value = if method == "HEAD" || text.is_empty() {
        json!({})
    } else {
        serde_json::from_str(&text).expect("JSON body")
    };
    let ok = status == 200;
    let mut outcome = json!({
        "ok": ok,
        "status": status,
        "headers": headers,
        "body": body,
        "reported": reported(built),
                    "reportedMessages": built.records.reported_messages.lock().expect("lock").clone(),
    });
    if !ok {
        let last = built.records.reported.lock().expect("lock").last().cloned();
        outcome["code"] = json!(last.unwrap_or_default());
        outcome["error"] = json!(body.get("error").and_then(Value::as_str).unwrap_or(""));
    }
    if let Some(seconds) = headers.get("retry-after").and_then(Value::as_str) {
        outcome["retryAfter"] = json!(seconds.parse::<u64>().expect("retry-after"));
    }
    if let Some(token) = body.get("access_token").and_then(Value::as_str) {
        let payload: Value =
            serde_json::from_slice(&unb64(token.split('.').nth(1).expect("payload")))
                .expect("payload");
        let audience = payload["aud"].as_str().expect("aud").to_owned();
        outcome["claims"] = verified_claims(built, token, &audience);
    }
    Some(outcome)
}

/// The parts of an outcome both languages must agree on: the TypeScript
/// driver's `comparable`.
pub(crate) fn comparable(outcome: &Value) -> Value {
    let mut claims = outcome.get("claims").cloned().unwrap_or(Value::Null);
    if let Value::Object(map) = &mut claims {
        map.remove("jti");
    }
    json!({
        "ok": outcome["ok"],
        "code": outcome.get("code").cloned().unwrap_or(Value::Null),
        "status": outcome.get("status").cloned().unwrap_or(Value::Null),
        "error": outcome.get("error").cloned().unwrap_or(Value::Null),
        "result": outcome.get("result").cloned().unwrap_or(Value::Null),
        "claims": claims,
    })
}

/// `expected` is a subset of `actual`, as vitest's `toMatchObject`: objects
/// recursively, arrays element by element with the same length.
pub(crate) fn matches(actual: &Value, expected: &Value) -> bool {
    match (actual, expected) {
        (Value::Object(actual), Value::Object(expected)) => expected
            .iter()
            .all(|(name, value)| actual.get(name).is_some_and(|found| matches(found, value))),
        (Value::Array(actual), Value::Array(expected)) => {
            actual.len() == expected.len()
                && actual.iter().zip(expected).all(|(a, e)| matches(a, e))
        }
        (Value::Number(a), Value::Number(e)) => a.to_string() == e.to_string(),
        _ => actual == expected,
    }
}
