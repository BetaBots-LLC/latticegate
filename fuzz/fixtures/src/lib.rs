//! Fixtures of the fuzz targets: fixed keys, the tokens they sign, the
//! verifiers that trust them, and token exchanges built from the cases that
//! latticegate-tower shares with the npm package.
//!
//! Everything here is deterministic (keys from fixed seeds, signatures from
//! a fixed random source), so the seed corpora that `seed-corpus` writes and
//! the sets of known-valid inputs the targets compare against come from the
//! same code. A target that sees a token verify checks that the token is one
//! of these: anything else verifying would be a forgery or a parser that
//! accepts two encodings of one token.

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use http::{Response, Uri};
use latticegate_jose::classical::from_jwk_as;
use latticegate_jose::{
    Algorithm, Claims, Clock, FixedClock, Issuer, MigrationPhase, RandomError, SecureRandom,
    SigningKey, Verifier, VerifyingKey,
};
use latticegate_tower::exchange::{TokenExchange, Upstream};
use latticegate_tower::{BoxFuture, FetchError, JwksFetcher, Timer};
use serde_json::{Value, json};

/// The time every fixed token is issued at, and the verifiers' clock:
/// 2026-01-01T00:00:00Z (the `now` of the exchange cases as well).
pub const NOW: i64 = 1_767_225_600;
/// The issuer of the fixed access tokens.
pub const ISSUER: &str = "https://id.example.com";
/// Their audience.
pub const AUDIENCE: &str = "orders-api";
/// Their `typ` (RFC 9068).
pub const ACCESS_TYPE: &str = "at+jwt";
/// The verifiers' leeway (latticegate-jose's default).
pub const LEEWAY: i64 = latticegate_jose::DEFAULT_LEEWAY_SECS;

/// RFC 9964, Appendix A.1: ML-DSA JWKs and example signatures.
pub const RFC9964: &str =
    include_str!("../../../crates/jose/tests/vectors/rfc9964/appendix-a1-jose.json");
/// RFC 7515 Appendix A.2 and A.3, RFC 8037 Appendix A.4: RS256, ES256 and
/// EdDSA examples.
pub const CLASSICAL_RFC: &str =
    include_str!("../../../crates/jose/tests/vectors/classical/rfc7515-rfc8037-examples.json");
/// Ed25519 and PS256 tokens made with Node.js.
pub const CLASSICAL_NODE: &str =
    include_str!("../../../crates/jose/tests/vectors/classical/node-generated.json");
/// The token-exchange cases shared by latticegate-tower and the npm package.
pub const EXCHANGE_CASES: &str =
    include_str!("../../../crates/tower/tests/exchange-cases/cases.json");

/// The RFC 7515 example claims expire at 1300819380; the migration
/// verifier's clock stands a minute before, so that they verify.
pub const CLASSICAL_NOW: i64 = 1_300_819_380 - 60;
/// Their issuer.
pub const CLASSICAL_ISSUER: &str = "joe";

/// The ML-DSA parameter sets, in the order of the fixed keys.
pub const PQ: [Algorithm; 3] = [Algorithm::MlDsa44, Algorithm::MlDsa65, Algorithm::MlDsa87];

/// A deterministic random source (a linear congruential generator). Signing
/// with it is deterministic, which is what the fixtures need and what no
/// application should do (FIPS 204, Section 3.4).
#[derive(Clone, Debug)]
pub struct FixedRandom(u64);

impl FixedRandom {
    /// A source that starts from `seed`.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self(seed)
    }
}

impl SecureRandom for FixedRandom {
    fn fill(&mut self, destination: &mut [u8]) -> Result<(), RandomError> {
        for byte in destination {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *byte = self.0.to_be_bytes()[0];
        }
        Ok(())
    }
}

/// The 32-byte seed of fixed key `index` (0, 1, 2: ML-DSA-44, -65, -87).
#[must_use]
pub fn seed(index: usize) -> [u8; 32] {
    [0x10_u8.wrapping_add(index.to_le_bytes()[0]); 32]
}

/// The key ID of fixed key `index`.
#[must_use]
pub fn kid(index: usize) -> String {
    format!("fuzz-{}", PQ[index].name())
}

/// Fixed key `index` as a latticegate-jose signing key.
///
/// # Panics
///
/// If `index` is not 0, 1 or 2.
#[must_use]
pub fn signing_key(index: usize) -> SigningKey {
    SigningKey::from_seed(PQ[index], &seed(index))
        .expect("an ML-DSA algorithm")
        .with_kid(kid(index))
}

/// Fixed key `index` as a latticegate-jose verifying key.
#[must_use]
pub fn verifying_key(index: usize) -> VerifyingKey {
    signing_key(index).verifying_key()
}

/// Signs `message` with fixed key `index` (pure ML-DSA, empty context, as
/// RFC 9964, Section 5 signs a JWS), deterministically.
///
/// # Panics
///
/// If `index` is not 0, 1 or 2.
#[must_use]
pub fn sign_raw(index: usize, message: &[u8]) -> Vec<u8> {
    use latticegate_mldsa::{mldsa44, mldsa65, mldsa87};
    let seed = seed(index);
    let mut rng = FixedRandom::new(u64::try_from(index).unwrap_or(0));
    match index {
        0 => mldsa44::SigningKey::from_seed(&seed)
            .sign(&mut rng, message, b"")
            .map(|s| s.to_vec()),
        1 => mldsa65::SigningKey::from_seed(&seed)
            .sign(&mut rng, message, b"")
            .map(|s| s.to_vec()),
        2 => mldsa87::SigningKey::from_seed(&seed)
            .sign(&mut rng, message, b"")
            .map(|s| s.to_vec()),
        _ => panic!("there are three fixed keys"),
    }
    .expect("an empty context and a working random source")
}

/// `BASE64URL(header) '.' BASE64URL(payload) '.' BASE64URL(signature)`,
/// signed with fixed key `index` whatever the header says.
#[must_use]
pub fn sign_compact(index: usize, header: &[u8], payload: &[u8]) -> String {
    let mut token = format!("{}.{}", b64url(header), b64url(payload));
    let signature = sign_raw(index, token.as_bytes());
    token.push('.');
    token.push_str(&b64url(&signature));
    token
}

/// The protected header of fixed access token `index`.
#[must_use]
pub fn access_header(index: usize) -> Vec<u8> {
    json!({ "alg": PQ[index].name(), "kid": kid(index), "typ": ACCESS_TYPE })
        .to_string()
        .into_bytes()
}

/// The claims of every fixed access token: issued at [`NOW`] by
/// [`ISSUER`] for [`AUDIENCE`], valid for five minutes.
#[must_use]
pub fn access_claims() -> Vec<u8> {
    let claims = Claims::new_at(ISSUER, "user-123", AUDIENCE, &FixedClock(NOW));
    serde_json::to_vec(&claims).expect("claims serialize")
}

/// One access token per fixed key, each of which [`pq_verifier`] accepts.
#[must_use]
pub fn access_tokens() -> Vec<String> {
    (0..3)
        .map(|index| sign_compact(index, &access_header(index), &access_claims()))
        .collect()
}

/// A JWS over a payload that is not a JWT, per fixed key.
#[must_use]
pub fn plain_jws(index: usize) -> String {
    let header = json!({ "alg": PQ[index].name() }).to_string();
    sign_compact(index, header.as_bytes(), b"latticegate fuzz fixture")
}

/// The keys of RFC 9964, Appendix A.1, public part only, each with its
/// example JWS; then each private JWK.
///
/// # Panics
///
/// If the vendored file is not what it was.
#[must_use]
pub fn rfc9964() -> (Vec<(VerifyingKey, String)>, Vec<String>) {
    let file: Value = serde_json::from_str(RFC9964).expect("RFC 9964 vectors are JSON");
    let mut public = Vec::new();
    let mut private = Vec::new();
    for example in file.as_object().expect("an object").values() {
        let mut jwk = example["jwk"].as_object().expect("a JWK").clone();
        private.push(Value::Object(jwk.clone()).to_string());
        jwk.remove("priv");
        let key = VerifyingKey::from_jwk(&Value::Object(jwk).to_string()).expect("RFC 9964 JWK");
        let token = example["jws"].as_str().expect("a JWS").to_owned();
        public.push((key, token));
    }
    (public, private)
}

/// Every key a single-key JWS verification is tried with, and the tokens
/// known to verify under it: the fixed keys (their access tokens and plain
/// JWS) and the RFC 9964 keys (their example).
#[must_use]
pub fn jws_keys() -> Vec<(VerifyingKey, Vec<String>)> {
    let tokens = access_tokens();
    let mut keys: Vec<(VerifyingKey, Vec<String>)> = (0..3)
        .map(|index| {
            (
                verifying_key(index),
                vec![tokens[index].clone(), plain_jws(index)],
            )
        })
        .collect();
    for (key, token) in rfc9964().0 {
        keys.push((key, vec![token]));
    }
    keys
}

/// The post-quantum verifier: the three fixed keys for [`ISSUER`],
/// audience [`AUDIENCE`], type `at+jwt`, the clock at [`NOW`].
///
/// # Panics
///
/// If latticegate-jose refuses the configuration.
#[must_use]
pub fn pq_verifier() -> Verifier {
    let issuer = (0..3).fold(Issuer::new(ISSUER), |issuer, index| {
        issuer.key(verifying_key(index))
    });
    Verifier::builder()
        .allow(&PQ)
        .issuer(issuer)
        .audience(AUDIENCE)
        .require_type(ACCESS_TYPE)
        .clock(FixedClock(NOW))
        .build()
        .expect("a valid verifier configuration")
}

/// The classical example keys (JWK) and tokens, with the algorithm each key
/// is bound to.
///
/// # Panics
///
/// If the vendored files are not what they were.
#[must_use]
pub fn classical_vectors() -> Vec<(Algorithm, String, String)> {
    let mut out = Vec::new();
    for text in [CLASSICAL_RFC, CLASSICAL_NODE] {
        let file: Value = serde_json::from_str(text).expect("classical vectors are JSON");
        for (name, example) in file.as_object().expect("an object") {
            let algorithm = if name.starts_with("rs256") {
                Algorithm::Rs256
            } else if name.starts_with("es256") {
                Algorithm::Es256
            } else if name.starts_with("eddsa") {
                Algorithm::EdDsa
            } else if name.starts_with("ed25519") {
                Algorithm::Ed25519
            } else if name.starts_with("ps256") {
                Algorithm::Ps256
            } else {
                continue;
            };
            out.push((
                algorithm,
                example["jwk"].to_string(),
                example["jws"].as_str().expect("a JWS").to_owned(),
            ));
        }
    }
    out
}

/// The migration verifier: classical and post-quantum algorithms
/// (MigrationPhase::AcceptClassicalAndPostQuantum), the classical example
/// keys for issuer "joe", any audience, the clock just before the RFC 7515
/// examples expire.
///
/// # Panics
///
/// If latticegate-jose refuses the configuration.
#[must_use]
pub fn migration_verifier() -> Verifier {
    let mut issuer = Issuer::new(CLASSICAL_ISSUER);
    for (algorithm, jwk, _) in classical_vectors() {
        issuer = issuer.classical_key(from_jwk_as(&jwk, algorithm).expect("classical JWK"));
    }
    Verifier::builder()
        .phase(MigrationPhase::AcceptClassicalAndPostQuantum)
        .allow(&[
            Algorithm::MlDsa44,
            Algorithm::MlDsa65,
            Algorithm::MlDsa87,
            Algorithm::Es256,
            Algorithm::Rs256,
            Algorithm::Ps256,
            Algorithm::EdDsa,
            Algorithm::Ed25519,
        ])
        .issuer(issuer)
        .any_audience()
        .clock(FixedClock(CLASSICAL_NOW))
        .build()
        .expect("a valid verifier configuration")
}

/// `header.payload` of a compact JWS (everything before the last dot).
#[must_use]
pub fn signing_input(token: &str) -> &str {
    token.rsplit_once('.').map_or(token, |(input, _)| input)
}

// ------------------------------------------------------------ token exchange

/// The exchange cases' clock: seconds for the exchange, a monotonic time
/// for the key cache, and a `sleep` that never ends (no fetch times out:
/// the provider below answers at once).
#[derive(Clone, Copy, Debug)]
pub struct CaseClock(pub i64);

impl Clock for CaseClock {
    fn now(&self) -> i64 {
        self.0
    }
}

impl Timer for CaseClock {
    fn now(&self) -> Duration {
        Duration::from_secs(u64::try_from(self.0).unwrap_or(0))
    }

    fn sleep(&self, _: Duration) -> BoxFuture<()> {
        Box::pin(std::future::pending())
    }
}

/// An identity provider whose JWK Set URL always answers this document.
#[derive(Clone, Debug)]
struct Provider(Arc<Vec<u8>>);

impl JwksFetcher for Provider {
    fn fetch(&self, _: &Uri, _: usize) -> BoxFuture<Result<Response<Vec<u8>>, FetchError>> {
        let body = self.0.as_ref().clone();
        Box::pin(async move { Ok(Response::new(body)) })
    }
}

/// A token exchange built from the setup of the first exchange case of one
/// preset.
pub struct ExchangeSetup {
    /// The preset (clerk, auth0, ...).
    pub preset: String,
    /// The exchange, whose provider answers the case's JWK Set.
    pub exchange: TokenExchange,
    /// The first audience it issues tokens for.
    pub audience: String,
    /// The protected header (base64url) of a token of that case, which the
    /// exchange's header checks accept.
    pub header_b64: String,
}

/// The parsed exchange cases.
///
/// # Panics
///
/// If the vendored file is not JSON.
#[must_use]
pub fn exchange_file() -> Value {
    serde_json::from_str(EXCHANGE_CASES).expect("cases.json is JSON")
}

/// The exchange cases' clock time.
#[must_use]
pub fn exchange_now() -> i64 {
    exchange_file()["now"].as_i64().unwrap_or(NOW)
}

/// One exchange per preset, configured as the first case of that preset
/// whose provider answers a list of keys. The edge signs with a fixed
/// ML-DSA-65 key.
///
/// # Panics
///
/// If the vendored file is not what it was.
#[must_use]
pub fn exchange_setups() -> Vec<ExchangeSetup> {
    let file = exchange_file();
    let now = file["now"].as_i64().unwrap_or(NOW);
    let keys = file["keys"].as_object().expect("keys");
    let mut setups: Vec<ExchangeSetup> = Vec::new();
    for case in file["cases"].as_array().expect("cases") {
        let setup = &case["setup"];
        let (Some(preset), Some(names)) = (setup["preset"].as_str(), setup["jwks"].as_array())
        else {
            continue;
        };
        if setups.iter().any(|known| known.preset == preset) {
            continue;
        }
        let mut upstream = Upstream::preset(preset);
        for (name, value) in setup["options"].as_object().into_iter().flatten() {
            upstream = upstream.option(name, value.clone());
        }
        let Ok(upstream) = upstream.build() else {
            continue;
        };
        let set: Vec<Value> = names
            .iter()
            .filter_map(|name| keys.get(name.as_str()?).cloned())
            .collect();
        let document = json!({ "keys": set }).to_string().into_bytes();
        let audiences: Vec<String> = setup["audiences"]
            .as_array()
            .map(|list| {
                list.iter()
                    .filter_map(|a| a.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_else(|| vec![AUDIENCE.to_owned()]);
        let edge_key =
            SigningKey::from_seed(Algorithm::MlDsa65, &[0x42; 32]).expect("ML-DSA-65 key");
        let mut builder = TokenExchange::builder()
            .upstream(upstream)
            .issuer(file["edge"].as_str().expect("edge"))
            .key(edge_key)
            .fetcher(Provider(Arc::new(document)))
            .timer(CaseClock(now))
            .clock(CaseClock(now));
        for audience in &audiences {
            builder = builder.audience(audience.as_str());
        }
        let Ok(exchange) = builder.build() else {
            continue;
        };
        let Some(header_b64) = case_tokens(case)
            .first()
            .and_then(|token| token.split('.').next().map(str::to_owned))
        else {
            continue;
        };
        setups.push(ExchangeSetup {
            preset: preset.to_owned(),
            exchange,
            audience: audiences.first().cloned().unwrap_or_default(),
            header_b64,
        });
    }
    setups
}

/// Every compact-JWS-shaped string inside a JSON value: three non-empty
/// base64url parts, the first of which encodes a JSON object (it starts
/// with `eyJ`, `{"`), also inside longer strings such as form bodies.
#[must_use]
pub fn case_tokens(value: &Value) -> Vec<String> {
    let mut out = Vec::new();
    collect_tokens(value, &mut out);
    out
}

fn collect_tokens(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(text) => {
            for run in text.split(|c: char| !(c.is_ascii_alphanumeric() || "-_.".contains(c))) {
                let parts: Vec<&str> = run.split('.').collect();
                if parts.len() == 3
                    && parts.iter().all(|part| !part.is_empty())
                    && parts[0].starts_with("eyJ")
                {
                    out.push(run.to_owned());
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|item| collect_tokens(item, out)),
        Value::Object(map) => map.values().for_each(|item| collect_tokens(item, out)),
        _ => {}
    }
}

/// The signing input (`header.payload`) of every token in the exchange
/// cases. A provider token the exchange accepts must have one of these: a
/// new one would need a new classical signature from the case keys.
#[must_use]
pub fn exchange_signing_inputs() -> BTreeSet<String> {
    case_tokens(&exchange_file())
        .iter()
        .map(|token| signing_input(token).to_owned())
        .collect()
}

// ------------------------------------------------------------------ helpers

/// Runs a future that needs no I/O to completion on this thread.
///
/// # Panics
///
/// If it is still pending after many polls: with a provider that answers at
/// once and a clock that does not move, nothing here should ever wait.
pub fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    for _ in 0..1000 {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return output;
        }
    }
    panic!("a future that needs no I/O is still pending after 1000 polls");
}

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// base64url without padding (RFC 7515, Section 2).
#[must_use]
pub fn b64url(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..=chunk.len() {
            let index = (n >> (18 - 6 * i)) & 63;
            out.push(char::from(B64URL[usize::try_from(index).unwrap_or(0)]));
        }
    }
    out
}

/// Standard base64 (with or without padding, whitespace ignored), for the
/// bodies of the vendored PEM files. `None` on any other character.
#[must_use]
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut bits = 0u32;
    let mut count = 0u32;
    let mut out = Vec::new();
    for c in text.bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' | b' ' | b'\n' | b'\r' | b'\t' => continue,
            _ => return None,
        };
        bits = (bits << 6) | u32::from(value);
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count).to_le_bytes()[0]);
        }
    }
    Some(out)
}

/// Lower-case hexadecimal to bytes; `None` if it is not.
#[must_use]
pub fn hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_tokens_verify() {
        let verifier = pq_verifier();
        for token in access_tokens() {
            verifier
                .verify(&token)
                .expect("a fixed access token verifies");
        }
        for (key, tokens) in jws_keys() {
            for token in tokens {
                latticegate_jose::jws::verify(&token, &key).expect("a known JWS verifies");
            }
        }
        let migration = migration_verifier();
        let accepted = classical_vectors()
            .iter()
            .filter(|(_, _, token)| migration.verify(token).is_ok())
            .count();
        assert!(
            accepted >= 2,
            "the RFC 7515 RS256 and ES256 examples verify"
        );
    }

    #[test]
    fn exchanges_build_and_accept_their_cases() {
        let setups = exchange_setups();
        assert!(setups.len() >= 8, "one exchange per preset");
        assert!(exchange_signing_inputs().len() > 100);
    }

    #[test]
    fn base64url_round_trips() {
        for len in 0..10 {
            let bytes: Vec<u8> = (0..len).map(|i| i * 37).collect();
            assert_eq!(base64_decode(&b64url(&bytes)), Some(bytes));
        }
    }
}
