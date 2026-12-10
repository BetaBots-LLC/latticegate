//! Tokens and JWKs across implementations: latticegate-jose's side of the
//! token interop of `scripts/interop.sh`, with the Go module
//! (`interop/go-tokens`) and the npm package (`interop/node/tokens.mjs`).
//!
//! Each implementation emits a case file (`latticegate-token-cases/v1`):
//! for each ML-DSA parameter set, N keys (their private and public AKP JWKs
//! and RFC 9964 thumbprints), a JWK Set of them, a valid access token per
//! key and mutations of it, each with the error code a verifier must give.
//! Each other implementation imports the keys, verifies the tokens with
//! the same configuration (all three algorithms, the issuer, the audience,
//! `typ` `at+jwt`, a fixed clock) and writes what agreed
//! (`latticegate-token-results/v1`). The formats are in `README.md`.

use latticegate_jose::jws::Header;
use latticegate_jose::{
    Algorithm, Error, FixedClock, Issuer, JwkSet, SigningKey, Verifier, VerifyingKey,
};
use serde_json::{Map, Value, json};
use sha3::Shake256;
use sha3::digest::{ExtendableOutput, Update, XofReader};

const CASES_FORMAT: &str = "latticegate-token-cases/v1";
const RESULTS_FORMAT: &str = "latticegate-token-results/v1";
const ISSUER: &str = "https://tokens.interop.example";
const AUDIENCE: &str = "interop-api";
/// 2026-01-01T00:00:00Z.
const NOW: i64 = 1_767_225_600;

/// The name of this implementation in the files.
pub const IMPLEMENTATION: &str = "rust (latticegate-jose)";

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |n, (i, byte)| {
            n | (u32::from(*byte) << (16 - 8 * u32::try_from(i).unwrap_or(0)))
        });
        for i in 0..=chunk.len() {
            let index = (n >> (18 - 6 * u32::try_from(i).unwrap_or(0))) & 63;
            out.push(char::from(B64[usize::try_from(index).unwrap_or(0)]));
        }
    }
    out
}

fn unb64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for c in text.bytes() {
        let value = u32::try_from(B64.iter().position(|b| *b == c)?).ok()?;
        buffer = (buffer << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xff).ok()?);
        }
    }
    Some(out)
}

/// The code each implementation's verifier gives for a jose error, as
/// `latticegate-tower`'s `Rejection::code` and the npm package map it.
fn code(error: &Error) -> &'static str {
    match error {
        Error::TokenTooLarge { .. } => "ERR_JWT_TOO_LARGE",
        Error::Malformed(_) => "ERR_JWT_MALFORMED",
        Error::InvalidClaim(_) => "ERR_JWT_INVALID_CLAIM",
        Error::InvalidKey(_) => "ERR_JWK_INVALID",
        Error::AlgorithmNotAllowed { .. } => "ERR_JWT_ALGORITHM_NOT_ALLOWED",
        Error::CriticalHeaderNotSupported { .. } => "ERR_JWT_CRITICAL_HEADER",
        Error::UnencodedPayloadNotSupported => "ERR_JWT_UNENCODED_PAYLOAD",
        Error::TypeMismatch => "ERR_JWT_TYPE_MISMATCH",
        Error::UnknownIssuer { .. } => "ERR_JWT_UNKNOWN_ISSUER",
        Error::KeyNotFound { .. } => "ERR_JWT_KEY_NOT_FOUND",
        Error::AmbiguousKey { .. } => "ERR_JWT_AMBIGUOUS_KEY",
        Error::MissingClaim(_) => "ERR_JWT_MISSING_CLAIM",
        Error::AudienceMismatch => "ERR_JWT_AUDIENCE_MISMATCH",
        Error::Expired { .. } => "ERR_JWT_EXPIRED",
        Error::NotYetValid { .. } => "ERR_JWT_NOT_YET_VALID",
        Error::IssuedInFuture { .. } => "ERR_JWT_ISSUED_IN_FUTURE",
        Error::InvalidSignature => "ERR_JWT_SIGNATURE_INVALID",
        Error::Configuration(_) => "ERR_CONFIGURATION",
        Error::Random => "ERR_RANDOM_SOURCE",
        _ => "ERR_INTERNAL",
    }
}

fn sign_raw(alg: Algorithm, seed: &[u8; 32], input: &str) -> Result<Vec<u8>, String> {
    let signature = match alg {
        Algorithm::MlDsa44 => latticegate_mldsa::mldsa44::SigningKey::from_seed(seed)
            .sign_deterministic(input.as_bytes(), b"")
            .map(|s| s.to_vec()),
        Algorithm::MlDsa65 => latticegate_mldsa::mldsa65::SigningKey::from_seed(seed)
            .sign_deterministic(input.as_bytes(), b"")
            .map(|s| s.to_vec()),
        Algorithm::MlDsa87 => latticegate_mldsa::mldsa87::SigningKey::from_seed(seed)
            .sign_deterministic(input.as_bytes(), b"")
            .map(|s| s.to_vec()),
        _ => return Err(format!("{alg} is not ML-DSA")),
    };
    signature.map_err(|error| format!("signing failed: {error:?}"))
}

fn valid_claims(alg: Algorithm, i: usize) -> Value {
    json!({
        "iss": ISSUER, "sub": format!("user-{i}-{alg}"), "aud": AUDIENCE, "iat": NOW, "exp": NOW + 300,
        "scope": "orders:read", "n": i, "name": "ünïcødé ✓ \"quoted\" \\ / \u{2028}",
        "nested": {"list": [1, 2.5, true, null, {"deep": "x"}]},
    })
}

/// Writes a case file of `n` keys per parameter set. The seeds come from
/// SHAKE256 over `nonce`, so that each run has new keys.
///
/// # Errors
///
/// A message if a key cannot be made or a token signed.
pub fn emit(n: usize, nonce: &[u8]) -> Result<String, String> {
    let mut xof = Shake256::default();
    xof.update(b"latticegate token interop seeds");
    xof.update(nonce);
    let mut seeds = xof.finalize_xof();
    let algorithms = Algorithm::POST_QUANTUM;
    let mut keys = Vec::new();
    let mut tokens = Vec::new();
    let mut set = JwkSet::new();
    for (ai, alg) in algorithms.iter().copied().enumerate() {
        let other = algorithms[(ai + 1) % algorithms.len()];
        for i in 0..n {
            let mut seed = [0u8; 32];
            seeds.read(&mut seed);
            let key = SigningKey::from_seed(alg, &seed).map_err(|error| error.to_string())?;
            let public = key.verifying_key();
            let private_jwk: Value =
                serde_json::from_str(&key.to_jwk()).map_err(|error| error.to_string())?;
            let public_jwk: Value =
                serde_json::from_str(&public.to_jwk()).map_err(|error| error.to_string())?;
            keys.push(json!({
                "algorithm": alg.name(), "private_jwk": private_jwk, "public_jwk": public_jwk,
                "thumbprint": public.thumbprint(),
            }));
            set = set.with_key(public.clone());
            let claims = valid_claims(alg, i);
            let valid = key
                .sign_jwt_with_header(&Header::jwt().with_type("at+jwt"), &claims)
                .map_err(|error| error.to_string())?;
            let sub = claims["sub"].as_str().unwrap_or_default().to_owned();
            tokens.push(json!({
                "algorithm": alg.name(), "case": i, "mutation": "none", "token": valid, "expect": "accept",
                "sub": sub,
            }));
            let mut add = |mutation: &str, token: String, expect: &str| {
                tokens.push(json!({
                    "algorithm": alg.name(), "case": i, "mutation": mutation, "token": token, "expect": expect,
                }));
            };
            let parts: Vec<&str> = valid.split('.').collect();
            let (h, p, s) = (parts[0], parts[1], parts[2]);
            let mut signature = unb64(s).ok_or("a signature that is not base64url")?;
            if let Some(last) = signature.last_mut() {
                *last ^= 1;
            }
            add(
                "signature: last byte flipped",
                format!("{h}.{p}.{}", b64(&signature)),
                "ERR_JWT_SIGNATURE_INVALID",
            );
            let mut changed = valid_claims(alg, i);
            changed["sub"] = Value::String(format!("{sub}-x"));
            add(
                "payload: sub changed, signature kept",
                format!("{h}.{}.{s}", b64(changed.to_string().as_bytes())),
                "ERR_JWT_SIGNATURE_INVALID",
            );
            let kid = key.kid().to_owned();
            let switched = json!({"alg": other.name(), "kid": kid, "typ": "at+jwt"}).to_string();
            add(
                &format!("header: alg switched to {other}, signature kept"),
                format!("{}.{p}.{s}", b64(switched.as_bytes())),
                "ERR_JWT_KEY_NOT_FOUND",
            );
            add(
                "header: alg none, signature removed",
                format!("{}.{p}.", b64(br#"{"alg":"none","typ":"at+jwt"}"#)),
                "ERR_JWT_ALGORITHM_NOT_ALLOWED",
            );
            let unknown = json!({"alg": alg.name(), "kid": "unknown", "typ": "at+jwt"}).to_string();
            add(
                "header: kid unknown, signature kept",
                format!("{}.{p}.{s}", b64(unknown.as_bytes())),
                "ERR_JWT_KEY_NOT_FOUND",
            );
            add(
                "five parts (the shape of a JWE)",
                format!("{valid}.a.b"),
                "ERR_JWT_MALFORMED",
            );
            add(
                "signature: padding appended",
                format!("{valid}="),
                "ERR_JWT_MALFORMED",
            );
            add(
                "longer than 16384 bytes",
                format!("{valid}{}", "A".repeat(16384)),
                "ERR_JWT_TOO_LARGE",
            );
            let plain = json!({"alg": alg.name(), "kid": kid, "typ": "at+jwt"}).to_string();
            let base = format!(r#""iss":"{ISSUER}","sub":"user-{i}","aud":"{AUDIENCE}""#);
            let signed: [(&str, String, String, &str); 11] = [
                ("signed: expired", plain.clone(), format!(r#"{{{base},"iat":{},"exp":{}}}"#, NOW - 1000, NOW - 700), "ERR_JWT_EXPIRED"),
                ("signed: another audience", plain.clone(), format!(r#"{{"iss":"{ISSUER}","sub":"u","aud":"other-api","exp":{}}}"#, NOW + 300), "ERR_JWT_AUDIENCE_MISMATCH"),
                ("signed: another issuer", plain.clone(), format!(r#"{{"iss":"https://other.example","sub":"u","aud":"{AUDIENCE}","exp":{}}}"#, NOW + 300), "ERR_JWT_UNKNOWN_ISSUER"),
                ("signed: typ JWT", json!({"alg": alg.name(), "kid": kid, "typ": "JWT"}).to_string(), format!(r#"{{{base},"exp":{}}}"#, NOW + 300), "ERR_JWT_TYPE_MISMATCH"),
                ("signed: a claim named twice", plain.clone(), format!(r#"{{{base},"sub":"admin","exp":{}}}"#, NOW + 300), "ERR_JWT_MALFORMED"),
                ("signed: exp a string", plain.clone(), format!(r#"{{{base},"exp":"soon"}}"#), "ERR_JWT_INVALID_CLAIM"),
                ("signed: no exp", plain.clone(), format!(r#"{{{base}}}"#), "ERR_JWT_MISSING_CLAIM"),
                ("signed: nbf in the future", plain.clone(), format!(r#"{{{base},"nbf":{},"exp":{}}}"#, NOW + 600, NOW + 900), "ERR_JWT_NOT_YET_VALID"),
                ("signed: iat in the future", plain.clone(), format!(r#"{{{base},"iat":{},"exp":{}}}"#, NOW + 600, NOW + 900), "ERR_JWT_ISSUED_IN_FUTURE"),
                ("signed: crit names an unknown extension", json!({"alg": alg.name(), "kid": kid, "typ": "at+jwt", "crit": ["x-ext"], "x-ext": 1}).to_string(), format!(r#"{{{base},"exp":{}}}"#, NOW + 300), "ERR_JWT_CRITICAL_HEADER"),
                ("signed: b64 false", json!({"alg": alg.name(), "kid": kid, "typ": "at+jwt", "crit": ["b64"], "b64": false}).to_string(), format!(r#"{{{base},"exp":{}}}"#, NOW + 300), "ERR_JWT_UNENCODED_PAYLOAD"),
            ];
            for (mutation, header, payload, expect) in signed {
                let input = format!("{}.{}", b64(header.as_bytes()), b64(payload.as_bytes()));
                let signature = sign_raw(alg, &seed, &input)?;
                add(mutation, format!("{input}.{}", b64(&signature)), expect);
            }
        }
    }
    let jwks: Value = serde_json::from_str(&set.to_json()).map_err(|error| error.to_string())?;
    let file = json!({
        "format": CASES_FORMAT, "producer": IMPLEMENTATION, "issuer": ISSUER, "audience": AUDIENCE, "now": NOW,
        "keys": keys, "jwks": jwks, "tokens": tokens,
    });
    serde_json::to_string_pretty(&file).map_err(|error| error.to_string())
}

/// What [`check`] found.
pub struct Checked {
    /// The results file.
    pub json: String,
    /// One line per operation, then one per disagreement.
    pub lines: Vec<String>,
    /// Whether everything agreed.
    pub agreed: bool,
}

/// Imports the keys of a case file and verifies its tokens.
///
/// # Errors
///
/// A message if the file is not a case file.
pub fn check(text: &str) -> Result<Checked, String> {
    let file: Value = serde_json::from_str(text).map_err(|error| error.to_string())?;
    if file["format"] != CASES_FORMAT {
        return Err(format!("not a {CASES_FORMAT} file"));
    }
    let mut rows: Vec<(String, u64, u64)> = Vec::new();
    let mut disagreements: Vec<String> = Vec::new();
    let mut record = |operation: &str, ok: bool, why: String| {
        let index = match rows.iter().position(|row| row.0 == operation) {
            Some(index) => index,
            None => {
                rows.push((operation.to_owned(), 0, 0));
                rows.len() - 1
            }
        };
        if ok {
            rows[index].1 += 1;
        } else {
            rows[index].2 += 1;
            disagreements.push(format!("{operation}: {why}"));
        }
    };
    let keys = file["keys"].as_array().cloned().unwrap_or_default();
    for (index, key) in keys.iter().enumerate() {
        let thumbprint = key["thumbprint"].as_str().unwrap_or_default();
        let public = VerifyingKey::from_jwk(&key["public_jwk"].to_string());
        let ok = public
            .as_ref()
            .is_ok_and(|public| public.thumbprint() == thumbprint && public.kid() == thumbprint);
        record(
            "public JWK: imported, thumbprint is the producer's and the kid",
            ok,
            format!("key {index}: {:?}", public.as_ref().err()),
        );
        let private = SigningKey::from_jwk(&key["private_jwk"].to_string());
        let ok = match (&private, &public) {
            (Ok(private), Ok(public)) => {
                private.verifying_key().to_bytes() == public.to_bytes()
                    && private.kid() == thumbprint
            }
            _ => false,
        };
        record(
            "private JWK: imported, the public key derived from its seed is pub",
            ok,
            format!("key {index}: {:?}", private.as_ref().err()),
        );
    }
    let set = JwkSet::from_json(&file["jwks"].to_string());
    record(
        "JWK Set: every key imported",
        set.as_ref()
            .is_ok_and(|set| set.len() == keys.len() && set.skipped().is_empty()),
        format!("{:?}", set.as_ref().err()),
    );
    let verifier = Verifier::builder()
        .allow(&Algorithm::POST_QUANTUM)
        .issuer(
            Issuer::new(file["issuer"].as_str().unwrap_or_default())
                .key_set(set.unwrap_or_default()),
        )
        .audience(file["audience"].as_str().unwrap_or_default())
        .require_type("at+jwt")
        .clock(FixedClock(file["now"].as_i64().unwrap_or_default()))
        .build()
        .map_err(|error| error.to_string())?;
    for token in file["tokens"].as_array().cloned().unwrap_or_default() {
        let text = token["token"].as_str().unwrap_or_default();
        let label = format!(
            "{} case {}, {}",
            token["algorithm"].as_str().unwrap_or_default(),
            token["case"],
            token["mutation"].as_str().unwrap_or_default()
        );
        let result = verifier.verify_as::<Map<String, Value>>(text);
        if token["expect"] == "accept" {
            let payload: Value = text
                .split('.')
                .nth(1)
                .and_then(unb64)
                .and_then(|bytes| serde_json::from_slice(&bytes).ok())
                .unwrap_or(Value::Null);
            let ok = result.as_ref().is_ok_and(|verified| {
                verified.claims.get("sub") == token.get("sub")
                    && Some(verified.algorithm.name()) == token["algorithm"].as_str()
                    && verified.claims.get("name") == payload.get("name")
            });
            record(
                "valid tokens: verified, claims as signed",
                ok,
                format!("{label}: {:?}", result.as_ref().err()),
            );
            continue;
        }
        let got = result.as_ref().err().map_or("accepted", code);
        record(
            "mutated tokens: refused with the producer's code",
            Some(got) == token["expect"].as_str(),
            format!("{label}: got {got}, expected {}", token["expect"]),
        );
    }
    let agreed = disagreements.is_empty();
    let mut lines: Vec<String> = rows
        .iter()
        .map(|(operation, ok, bad)| format!("{operation:<70} {ok} agreed, {bad} disagreed"))
        .collect();
    lines.extend(disagreements.iter().map(|d| format!("DISAGREED {d}")));
    let results = json!({
        "format": RESULTS_FORMAT,
        "producer": file["producer"],
        "checker": IMPLEMENTATION,
        "rows": rows.iter().map(|(operation, ok, bad)| json!({"operation": operation, "agreed": ok, "disagreed": bad})).collect::<Vec<_>>(),
        "disagreements": disagreements,
    });
    Ok(Checked {
        json: serde_json::to_string_pretty(&results).map_err(|error| error.to_string())?,
        lines,
        agreed,
    })
}

#[cfg(test)]
mod tests {
    use super::{b64, check, emit, unb64};

    #[test]
    fn base64url_round_trips() {
        for len in 0..40 {
            let data: Vec<u8> = (0..len)
                .map(|i| u8::try_from(i * 37 % 256).unwrap_or(0))
                .collect();
            assert_eq!(unb64(&b64(&data)), Some(data));
        }
        assert_eq!(b64(b"\xff\xef"), "_-8");
    }

    #[test]
    fn its_own_tokens_check_out() {
        let file = emit(1, b"test").expect("emit");
        let checked = check(&file).expect("check");
        assert!(checked.agreed, "{}", checked.lines.join("\n"));
    }
}
