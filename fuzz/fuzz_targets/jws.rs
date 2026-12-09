//! Compact JWS and JWT parsing and verification (latticegate-jose): the
//! post-quantum `Verifier`, the migration verifier (feature `classical`,
//! RS256, PS256, ES256, EdDSA and Ed25519 keys) and `jws::verify` with each
//! fixed and RFC 9964 key.
//!
//! Input: one mode byte, then
//!
//! - mode 0: a token, verified as it is;
//! - mode 1: JWT claims, signed here with a fixed key under a valid header;
//! - mode 2: a protected header, signed here with a fixed key over valid
//!   claims.
//!
//! Checked beyond "no panic":
//!
//! - mode 0: a token that verifies is one of the fixed or vendored tokens.
//!   ML-DSA signatures are not malleable, so no change to a valid token may
//!   verify; for the classical migration verifier (ES256 signatures are
//!   malleable), the token's signing input must be a known one;
//! - mode 1: claims that verify meet the configured policy, re-checked here
//!   with serde_json: `iss`, `aud`, integer `exp` in the future, `nbf` and
//!   `iat` not in the future (with the leeway), string `sub` and `jti`; and
//!   `jws::verify` accepts every token signed here, payload intact. (Modes 1
//!   and 2 sign only inputs that pass every check made before the
//!   signature: the others are refused, unsigned, at no signing cost.)
//! - mode 2: a header that verifies names the key's algorithm, lists in
//!   `crit` only `b64` (present and `true`), and, for the access-token
//!   verifier, has type `at+jwt` and the key's `kid` or none.

#![no_main]

use std::collections::BTreeSet;
use std::sync::LazyLock;

use latticegate_fuzz_fixtures as fixtures;
use latticegate_jose::{Error, Verifier, VerifyingKey, jws};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

struct Fixtures {
    pq: Verifier,
    migration: Verifier,
    keys: Vec<(VerifyingKey, Vec<String>)>,
    access_tokens: Vec<String>,
    classical_inputs: BTreeSet<String>,
    header: Vec<u8>,
    claims: Vec<u8>,
}

static FIXTURES: LazyLock<Fixtures> = LazyLock::new(|| Fixtures {
    pq: fixtures::pq_verifier(),
    migration: fixtures::migration_verifier(),
    keys: fixtures::jws_keys(),
    access_tokens: fixtures::access_tokens(),
    classical_inputs: fixtures::classical_vectors()
        .iter()
        .map(|(_, _, token)| fixtures::signing_input(token).to_owned())
        .collect(),
    header: fixtures::access_header(0),
    claims: fixtures::access_claims(),
});

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 3 {
        0 => {
            if let Ok(token) = core::str::from_utf8(rest) {
                token_as_is(token);
            }
        }
        1 => signed_claims(rest),
        _ => signed_header(rest),
    }
});

fn token_as_is(token: &str) {
    let f = &*FIXTURES;
    if f.pq.verify(token).is_ok() {
        assert!(
            f.access_tokens.iter().any(|known| known == token),
            "the verifier accepted a token that is not one of the fixed tokens: {token:?}"
        );
    }
    if let Ok(verified) = f.migration.verify(token) {
        assert!(
            f.classical_inputs.contains(fixtures::signing_input(token)),
            "the migration verifier accepted a token with a new signing input: {token:?}"
        );
        assert!(!verified.post_quantum, "only classical keys are configured");
    }
    for (key, tokens) in &f.keys {
        if jws::verify(token, key).is_ok() {
            assert!(
                tokens.iter().any(|known| known == token),
                "jws::verify accepted a token that is not a known one: {token:?}"
            );
        }
    }
}

/// The token `header.payload` with a one-byte signature: refused for the
/// signature's length, which is checked only after everything else that
/// can be checked before the signature (so signing, which costs far more
/// than parsing, is done only for inputs that get that far).
fn unsigned(header: &[u8], payload: &[u8]) -> String {
    format!(
        "{}.{}.AA",
        fixtures::b64url(header),
        fixtures::b64url(payload)
    )
}

fn signed_claims(claims: &[u8]) {
    let f = &*FIXTURES;
    if !matches!(
        f.pq.verify(&unsigned(&f.header, claims)),
        Err(Error::InvalidSignature)
    ) {
        return;
    }
    let token = fixtures::sign_compact(0, &f.header, claims);
    let single = jws::verify_with_limit(&token, &f.keys[0].0, usize::MAX)
        .expect("a token signed here with a valid header verifies with jws::verify");
    assert_eq!(
        single.payload, claims,
        "the payload survives the round trip"
    );
    let Ok(verified) = f.pq.verify(&token) else {
        return;
    };
    let parsed: Value =
        serde_json::from_slice(claims).expect("claims the strict reader accepted are JSON");
    let claims = parsed
        .as_object()
        .expect("claims the verifier accepted are an object");
    assert_eq!(
        claims.get("iss").and_then(Value::as_str),
        Some(fixtures::ISSUER)
    );
    let audience_ok = match claims.get("aud") {
        Some(Value::String(one)) => one == fixtures::AUDIENCE,
        Some(Value::Array(many)) => {
            many.iter().all(Value::is_string)
                && many
                    .iter()
                    .any(|one| one.as_str() == Some(fixtures::AUDIENCE))
        }
        _ => false,
    };
    assert!(
        audience_ok,
        "accepted claims without the audience: {claims:?}"
    );
    let now = fixtures::NOW;
    let leeway = fixtures::LEEWAY;
    let exp = claims
        .get("exp")
        .and_then(Value::as_i64)
        .expect("accepted claims have an integer exp");
    assert!(
        now < exp.saturating_add(leeway),
        "accepted expired claims: {claims:?}"
    );
    if let Some(nbf) = claims.get("nbf") {
        let nbf = nbf.as_i64().expect("an accepted nbf is an integer");
        assert!(
            nbf <= now + leeway,
            "accepted claims not yet valid: {claims:?}"
        );
    }
    if let Some(iat) = claims.get("iat") {
        let iat = iat.as_i64().expect("an accepted iat is an integer");
        assert!(
            iat <= now + leeway,
            "accepted claims issued in the future: {claims:?}"
        );
    }
    for name in ["sub", "jti"] {
        assert!(
            claims.get(name).is_none_or(Value::is_string),
            "accepted a {name} that is not a string"
        );
    }
    assert_eq!(
        verified.claims.sub.as_deref(),
        claims.get("sub").and_then(Value::as_str),
        "the verified sub is the token's"
    );
}

fn signed_header(header: &[u8]) {
    let f = &*FIXTURES;
    let unsigned = unsigned(header, &f.claims);
    let parsed = matches!(
        jws::verify(&unsigned, &f.keys[0].0),
        Err(Error::InvalidSignature)
    );
    if !parsed && !matches!(f.pq.verify(&unsigned), Err(Error::InvalidSignature)) {
        return;
    }
    let token = fixtures::sign_compact(0, header, &f.claims);
    let single = jws::verify_with_limit(&token, &f.keys[0].0, usize::MAX).is_ok();
    let full = f.pq.verify(&token).is_ok();
    if !single && !full {
        return;
    }
    let parsed: Value =
        serde_json::from_slice(header).expect("a header the strict reader accepted is JSON");
    let header = parsed.as_object().expect("an accepted header is an object");
    assert_eq!(
        header.get("alg").and_then(Value::as_str),
        Some("ML-DSA-44"),
        "accepted a header whose alg is not the key's: {header:?}"
    );
    if let Some(crit) = header.get("crit") {
        let names = crit.as_array().expect("an accepted crit is an array");
        assert!(!names.is_empty(), "accepted an empty crit");
        assert!(
            names.iter().all(|name| name.as_str() == Some("b64")) && names.len() == 1,
            "accepted a crit that lists something other than b64 once: {crit:?}"
        );
        assert!(
            header.contains_key("b64"),
            "accepted a crit naming an absent member"
        );
    }
    if let Some(b64) = header.get("b64") {
        assert_eq!(b64, &Value::Bool(true), "accepted b64 other than true");
    }
    if full {
        let typ = header
            .get("typ")
            .and_then(Value::as_str)
            .expect("the access-token verifier requires a typ");
        let typ = typ.to_ascii_lowercase();
        assert!(
            typ == "at+jwt" || typ == "application/at+jwt",
            "accepted typ {typ:?} for an access token"
        );
        if let Some(kid) = header.get("kid") {
            assert_eq!(
                kid.as_str(),
                Some(fixtures::kid(0).as_str()),
                "accepted a foreign kid"
            );
        }
    }
}
