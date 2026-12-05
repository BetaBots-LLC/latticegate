//! Built-in classical verifiers (feature `classical`).
//!
//! Vectors:
//! * `tests/vectors/classical/rfc7515-rfc8037-examples.json`: RFC 7515,
//!   Appendix A.2 (RS256) and A.3 (ES256); RFC 8037, Appendix A.2/A.4
//!   (EdDSA with Ed25519, and the RFC 7638 thumbprint of that key).
//! * `tests/vectors/classical/node-generated.json`: produced by
//!   `tests/interop/gen-classical-vectors.mjs` with Node.js v26.13.0 /
//!   OpenSSL 3.5.9: the RFC 8037 key under the RFC 9864 `Ed25519` name
//!   (deterministic, reproducible) and a PS256 token (RFC 7518, Section 3.5).

#![cfg(feature = "classical")]

mod common;

use common::b64;
use latticegate_jose::classical::{self, ClassicalVerifier};
use latticegate_jose::{
    Algorithm, Claims, Error, ErrorKind, FixedClock, Issuer, JwkSet, MigrationPhase, Verifier,
    profile,
};
use serde_json::{Map, Value, json};

const RFC: &str = include_str!("vectors/classical/rfc7515-rfc8037-examples.json");
const NODE: &str = include_str!("vectors/classical/node-generated.json");

fn vector(source: &str, name: &str) -> (Map<String, Value>, String) {
    let all: Map<String, Value> = serde_json::from_str(source).expect("JSON");
    let entry = all[name].as_object().expect("entry");
    (
        entry["jwk"].as_object().expect("jwk").clone(),
        entry["jws"].as_str().expect("jws").to_owned(),
    )
}

fn check(key: &dyn ClassicalVerifier, token: &str) -> Result<(), classical::SignatureRejected> {
    let (input, signature) = token.rsplit_once('.').expect("three parts");
    key.verify(input.as_bytes(), &common::unb64(signature))
}

fn tampered(token: &str) -> String {
    let (input, signature) = token.rsplit_once('.').expect("three parts");
    let mut signature = common::unb64(signature);
    signature[5] ^= 1;
    format!("{input}.{}", b64(&signature))
}

#[test]
fn rfc_examples_verify() {
    let cases = [
        (RFC, "rs256_rfc7515_a2", Algorithm::Rs256),
        (RFC, "es256_rfc7515_a3", Algorithm::Es256),
        (RFC, "eddsa_rfc8037_a4", Algorithm::EdDsa),
        (NODE, "ed25519_fully_specified", Algorithm::Ed25519),
        (NODE, "ps256", Algorithm::Ps256),
    ];
    for (source, name, alg) in cases {
        let (jwk, token) = vector(source, name);
        let key = classical::from_jwk_as(&Value::Object(jwk.clone()).to_string(), alg).expect(name);
        assert_eq!(key.algorithm(), alg);
        check(&*key, &token).expect(name);
        assert!(check(&*key, &tampered(&token)).is_err(), "{name}: tampered");
        // The input is bound: another message fails.
        let (_, signature) = token.rsplit_once('.').expect("parts");
        assert!(key.verify(b"other", &common::unb64(signature)).is_err());
        // Without alg in the JWK and without a default, the key is refused.
        assert!(
            classical::from_jwk(&Value::Object(jwk).to_string()).is_err(),
            "{name}: needs alg"
        );
    }
}

#[test]
fn rs256_and_ps256_are_not_interchangeable() {
    let (jwk, rs_token) = vector(RFC, "rs256_rfc7515_a2");
    let as_pss =
        classical::from_jwk_as(&Value::Object(jwk).to_string(), Algorithm::Ps256).expect("key");
    assert!(check(&*as_pss, &rs_token).is_err());
    let (jwk, ps_token) = vector(NODE, "ps256");
    let as_pkcs1 =
        classical::from_jwk_as(&Value::Object(jwk).to_string(), Algorithm::Rs256).expect("key");
    assert!(check(&*as_pkcs1, &ps_token).is_err());
}

#[test]
fn ecdsa_signatures_must_be_raw_r_and_s() {
    let (jwk, token) = vector(RFC, "es256_rfc7515_a3");
    let key =
        classical::from_jwk_as(&Value::Object(jwk).to_string(), Algorithm::Es256).expect("key");
    let (input, signature) = token.rsplit_once('.').expect("parts");
    let signature = common::unb64(signature);
    // A DER encoding of the same (r, s) is not a JWS ES256 signature.
    let mut der = vec![0x30, 0x46, 0x02, 0x21, 0x00];
    der.extend_from_slice(&signature[..32]);
    der.extend_from_slice(&[0x02, 0x21, 0x00]);
    der.extend_from_slice(&signature[32..]);
    assert!(key.verify(input.as_bytes(), &der).is_err());
    assert!(key.verify(input.as_bytes(), &signature[..63]).is_err());
    assert!(
        key.verify(input.as_bytes(), &[0u8; 64]).is_err(),
        "r = s = 0"
    );
}

#[test]
fn rsa_signatures_must_be_exactly_the_modulus_length() {
    // RFC 8017, Sections 8.1.2 and 8.2.2: a signature that is not exactly k
    // bytes is invalid, even when it encodes the same integer (a leading
    // zero byte) or would after zero-extension (a dropped byte).
    for (source, name, alg) in [
        (RFC, "rs256_rfc7515_a2", Algorithm::Rs256),
        (NODE, "ps256", Algorithm::Ps256),
    ] {
        let (jwk, token) = vector(source, name);
        let key = classical::from_jwk_as(&Value::Object(jwk).to_string(), alg).expect(name);
        let (input, signature) = token.rsplit_once('.').expect("parts");
        let signature = common::unb64(signature);
        assert_eq!(signature.len(), 256, "{name}: 2048-bit key");
        key.verify(input.as_bytes(), &signature).expect(name);
        let mut longer = vec![0u8];
        longer.extend_from_slice(&signature);
        assert!(
            key.verify(input.as_bytes(), &longer).is_err(),
            "{name}: leading zero byte"
        );
        let mut trailing = signature.clone();
        trailing.push(0);
        assert!(
            key.verify(input.as_bytes(), &trailing).is_err(),
            "{name}: trailing byte"
        );
        assert!(
            key.verify(input.as_bytes(), &signature[1..]).is_err(),
            "{name}: one byte short"
        );
    }
}

/// Builds an Ed25519 signature whose `R` is the identity (a small-order
/// point) and that satisfies the cofactorless verification equation
/// `[s]B = R + [k]A`, by taking `s = k·a` for a known secret scalar `a`.
/// Plain `verify` accepts it; `verify_strict` rejects small-order `R`
/// ("Taming the many EdDSAs", Chalkias et al., 2020, Section 3).
fn small_order_r_signature(seed: [u8; 32], message: &[u8]) -> ([u8; 32], [u8; 64]) {
    use curve25519_dalek::Scalar;
    use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
    use sha2::{Digest, Sha512};
    // RFC 8032, Section 5.1.5: the secret scalar from the seed.
    let hash = Sha512::digest(seed);
    let mut scalar_bytes = [0u8; 32];
    scalar_bytes.copy_from_slice(&hash[..32]);
    scalar_bytes[0] &= 248;
    scalar_bytes[31] &= 127;
    scalar_bytes[31] |= 64;
    let a = Scalar::from_bytes_mod_order(scalar_bytes);
    let public = (ED25519_BASEPOINT_POINT * a).compress().to_bytes();
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let mut hasher = Sha512::new();
    hasher.update(identity);
    hasher.update(public);
    hasher.update(message);
    let mut wide = [0u8; 64];
    wide.copy_from_slice(&hasher.finalize()[..]);
    let k = Scalar::from_bytes_mod_order_wide(&wide);
    let mut signature = [0u8; 64];
    signature[..32].copy_from_slice(&identity);
    signature[32..].copy_from_slice((k * a).as_bytes());
    (public, signature)
}

#[test]
fn ed25519_uses_strict_verification() {
    use ed25519_dalek::Verifier as _;
    let message = b"eyJhbGciOiJFZDI1NTE5In0.eyJpc3MiOiJ4In0";
    let (public, signature) = small_order_r_signature([0x42; 32], message);
    let jwk = json!({"kty": "OKP", "crv": "Ed25519", "x": b64(&public)}).to_string();
    // The construction is right: the permissive check accepts it.
    let dalek = ed25519_dalek::VerifyingKey::from_bytes(&public).expect("key");
    dalek
        .verify(message, &ed25519_dalek::Signature::from_bytes(&signature))
        .expect("cofactorless equation holds");
    for alg in [Algorithm::Ed25519, Algorithm::EdDsa] {
        let key = classical::from_jwk_as(&jwk, alg).expect("key");
        assert!(
            key.verify(message, &signature).is_err(),
            "{alg}: small-order R must be rejected (verify_strict)"
        );
    }
}

/// ECDSA malleability, documented on `classical::Es256Key`: the `(r, n − s)`
/// twin of a valid signature also verifies. Both forms are accepted because
/// issuers do not normalize `s`; this test pins the documented behaviour.
#[test]
fn es256_accepts_the_high_s_twin_as_documented() {
    let (jwk, token) = vector(RFC, "es256_rfc7515_a3");
    let key =
        classical::from_jwk_as(&Value::Object(jwk).to_string(), Algorithm::Es256).expect("key");
    let (input, signature) = token.rsplit_once('.').expect("parts");
    let signature = common::unb64(signature);
    key.verify(input.as_bytes(), &signature)
        .expect("original verifies");
    // The order n of the P-256 group (SEC 2, Section 2.4.2), big-endian.
    let n: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x51,
    ];
    let mut twin_s = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let mut digit = i16::from(n[i]) - i16::from(signature[32 + i]) - borrow;
        borrow = i16::from(digit < 0);
        if digit < 0 {
            digit += 256;
        }
        twin_s[i] = u8::try_from(digit).expect("byte");
    }
    let mut twin = signature[..32].to_vec();
    twin.extend_from_slice(&twin_s);
    assert_ne!(twin, signature);
    key.verify(input.as_bytes(), &twin)
        .expect("high-S twin verifies: key replay state on jti, not token bytes");
}

#[test]
fn key_import_rejections() {
    let (ec, _) = vector(RFC, "es256_rfc7515_a3");
    let (rsa, _) = vector(RFC, "rs256_rfc7515_a2");
    let (okp, _) = vector(RFC, "eddsa_rfc8037_a4");
    let edit = |map: &Map<String, Value>, name: &str, value: Value| {
        let mut map = map.clone();
        map.insert(name.into(), value);
        Value::Object(map).to_string()
    };
    let rejected = |text: String, alg: Algorithm| {
        let outcome = classical::from_jwk_as(&text, alg).map(|_| ());
        assert_eq!(
            outcome.map_err(|error| error.kind()),
            Err(ErrorKind::Key),
            "{text}"
        );
    };
    // Wrong curve, key type or algorithm for the key.
    rejected(edit(&ec, "crv", json!("P-384")), Algorithm::Es256);
    rejected(Value::Object(ec.clone()).to_string(), Algorithm::Rs256);
    rejected(Value::Object(rsa.clone()).to_string(), Algorithm::Es256);
    rejected(Value::Object(okp.clone()).to_string(), Algorithm::Es256);
    rejected(edit(&okp, "crv", json!("Ed448")), Algorithm::Ed25519);
    rejected(Value::Object(ec.clone()).to_string(), Algorithm::Es384);
    // alg in the JWK disagrees with the requested algorithm.
    rejected(edit(&ec, "alg", json!("ES384")), Algorithm::Es256);
    // A point that is not on the curve.
    let mut y = common::unb64(ec["y"].as_str().expect("y"));
    y[31] ^= 1;
    rejected(edit(&ec, "y", json!(b64(&y))), Algorithm::Es256);
    // Short coordinates (RFC 7518, Section 6.2.1.2 requires the full length).
    let x = common::unb64(ec["x"].as_str().expect("x"));
    rejected(edit(&ec, "x", json!(b64(&x[1..]))), Algorithm::Es256);
    // Private material is never accepted in a verification key.
    rejected(
        edit(
            &ec,
            "d",
            json!("jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"),
        ),
        Algorithm::Es256,
    );
    // RSA: leading zero, too small, even exponent.
    let n = common::unb64(rsa["n"].as_str().expect("n"));
    let mut padded = vec![0u8];
    padded.extend_from_slice(&n);
    rejected(edit(&rsa, "n", json!(b64(&padded))), Algorithm::Rs256);
    rejected(edit(&rsa, "n", json!(b64(&n[..128]))), Algorithm::Rs256);
    rejected(edit(&rsa, "e", json!(b64(&[1, 0, 0]))), Algorithm::Rs256);
    rejected(edit(&rsa, "e", json!(b64(&[0, 1, 0, 1]))), Algorithm::Rs256);
    // Ed25519: small-order point (the identity, encoded as 0x01 00…00).
    let mut identity = [0u8; 32];
    identity[0] = 1;
    rejected(edit(&okp, "x", json!(b64(&identity))), Algorithm::Ed25519);
    // use / key_ops.
    rejected(edit(&ec, "use", json!("enc")), Algorithm::Es256);
    rejected(edit(&ec, "key_ops", json!(["sign"])), Algorithm::Es256);
}

#[test]
fn jwk_sets_import_classical_keys_with_alg() {
    let (ec, _) = vector(RFC, "es256_rfc7515_a3");
    let (rsa, _) = vector(RFC, "rs256_rfc7515_a2");
    let mut ec_with_alg = ec.clone();
    ec_with_alg.insert("alg".into(), json!("ES256"));
    ec_with_alg.insert("kid".into(), json!("ec-1"));
    let document = json!({"keys": [ec_with_alg, rsa]}).to_string();
    let set = JwkSet::from_json(&document).expect("set");
    assert_eq!(set.classical_key_count(), 1);
    assert_eq!(set.skipped().len(), 1, "the RSA key has no alg");
    assert!(set.skipped()[0].reason.contains("alg"));
    let set = JwkSet::from_json_with_default_algorithm(&document, Algorithm::Rs256).expect("set");
    assert_eq!(set.classical_key_count(), 2);
    assert!(set.skipped().is_empty());
}

#[test]
fn migration_with_real_classical_tokens() {
    // The RFC 7515 ES256 example claims iss "joe" and exp 1300819380; the
    // verifier's clock is set just before that.
    let (ec, es_token) = vector(RFC, "es256_rfc7515_a3");
    let es_key =
        classical::from_jwk_as(&Value::Object(ec).to_string(), Algorithm::Es256).expect("key");
    let pq = common::key(Algorithm::MlDsa65, 1);
    let clock = FixedClock(1_300_819_000);
    let migrating = Verifier::builder()
        .allow(profile::PQ_WEB)
        .allow(&[Algorithm::Es256])
        .phase(MigrationPhase::AcceptClassicalAndPostQuantum)
        .issuer(
            Issuer::new("joe")
                .key(pq.verifying_key())
                .classical_key(es_key.clone()),
        )
        .any_audience()
        .clock(clock)
        .build()
        .expect("build");
    let verified = migrating
        .verify(&es_token)
        .expect("classical token accepted during migration");
    assert_eq!(verified.algorithm, Algorithm::Es256);
    assert!(!verified.post_quantum);
    assert_eq!(
        verified.claims.extra["http://example.com/is_root"],
        json!(true)
    );
    let pq_token = pq
        .sign_jwt(&Claims::new_at("joe", "u", "api", &clock))
        .expect("sign");
    assert!(
        migrating
            .verify(&pq_token)
            .expect("post-quantum")
            .post_quantum
    );
    assert_eq!(
        migrating.verify(&tampered(&es_token)).map(|_| ()),
        Err(Error::InvalidSignature)
    );
    let metrics = migrating.metrics();
    assert_eq!(
        (metrics.classical, metrics.post_quantum, metrics.rejected),
        (1, 1, 1)
    );

    // Downgrade attempt after the switch: the classical key is still
    // configured, but ES256 is no longer allowed.
    let strict = Verifier::builder()
        .allow(profile::PQ_WEB)
        .issuer(
            Issuer::new("joe")
                .key(pq.verifying_key())
                .classical_key(es_key),
        )
        .any_audience()
        .clock(clock)
        .build()
        .expect("build");
    assert_eq!(
        strict.verify(&es_token).map(|_| ()),
        Err(Error::AlgorithmNotAllowed {
            algorithm: "ES256".into()
        })
    );
}

#[test]
fn eddsa_and_ed25519_names_are_distinct_algorithms() {
    // The same Ed25519 key bound to EdDSA is never used for a token whose
    // header says Ed25519 (alg must equal the key's own algorithm), even
    // with both names allowed.
    let (okp, _) = vector(NODE, "ed25519_fully_specified");
    let eddsa_key =
        classical::from_jwk_as(&Value::Object(okp).to_string(), Algorithm::EdDsa).expect("key");
    let verifier = Verifier::builder()
        .allow(&[Algorithm::MlDsa65, Algorithm::Ed25519, Algorithm::EdDsa])
        .phase(MigrationPhase::AcceptClassicalAndPostQuantum)
        .issuer(Issuer::new("x").classical_key(eddsa_key))
        .any_audience()
        .build()
        .expect("build");
    let token = format!(
        "{}.{}.{}",
        b64(br#"{"alg":"Ed25519"}"#),
        b64(br#"{"iss":"x","exp":99999999999}"#),
        b64(&[7u8; 64])
    );
    assert_eq!(
        verifier.verify(&token).map(|_| ()),
        Err(Error::KeyNotFound { kid: None })
    );
    let token = token.replacen(
        &b64(br#"{"alg":"Ed25519"}"#),
        &b64(br#"{"alg":"EdDSA"}"#),
        1,
    );
    assert_eq!(
        verifier.verify(&token).map(|_| ()),
        Err(Error::InvalidSignature),
        "EdDSA header uses the key"
    );
}
