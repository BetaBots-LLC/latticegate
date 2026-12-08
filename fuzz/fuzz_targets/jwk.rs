//! JWK and JWK Set parsing (latticegate-jose): public and private `AKP`
//! keys, JWK Sets with and without a default algorithm, and classical
//! public keys (feature `classical`).
//!
//! Input: the JSON text.
//!
//! Checked beyond "no panic": every key that parses survives a round trip
//! through its own JWK (same key, key ID and RFC 7638 thumbprint) and
//! through its raw bytes; a private key's own JWK gives the same public
//! key; a JWK Set's own JSON gives the same post-quantum keys.

#![no_main]

use latticegate_fuzz_fixtures::PQ;
use latticegate_jose::classical::{from_jwk, from_jwk_as};
use latticegate_jose::{Algorithm, JwkSet, SigningKey, VerifyingKey};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };

    if let Ok(key) = VerifyingKey::from_jwk(text) {
        let again = VerifyingKey::from_jwk(&key.to_jwk()).expect("a key's own JWK parses");
        assert_eq!(again, key);
        assert_eq!(again.kid(), key.kid());
        assert_eq!(again.thumbprint(), key.thumbprint());
        let raw = VerifyingKey::from_bytes(key.algorithm(), &key.to_bytes())
            .expect("a key's own bytes import");
        assert_eq!(raw.to_bytes(), key.to_bytes());
        assert_eq!(raw.thumbprint(), key.thumbprint());
    }

    if let Ok(key) = SigningKey::from_jwk(text) {
        let again = SigningKey::from_jwk(&key.to_jwk()).expect("a key's own private JWK parses");
        assert_eq!(again.verifying_key(), key.verifying_key());
        assert_eq!(again.kid(), key.kid());
        assert_eq!(again.algorithm(), key.algorithm());
    }

    let mut sets = vec![JwkSet::from_json(text)];
    sets.extend(
        PQ.iter()
            .map(|default| JwkSet::from_json_with_default_algorithm(text, *default)),
    );
    for set in sets.into_iter().flatten() {
        let again = JwkSet::from_json(&set.to_json()).expect("a set's own JSON parses");
        let before: Vec<String> = set.post_quantum_keys().map(VerifyingKey::to_jwk).collect();
        let after: Vec<String> = again
            .post_quantum_keys()
            .map(VerifyingKey::to_jwk)
            .collect();
        assert_eq!(
            before, after,
            "the post-quantum keys survive the round trip"
        );
    }

    let _ = from_jwk(text);
    for algorithm in [
        Algorithm::Es256,
        Algorithm::Rs256,
        Algorithm::Ps256,
        Algorithm::EdDsa,
        Algorithm::Ed25519,
    ] {
        let _ = from_jwk_as(text, algorithm);
    }
});
