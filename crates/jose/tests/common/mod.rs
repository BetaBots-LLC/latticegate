//! Helpers shared by the integration tests.

#![allow(dead_code, unreachable_pub)]

use base64ct::{Base64UrlUnpadded, Encoding};
use latticegate_jose::{Algorithm, SigningKey, SystemRandom};
use latticegate_mldsa::{mldsa44, mldsa65, mldsa87};

/// Whether `latticegate`, which does every ML-DSA operation of
/// latticegate-jose, runs on AWS-LC in this build (decision record 0016).
/// Asked at run time, not from this crate's own `aws-lc` feature: any crate
/// of the build may enable `latticegate/aws-lc`.
pub fn aws_lc() -> bool {
    latticegate::backend::active().name() == "aws-lc"
}

pub const ISSUER: &str = "https://id.example.com";
pub const AUDIENCE: &str = "orders-api";
/// A fixed "now" for claim validation: 2026-12-04T00:00:00Z.
pub const NOW: i64 = 1_796_342_400;

pub fn b64(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

pub fn unb64(text: &str) -> Vec<u8> {
    Base64UrlUnpadded::decode_vec(text).expect("test data is valid base64url")
}

/// A deterministic seed per label, so that tests are reproducible.
pub fn seed(label: u8) -> [u8; 32] {
    [label; 32]
}

pub fn key(alg: Algorithm, label: u8) -> SigningKey {
    SigningKey::from_seed(alg, &seed(label)).expect("ML-DSA algorithm")
}

/// Signs arbitrary header and payload bytes with a real ML-DSA key derived
/// from `seed(label)`, going around this crate's own serialization, so that
/// a test can present a validly signed token with a header or payload the
/// crate would never produce.
pub fn forge(alg: Algorithm, label: u8, header_json: &str, payload: &[u8]) -> String {
    let input = format!("{}.{}", b64(header_json.as_bytes()), b64(payload));
    let signature = raw_sign(alg, label, input.as_bytes());
    format!("{input}.{}", b64(&signature))
}

pub fn raw_sign(alg: Algorithm, label: u8, message: &[u8]) -> Vec<u8> {
    let seed = seed(label);
    let mut rng = SystemRandom;
    match alg {
        Algorithm::MlDsa44 => mldsa44::SigningKey::from_seed(&seed)
            .sign(&mut rng, message, b"")
            .expect("sign")
            .to_vec(),
        Algorithm::MlDsa65 => mldsa65::SigningKey::from_seed(&seed)
            .sign(&mut rng, message, b"")
            .expect("sign")
            .to_vec(),
        Algorithm::MlDsa87 => mldsa87::SigningKey::from_seed(&seed)
            .sign(&mut rng, message, b"")
            .expect("sign")
            .to_vec(),
        other => panic!("{other} is not ML-DSA"),
    }
}

/// Standard valid claims at [`NOW`].
pub fn claims_json(extra: &str) -> String {
    let separator = if extra.is_empty() { "" } else { "," };
    format!(
        r#"{{"iss":"{ISSUER}","sub":"user-123","aud":"{AUDIENCE}","iat":{NOW},"exp":{}{separator}{extra}}}"#,
        NOW + 300
    )
}

/// The header this crate would produce for `alg` and `kid`.
pub fn header_json(alg: Algorithm, kid: &str) -> String {
    format!(r#"{{"alg":"{}","kid":"{kid}","typ":"JWT"}}"#, alg.name())
}

/// A tiny deterministic generator (SplitMix64) for the randomized tests.
pub struct Rng(pub u64);

impl Rng {
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next_u64() % u64::try_from(bound.max(1)).expect("fits")).expect("fits")
    }

    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next_u64().to_le_bytes()[0]).collect()
    }

    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}
