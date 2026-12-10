//! Seeded random inputs through the layer: arbitrary `Authorization` bytes
//! and mutations of a valid token. Nothing may panic, nothing may reach the
//! service. The seed is fixed so that a failure reproduces; set
//! `LATTICEGATE_SEED` to explore others.

mod common;

use common::{Calls, Rejections, send, static_layer, valid_token};
use http::{HeaderValue, Request, StatusCode};

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % (n as u64)).expect("small")
    }

    fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[0]
    }
}

const B64URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const INTERESTING: &[u8] = b"Bearer .=+/~ \t,\"'\\{}[]:\x80\xff";

fn seed() -> u64 {
    std::env::var("LATTICEGATE_SEED")
        .ok()
        .and_then(|seed| seed.parse().ok())
        .unwrap_or(0x5eed_1a77_1ce6_a7e5)
}

/// One mutation of `token` that changes it.
fn mutate(rng: &mut Rng, token: &str) -> String {
    let mut bytes = token.as_bytes().to_vec();
    if bytes.is_empty() {
        return "A".to_owned();
    }
    let at = rng.below(bytes.len());
    match rng.below(8) {
        // Replace one character with another base64url character.
        0 => {
            let replacement = B64URL[rng.below(B64URL.len())];
            bytes[at] = if replacement == bytes[at] {
                if replacement == b'A' { b'B' } else { b'A' }
            } else {
                replacement
            };
        }
        // Delete one character.
        1 => {
            bytes.remove(at);
        }
        // Insert one character.
        2 => bytes.insert(at, B64URL[rng.below(B64URL.len())]),
        // Truncate.
        3 => bytes.truncate(at),
        // Swap two parts, or duplicate one.
        4 => {
            let parts: Vec<&str> = token.split('.').collect();
            if parts.len() < 3 {
                return format!("{token}.{token}");
            }
            let swapped = match rng.below(3) {
                0 => [parts[1], parts[0], parts[2]].join("."),
                1 => [parts[0], parts[1], parts[1]].join("."),
                _ => [parts[0], parts[1], parts[2], parts[2]].join("."),
            };
            return swapped;
        }
        // Flip one bit (may leave the base64url alphabet).
        5 => bytes[at] ^= 1 << rng.below(7),
        // Insert an interesting byte.
        6 => bytes.insert(at, INTERESTING[rng.below(INTERESTING.len())]),
        // Change the case of a letter, or replace a dot.
        _ => {
            if bytes[at].is_ascii_alphabetic() {
                bytes[at] ^= 0x20;
            } else {
                bytes[at] = b'A';
            }
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

#[tokio::test]
async fn random_headers_and_mutated_tokens_never_panic_and_never_pass() {
    let mut rng = Rng(seed());
    let rejections = Rejections::default();
    let calls = Calls::default();
    let layer = static_layer(&rejections);
    let token = valid_token();
    let mut tried = 0;

    // Arbitrary header bytes, half of them after a valid scheme.
    for _ in 0..3_000 {
        let len = rng.below(300);
        let mut value: Vec<u8> = (0..len)
            .map(|_| {
                if rng.below(3) == 0 {
                    INTERESTING[rng.below(INTERESTING.len())]
                } else if rng.below(100) == 0 {
                    rng.byte() // any byte, control characters included
                } else {
                    0x20 + rng.byte() % 0xe0 // printable ASCII, DEL and obs-text
                }
            })
            .collect();
        if rng.below(2) == 0 {
            value.splice(0..0, b"Bearer ".iter().copied());
        }
        let Ok(value) = HeaderValue::from_bytes(&value) else {
            continue; // bytes no HTTP implementation would deliver (CR, LF, NUL …)
        };
        let mut request = Request::new(String::new());
        request
            .headers_mut()
            .insert(http::header::AUTHORIZATION, value.clone());
        let response = send(&layer, &calls, request).await;
        assert_ne!(response.status(), StatusCode::OK, "{value:?}");
        // The refusal's fixed body, never anything of the value.
        assert_eq!(response.body(), rejections.last().body(), "{value:?}");
        tried += 1;
    }

    // Mutations of a valid token, applied one to three times.
    for _ in 0..3_000 {
        let mut mutant = token.clone();
        for _ in 0..=rng.below(3) {
            mutant = mutate(&mut rng, &mutant);
        }
        if mutant == token {
            continue;
        }
        let Ok(value) = HeaderValue::from_str(&format!("Bearer {mutant}")) else {
            continue;
        };
        let mut request = Request::new(String::new());
        request
            .headers_mut()
            .insert(http::header::AUTHORIZATION, value);
        let response = send(&layer, &calls, request).await;
        assert_ne!(response.status(), StatusCode::OK, "{mutant}");
        tried += 1;
    }

    assert_eq!(
        calls.count(),
        0,
        "a random or mutated input reached the service"
    );
    assert!(tried > 4_000, "only {tried} inputs were tried");
    assert_eq!(rejections.all().len(), tried);
    // The original still passes: the layer was not refusing everything.
    let response = send(&layer, &calls, common::bearer(&token)).await;
    assert_eq!(response.status(), StatusCode::OK);
}
