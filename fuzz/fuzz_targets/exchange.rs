//! The token exchange of latticegate-tower (feature `exchange`, RFC 8693):
//! the code that reads attacker bytes before anything is authenticated.
//! The token endpoint's form body, the exchange's own JSON and base64url
//! readers, the provider presets' claim checks, and the classical
//! (RS256, ES256, EdDSA) verifier, with one exchange per preset configured
//! as the shared exchange cases configure it, each with a fixed JWK Set.
//!
//! Input: a mode byte, a byte that selects the preset, then
//!
//! - mode 0: a provider token, given to `TokenExchange::exchange`;
//! - mode 1: a form body, POSTed to the token endpoint
//!   (`TokenExchange::handle`) as `application/x-www-form-urlencoded`.
//!
//! Checked beyond "no panic": a provider token that is exchanged has the
//! signing input of a token in the exchange cases (a new one would need a
//! new classical signature from the case keys; this also covers ES256,
//! whose signatures are malleable), and the minted token verifies as an
//! ML-DSA access token of the edge; every refusal maps to an RFC 6749
//! answer; the endpoint answers 200 only with a minted token that verifies,
//! for a body that carries a known signing input.

#![no_main]

use std::collections::BTreeSet;
use std::sync::LazyLock;

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{Request, StatusCode};
use http_body_util::Full;
use latticegate_fuzz_fixtures::{self as fixtures, ExchangeSetup};
use latticegate_jose::{FixedClock, Issuer, Verifier, profile};
use latticegate_tower::exchange::ExchangeOptions;
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

struct Fixtures {
    setups: Vec<(ExchangeSetup, Verifier)>,
    known_inputs: BTreeSet<String>,
}

static FIXTURES: LazyLock<Fixtures> = LazyLock::new(|| {
    let now = fixtures::exchange_now();
    let setups = fixtures::exchange_setups()
        .into_iter()
        .map(|setup| {
            let verifier = Verifier::builder()
                .allow(profile::ML_DSA_ALL)
                .issuer(Issuer::new(setup.exchange.issuer()).key_set(setup.exchange.jwk_set()))
                .audience(setup.audience.clone())
                .require_type("at+jwt")
                .clock(FixedClock(now))
                .build()
                .expect("a verifier for the edge's tokens");
            (setup, verifier)
        })
        .collect();
    Fixtures {
        setups,
        known_inputs: fixtures::exchange_signing_inputs(),
    }
});

/// `%XX` and `+` decoded (lossily: invalid escapes stay as they are).
fn form_decode(body: &[u8]) -> String {
    let mut out = Vec::with_capacity(body.len());
    let mut i = 0;
    while i < body.len() {
        match body[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < body.len() => {
                let hex = core::str::from_utf8(&body[i + 1..i + 3]).ok();
                match hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                    Some(byte) => {
                        out.push(byte);
                        i += 2;
                    }
                    None => out.push(b'%'),
                }
            }
            byte => out.push(byte),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fuzz_target!(|data: &[u8]| {
    let [mode, which, input @ ..] = data else {
        return;
    };
    let f = &*FIXTURES;
    let (setup, verifier) = &f.setups[usize::from(*which) % f.setups.len()];
    if mode % 2 == 0 {
        let Ok(token) = core::str::from_utf8(input) else {
            return;
        };
        let options = ExchangeOptions::new().audience(setup.audience.clone());
        match fixtures::block_on(setup.exchange.exchange(token, &options)) {
            Ok(minted) => {
                assert!(
                    f.known_inputs.contains(fixtures::signing_input(token)),
                    "{}: exchanged a provider token with a new signing input: {token:?}",
                    setup.preset
                );
                verifier
                    .verify(&minted.access_token)
                    .expect("the minted token verifies");
            }
            Err(error) => {
                let failure = setup.exchange.failure(&error);
                assert!(
                    failure.status().is_client_error() || failure.status().is_server_error(),
                    "a refusal is answered with an error status"
                );
            }
        }
    } else {
        let request = Request::post("/oauth/token")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::copy_from_slice(input)))
            .expect("a valid request");
        let response = fixtures::block_on(setup.exchange.handle(request));
        if response.status() != StatusCode::OK {
            assert!(
                response.status().is_client_error() || response.status().is_server_error(),
                "an unexpected status {}",
                response.status()
            );
            return;
        }
        let body: Value = serde_json::from_str(response.body()).expect("a JSON answer");
        let token = body["access_token"].as_str().expect("an access_token");
        verifier.verify(token).expect("the minted token verifies");
        let decoded = form_decode(input);
        assert!(
            f.known_inputs
                .iter()
                .any(|known| decoded.contains(known.as_str())),
            "{}: the endpoint exchanged a provider token with a new signing input: {decoded:?}",
            setup.preset
        );
    }
});
