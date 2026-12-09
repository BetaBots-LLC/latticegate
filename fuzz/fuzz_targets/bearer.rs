//! The `Authorization` header of latticegate-tower's `AuthLayer`: bearer
//! credential extraction (RFC 6750, Section 2.1; RFC 9110, Sections 5.5 and
//! 11.6.2) and the verification of the token it finds, through the public
//! Tower service and through `AuthLayer::authenticate_values`, the
//! framework-neutral entry point that latticegate-actix and the gRPC forms
//! use. Both reach the one parser, `crates/tower/src/bearer.rs`.
//!
//! Input: one byte that selects how many `Authorization` fields the request
//! has (byte % 3); for two, the next byte says where the rest is split.
//! The rest is the field value(s), as raw bytes. `authenticate_values` gets
//! every input; the Tower service only those that `http` accepts as header
//! values (no client of an `http` server can send the others).
//!
//! Checked beyond "no panic": an independent reading of the RFC grammar
//! here (one field; visible ASCII, space and tab; `Bearer`, any case;
//! `1*SP b64token`) predicts the layer's answer: no field is
//! `MissingCredentials` (401), another scheme is `OtherScheme` (401), a
//! malformed credential is `MalformedCredentials` (400), and a well-formed
//! token reaches the service (200) exactly when it is one of the fixed valid
//! tokens, and is otherwise `InvalidToken` (401).

#![no_main]

use std::convert::Infallible;
use std::future::{Ready, ready};
use std::sync::{Arc, LazyLock, Mutex};
use std::task::{Context, Poll};

use http::header::AUTHORIZATION;
use http::{HeaderValue, Request, Response, StatusCode};
use latticegate_fuzz_fixtures as fixtures;
use latticegate_tower::{AuthLayer, Rejection};
use libfuzzer_sys::fuzz_target;
use tower_layer::Layer as _;
use tower_service::Service;

/// The protected service: answers 200.
#[derive(Clone)]
struct Protected;

impl Service<Request<()>> for Protected {
    type Response = Response<()>;
    type Error = Infallible;
    type Future = Ready<Result<Response<()>, Infallible>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: Request<()>) -> Self::Future {
        ready(Ok(Response::new(())))
    }
}

struct Fixtures {
    layer: AuthLayer,
    last: Arc<Mutex<Option<Rejection>>>,
    valid: Vec<String>,
}

static FIXTURES: LazyLock<Fixtures> = LazyLock::new(|| {
    let last = Arc::new(Mutex::new(None));
    let hook = Arc::clone(&last);
    let layer = AuthLayer::builder()
        .verifier(fixtures::pq_verifier())
        .on_reject(move |rejection: &Rejection| {
            *hook.lock().expect("not poisoned") = Some(rejection.clone());
        })
        .build()
        .expect("a valid layer configuration");
    Fixtures {
        layer,
        last,
        valid: fixtures::access_tokens(),
    }
});

/// What the RFC grammar says about the request's `Authorization` fields.
#[derive(Debug)]
enum Expected<'a> {
    Missing,
    OtherScheme,
    Malformed,
    Token(&'a str),
}

fn is_b64token_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-._~+/".contains(&byte)
}

fn expected<'a>(values: &[&'a [u8]]) -> Expected<'a> {
    let value = match values {
        [] => return Expected::Missing,
        [one] => *one,
        // RFC 9110, Section 5.3: a singleton field sent twice is invalid.
        _ => return Expected::Malformed,
    };
    // RFC 9110, Section 5.5: VCHAR, SP and HTAB (obs-text is refused: no
    // b64token can contain it).
    if !value
        .iter()
        .all(|&byte| byte == b' ' || byte == b'\t' || (0x21..=0x7e).contains(&byte))
    {
        return Expected::Malformed;
    }
    let is_ows = |byte: &u8| *byte == b' ' || *byte == b'\t';
    let start = value.iter().position(|b| !is_ows(b)).unwrap_or(value.len());
    let end = value
        .iter()
        .rposition(|b| !is_ows(b))
        .map_or(start, |i| i + 1);
    let value = &value[start..end];
    let scheme_end = value.iter().position(is_ows).unwrap_or(value.len());
    let (scheme, rest) = value.split_at(scheme_end);
    if !scheme.eq_ignore_ascii_case(b"bearer") {
        return Expected::OtherScheme;
    }
    // RFC 6750, Section 2.1: "Bearer" 1*SP b64token, where
    // b64token = 1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"=".
    let spaces = rest.iter().take_while(|&&byte| byte == b' ').count();
    let token = &rest[spaces..];
    let body_end = token
        .iter()
        .position(|&byte| byte == b'=')
        .unwrap_or(token.len());
    let (body, padding) = token.split_at(body_end);
    if spaces == 0
        || body.is_empty()
        || !body.iter().copied().all(is_b64token_char)
        || !padding.iter().all(|&byte| byte == b'=')
    {
        return Expected::Malformed;
    }
    Expected::Token(core::str::from_utf8(token).expect("ASCII"))
}

fuzz_target!(|data: &[u8]| {
    let Some((&count, rest)) = data.split_first() else {
        return;
    };
    let values: Vec<&[u8]> = match count % 3 {
        0 => Vec::new(),
        1 => vec![rest],
        _ => {
            let Some((&at, rest)) = rest.split_first() else {
                return;
            };
            let (first, second) = rest.split_at(usize::from(at).min(rest.len()));
            vec![first, second]
        }
    };
    let f = &*FIXTURES;
    let expected = expected(&values);

    // The framework-neutral entry point, on the raw lines.
    *f.last.lock().expect("not poisoned") = None;
    let direct = fixtures::block_on(f.layer.authenticate_values(values.iter().copied()));
    let reported = f.last.lock().expect("not poisoned").take();
    let status = direct
        .as_ref()
        .map_or_else(Rejection::status, |_| StatusCode::OK);
    match &direct {
        Ok(_) => assert!(reported.is_none(), "{reported:?}"),
        Err(rejection) => assert_eq!(
            reported.as_ref().map(Rejection::code),
            Some(rejection.code()),
            "the hook gets the refusal that is returned"
        ),
    }
    check(&expected, &f.valid, &values, direct.err(), status);

    // The Tower service, on a request `http` can carry.
    let mut request = Request::new(());
    for value in &values {
        let Ok(value) = HeaderValue::from_bytes(value) else {
            return;
        };
        request.headers_mut().append(AUTHORIZATION, value);
    }
    *f.last.lock().expect("not poisoned") = None;
    let response = fixtures::block_on(f.layer.layer(Protected).call(request))
        .expect("the service cannot fail");
    let rejection = f.last.lock().expect("not poisoned").take();
    check(&expected, &f.valid, &values, rejection, response.status());
});

/// The answer the grammar predicts, given the refusal reported to the hook
/// (or returned) and the status of the answer.
fn check(
    expected: &Expected<'_>,
    valid: &[String],
    values: &[&[u8]],
    rejection: Option<Rejection>,
    status: StatusCode,
) {
    match expected {
        Expected::Missing => {
            assert!(
                matches!(rejection, Some(Rejection::MissingCredentials)),
                "{rejection:?}"
            );
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        Expected::OtherScheme => {
            assert!(
                matches!(rejection, Some(Rejection::OtherScheme)),
                "{rejection:?}"
            );
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        Expected::Malformed => {
            assert!(
                matches!(rejection, Some(Rejection::MalformedCredentials(_))),
                "{values:?}: {rejection:?}"
            );
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }
        Expected::Token(token) if valid.iter().any(|valid| valid == token) => {
            assert!(
                rejection.is_none(),
                "a valid token was refused: {rejection:?}"
            );
            assert_eq!(status, StatusCode::OK);
        }
        Expected::Token(token) => {
            assert!(
                matches!(rejection, Some(Rejection::InvalidToken(_))),
                "{token:?}: {rejection:?}"
            );
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
    }
}
