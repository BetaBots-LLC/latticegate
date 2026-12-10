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
//! here predicts the layer's answer and its error code. RFC 9110: one field
//! line (Sections 5.3 and 11.6.2, `Authorization = credentials`); a value no
//! longer than the verifier's token limit and 64 bytes (Section 5.4);
//! visible ASCII, space and tab (Section 5.5); one credential, so no comma
//! followed by the word `Bearer` (Sections 5.3 and 11.6.2); the scheme
//! `Bearer`, any case (Section 11.1). RFC 6750, Section 2.1: `1*SP
//! b64token`. No field is `MissingCredentials` (401, `ERR_BEARER_MISSING`);
//! two field lines or two credentials are `ERR_BEARER_MULTIPLE` (400); a
//! value over the limit is `TokenTooLarge` (401, `ERR_JWT_TOO_LARGE`);
//! another scheme is `OtherScheme` (401, `ERR_BEARER_MISSING`); any other
//! malformed credential is `ERR_BEARER_MALFORMED` (400); and a well-formed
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
    type Response = Response<String>;
    type Error = Infallible;
    type Future = Ready<Result<Response<String>, Infallible>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: Request<()>) -> Self::Future {
        ready(Ok(Response::new(String::new())))
    }
}

struct Fixtures {
    layer: AuthLayer,
    last: Arc<Mutex<Option<Rejection>>>,
    valid: Vec<String>,
    /// The longest value the layer reads: the verifier's token limit and
    /// 64 bytes for the scheme.
    limit: usize,
}

static FIXTURES: LazyLock<Fixtures> = LazyLock::new(|| {
    let last = Arc::new(Mutex::new(None));
    let hook = Arc::clone(&last);
    let verifier = fixtures::pq_verifier();
    let limit = verifier.max_token_len() + 64;
    let layer = AuthLayer::builder()
        .verifier(verifier)
        .on_reject(move |rejection: &Rejection| {
            *hook.lock().expect("not poisoned") = Some(rejection.clone());
        })
        .build()
        .expect("a valid layer configuration");
    Fixtures {
        layer,
        last,
        valid: fixtures::access_tokens(),
        limit,
    }
});

/// What the RFC grammar says about the request's `Authorization` fields.
#[derive(Debug)]
enum Expected<'a> {
    Missing,
    /// Two field lines, or two credentials in one.
    Multiple,
    TooLarge,
    OtherScheme,
    Malformed,
    Token(&'a str),
}

fn is_b64token_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-._~+/".contains(&byte)
}

fn expected<'a>(values: &[&'a [u8]], limit: usize) -> Expected<'a> {
    let value = match values {
        [] => return Expected::Missing,
        [one] => *one,
        // RFC 9110, Section 5.3: a singleton field sent twice is invalid.
        _ => return Expected::Multiple,
    };
    // RFC 9110, Section 5.4: larger than the server reads.
    if value.len() > limit {
        return Expected::TooLarge;
    }
    // RFC 9110, Section 5.5: VCHAR, SP and HTAB (obs-text is refused: no
    // b64token can contain it).
    if !value
        .iter()
        .all(|&byte| byte == b' ' || byte == b'\t' || (0x21..=0x7e).contains(&byte))
    {
        return Expected::Malformed;
    }
    let is_ows = |byte: &u8| *byte == b' ' || *byte == b'\t';
    // RFC 9110, Section 11.6.2: one credential. Every piece after a comma
    // that starts, past its whitespace, with the word Bearer is a second
    // one (what Section 5.3 makes of two field lines).
    let second = value.split(|&byte| byte == b',').skip(1).any(|piece| {
        let word: &[u8] = &piece[piece.iter().take_while(|b| is_ows(b)).count()..];
        word.get(..6).is_some_and(|w| w.eq_ignore_ascii_case(b"bearer"))
            && word.get(6).is_none_or(is_ows)
    });
    if second {
        return Expected::Multiple;
    }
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
    let expected = expected(&values, f.limit);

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
        Expected::Multiple => {
            assert!(
                matches!(&rejection, Some(Rejection::MalformedCredentials(_)))
                    && rejection.as_ref().map(Rejection::code) == Some("ERR_BEARER_MULTIPLE"),
                "{values:?}: {rejection:?}"
            );
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }
        Expected::TooLarge => {
            assert!(
                matches!(
                    rejection,
                    Some(Rejection::InvalidToken(
                        latticegate_tower::jose::Error::TokenTooLarge { .. }
                    ))
                ),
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
                matches!(&rejection, Some(Rejection::MalformedCredentials(_)))
                    && rejection.as_ref().map(Rejection::code) == Some("ERR_BEARER_MALFORMED"),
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
