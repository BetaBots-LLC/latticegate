//! The RFC 8693 token endpoint: the npm package's `handler`, as a Tower
//! service for axum, hyper or any Tower stack.

use core::convert::Infallible;
use core::future::poll_fn;
use core::pin::pin;
use core::task::{Context, Poll};
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use bytes::Buf;
use futures_util::future::{Either, select};
use http::header::{
    ALLOW, AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, PRAGMA, RETRY_AFTER,
};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body::Body;
use tower_service::Service;

use super::error::{ErrorCode, ExchangeError, refuse};
use super::json::{json_string, quote};
use super::{
    ACCESS_TOKEN_TYPE, EXCHANGE_BODY_TIMEOUT, HookError, JWT_TOKEN_TYPE, MAX_EXCHANGE_BODY,
    TOKEN_EXCHANGE_GRANT, TokenExchange,
};
use crate::remote::BoxFuture;

/// An RFC 6749 (Section 5.2) error answer, as
/// [`TokenExchange::failure`] gives it: the status, the `error` code and a
/// generic `error_description` that never says more than the code (the
/// reason is the [`ExchangeError`]'s, for your log).
///
/// | Code | Status | `error` |
/// | --- | --- | --- |
/// | `ERR_EXCHANGE_REQUEST` | 400 (405 for a method other than `POST`, with `Allow: POST`) | `invalid_request` |
/// | `ERR_EXCHANGE_GRANT_TYPE` | 400 | `unsupported_grant_type` |
/// | `ERR_EXCHANGE_TARGET` | 400 | `invalid_target` |
/// | `ERR_EXCHANGE_SCOPE` | 400 | `invalid_scope` |
/// | `ERR_JWT_*`, `ERR_EXCHANGE_TOKEN_KIND`, `ERR_EXCHANGE_DENIED` | 400 | `invalid_request` (RFC 8693, Section 2.2.2) |
/// | `ERR_JWKS_*` | 503, with `Retry-After` | `temporarily_unavailable` |
/// | `ERR_CONFIGURATION`, `ERR_INTERNAL` | 500 | `server_error` |
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExchangeFailure {
    status: StatusCode,
    error: &'static str,
    retry_after: Option<u64>,
}

impl ExchangeFailure {
    /// The HTTP status.
    #[must_use]
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// The RFC 6749 `error` code, such as `"invalid_request"`.
    #[must_use]
    pub fn error(&self) -> &'static str {
        self.error
    }

    /// The `error_description`: generic, one per `error` code.
    #[must_use]
    pub fn error_description(&self) -> &'static str {
        description(self.error)
    }

    /// The `Retry-After` of a 503, in seconds.
    #[must_use]
    pub fn retry_after(&self) -> Option<u64> {
        self.retry_after
    }

    /// The answer: the status, `{"error", "error_description"}` as JSON,
    /// `Cache-Control: no-store`, `Pragma: no-cache`, and `Retry-After` for
    /// a 503.
    #[must_use]
    pub fn into_response(self) -> Response<String> {
        let body = format!(
            "{{\"error\":{},\"error_description\":{}}}",
            json_string(self.error),
            json_string(description(self.error))
        );
        let mut response = json_response(self.status, body);
        if let Some(seconds) = self.retry_after {
            response
                .headers_mut()
                .insert(RETRY_AFTER, HeaderValue::from(seconds));
        }
        response
    }
}

/// Generic descriptions: they never say more than the error code (RFC
/// 6749, Section 5.2 allows any text).
fn description(error: &str) -> &'static str {
    match error {
        "invalid_target" => "A token cannot be issued for the requested audience.",
        "invalid_scope" => "The requested scope is not allowed.",
        "unsupported_grant_type" => "Only token exchange is supported.",
        "temporarily_unavailable" => "Try again later.",
        "server_error" => "Internal error.",
        _ => "The request is not valid.",
    }
}

fn json_response(status: StatusCode, body: String) -> Response<String> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    response
}

fn request_error(message: impl Into<String>) -> ExchangeError {
    ExchangeError::new(ErrorCode::ExchangeRequest, message)
}

impl TokenExchange {
    /// The RFC 6749 answer for an error [`exchange`](Self::exchange)
    /// returned (RFC 8693, Section 2.2.2: a subject token that is invalid
    /// "for any reason" or "unacceptable based on policy" is
    /// `invalid_request`). See [`ExchangeFailure`] for the table.
    #[must_use]
    pub fn failure(&self, error: &ExchangeError) -> ExchangeFailure {
        let (status, name) = match error.code() {
            ErrorCode::ExchangeGrantType => (StatusCode::BAD_REQUEST, "unsupported_grant_type"),
            ErrorCode::ExchangeTarget => (StatusCode::BAD_REQUEST, "invalid_target"),
            ErrorCode::ExchangeScope => (StatusCode::BAD_REQUEST, "invalid_scope"),
            ErrorCode::ExchangeRequest => (StatusCode::BAD_REQUEST, "invalid_request"),
            code => match code.kind() {
                "unavailable" => (StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable"),
                "malformed" | "policy" | "signature" => {
                    (StatusCode::BAD_REQUEST, "invalid_request")
                }
                _ => (StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
            },
        };
        let retry_after = (status == StatusCode::SERVICE_UNAVAILABLE).then(|| {
            let wait = self.jwks.retry_after(self.jwks.now());
            (wait.as_secs() + u64::from(wait.subsec_nanos() > 0)).max(1)
        });
        ExchangeFailure {
            status,
            error: name,
            retry_after,
        }
    }

    /// Answers one request to the token endpoint: `POST`,
    /// `application/x-www-form-urlencoded` (`charset=utf-8` allowed), at
    /// most [`MAX_EXCHANGE_BODY`] bytes arriving within
    /// [`EXCHANGE_BODY_TIMEOUT`], with
    /// `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`,
    /// `subject_token`, `subject_token_type` ([`ACCESS_TOKEN_TYPE`] or
    /// [`JWT_TOKEN_TYPE`]), and optionally `audience`, `scope` and
    /// `requested_token_type` (only [`ACCESS_TOKEN_TYPE`]). Parameters it
    /// does not know are ignored and parameters without a value count as
    /// omitted (RFC 6749, Section 3.2); a parameter given twice is refused.
    /// It answers RFC 8693 (Section 2.2.1) with `access_token`,
    /// `issued_token_type`, `token_type`, `expires_in` and `scope` when one
    /// was granted, or an [`ExchangeFailure`]; always with `Cache-Control:
    /// no-store` and `Pragma: no-cache`. The reason for a refusal goes to
    /// [`on_error`](super::TokenExchangeBuilder::on_error), never to the
    /// client. The endpoint does not authenticate clients: the provider's
    /// token is the credential. Expose it to your own servers, over TLS.
    pub async fn handle<B>(&self, request: Request<B>) -> Response<String>
    where
        B: Body,
        B::Error: Into<HookError>,
    {
        let (parts, body) = request.into_parts();
        if parts.method != Method::POST {
            let error = request_error(format!(
                "the token endpoint takes POST only (RFC 6749, Section 3.2), got {}",
                quote(Some(&serde_json::Value::String(parts.method.to_string())))
            ));
            self.report(&error, Some(&parts));
            let mut response = ExchangeFailure {
                status: StatusCode::METHOD_NOT_ALLOWED,
                error: "invalid_request",
                retry_after: None,
            }
            .into_response();
            response
                .headers_mut()
                .insert(ALLOW, HeaderValue::from_static("POST"));
            return response;
        }
        let outcome = async {
            let params = self.read_form(&parts.headers, body).await?;
            let subject_token = params
                .get("subject_token")
                .map(String::as_str)
                .unwrap_or_default();
            self.run(
                subject_token,
                params.get("audience").map(String::as_str),
                params.get("scope").map(String::as_str),
            )
            .await
        }
        .await;
        match outcome {
            Ok(minted) => {
                let scope = minted
                    .scope
                    .as_deref()
                    .map(|scope| format!(",\"scope\":{}", json_string(scope)))
                    .unwrap_or_default();
                let body = format!(
                    "{{\"access_token\":{},\"issued_token_type\":{},\"token_type\":\"Bearer\",\
                     \"expires_in\":{}{scope}}}",
                    json_string(&minted.access_token),
                    json_string(ACCESS_TOKEN_TYPE),
                    minted.expires_in
                );
                json_response(StatusCode::OK, body)
            }
            Err(error) => {
                self.report(&error, Some(&parts));
                self.failure(&error).into_response()
            }
        }
    }

    /// Reads, bounds and parses the form body, and checks every parameter
    /// but `audience` and `scope`.
    async fn read_form<B>(
        &self,
        headers: &HeaderMap,
        body: B,
    ) -> Result<BTreeMap<String, String>, ExchangeError>
    where
        B: Body,
        B::Error: Into<HookError>,
    {
        if headers.contains_key(AUTHORIZATION) {
            return Err(request_error(
                "the request has an Authorization header: this endpoint does not authenticate \
                 clients; the provider's token goes in subject_token",
            ));
        }
        let content_type = joined(headers, &CONTENT_TYPE);
        if !content_type.as_deref().is_some_and(is_form_type) {
            return Err(request_error(format!(
                "the request's Content-Type is {}; a token request is \
                 application/x-www-form-urlencoded (RFC 6749, Section 3.2)",
                content_type.map_or_else(
                    || "missing".to_owned(),
                    |value| quote(Some(&serde_json::Value::String(value)))
                )
            )));
        }
        let body = self.read_body(headers, body).await?;
        let params = parse_form(&body)?;
        let Some(grant) = params.get("grant_type") else {
            return Err(request_error("the request has no grant_type"));
        };
        if grant != TOKEN_EXCHANGE_GRANT {
            return refuse(
                ErrorCode::ExchangeGrantType,
                format!(
                    "grant_type {} is not supported; this endpoint does token exchange only \
                     ({TOKEN_EXCHANGE_GRANT})",
                    quote(Some(&serde_json::Value::String(grant.clone())))
                ),
            );
        }
        if params.contains_key("resource") {
            return refuse(
                ErrorCode::ExchangeTarget,
                "the request names a resource; this exchange issues tokens for an audience only: \
                 name the service with audience",
            );
        }
        for name in ["actor_token", "actor_token_type"] {
            if params.contains_key(name) {
                return Err(request_error(format!(
                    "the request has {name}: delegation (RFC 8693, Section 1.1) is not supported; \
                     the token's subject is the provider token's"
                )));
            }
        }
        for name in ["client_secret", "client_assertion", "client_assertion_type"] {
            if params.contains_key(name) {
                return Err(request_error(format!(
                    "the request has {name}: this endpoint does not authenticate clients (the \
                     provider's token is the credential); remove it"
                )));
            }
        }
        if !params.contains_key("subject_token") {
            return Err(request_error("the request has no subject_token"));
        }
        let Some(subject_type) = params.get("subject_token_type") else {
            return Err(request_error("the request has no subject_token_type"));
        };
        if subject_type != ACCESS_TOKEN_TYPE && subject_type != JWT_TOKEN_TYPE {
            return Err(request_error(format!(
                "subject_token_type {} is not accepted; send {ACCESS_TOKEN_TYPE} (or \
                 {JWT_TOKEN_TYPE}, which a Firebase ID token is). ID tokens for a client are \
                 never exchanged",
                quote(Some(&serde_json::Value::String(subject_type.clone())))
            )));
        }
        if let Some(requested) = params.get("requested_token_type") {
            if requested != ACCESS_TOKEN_TYPE {
                return Err(request_error(format!(
                    "requested_token_type {} is not offered; the exchange issues \
                     {ACCESS_TOKEN_TYPE} only",
                    quote(Some(&serde_json::Value::String(requested.clone())))
                )));
            }
        }
        Ok(params)
    }

    /// The body as text: at most [`MAX_EXCHANGE_BODY`] bytes, counted
    /// while reading, within [`EXCHANGE_BODY_TIMEOUT`]; printable ASCII only.
    async fn read_body<B>(&self, headers: &HeaderMap, body: B) -> Result<String, ExchangeError>
    where
        B: Body,
        B::Error: Into<HookError>,
    {
        let too_large = || {
            request_error(format!(
                "the request body is larger than {MAX_EXCHANGE_BODY} bytes; a token request holds \
                 one provider token and a few short parameters"
            ))
        };
        let declared =
            joined(headers, &CONTENT_LENGTH).and_then(|value| value.trim().parse::<u64>().ok());
        if declared.is_some_and(|length| length > MAX_EXCHANGE_BODY as u64) {
            return Err(too_large());
        }
        let read = async {
            let mut body = pin!(body);
            let mut bytes: Vec<u8> = Vec::new();
            while let Some(frame) = poll_fn(|cx| body.as_mut().poll_frame(cx)).await {
                let frame = frame.map_err(|error| {
                    let reason: String = error.into().to_string().chars().take(80).collect();
                    request_error(format!(
                        "the request body could not be read ({reason}); the client may have gone \
                         away"
                    ))
                })?;
                if let Ok(mut data) = frame.into_data() {
                    if bytes.len() + data.remaining() > MAX_EXCHANGE_BODY {
                        return Err(too_large());
                    }
                    while data.has_remaining() {
                        let chunk = data.chunk();
                        bytes.extend_from_slice(chunk);
                        let length = chunk.len();
                        data.advance(length);
                    }
                }
            }
            Ok(bytes)
        };
        let deadline = self.timer().sleep(EXCHANGE_BODY_TIMEOUT);
        let bytes = match select(pin!(read), deadline).await {
            Either::Left((bytes, _)) => bytes?,
            Either::Right(((), _)) => {
                return Err(request_error(format!(
                    "the request body did not arrive within {} s",
                    EXCHANGE_BODY_TIMEOUT.as_secs()
                )));
            }
        };
        // A form body is printable ASCII: everything else is percent-encoded.
        if bytes.iter().any(|byte| !(0x21..=0x7e).contains(byte)) {
            return Err(request_error(
                "the request body has a byte that a form body never holds unencoded",
            ));
        }
        String::from_utf8(bytes).map_err(|_| request_error("the request body is not ASCII"))
    }

    /// The endpoint as a Tower service, for
    /// `Router::route_service("/oauth/token", exchange.into_endpoint())`.
    #[must_use]
    pub fn into_endpoint(self) -> TokenEndpoint {
        TokenEndpoint::new(Arc::new(self))
    }
}

/// Every field of `name`, joined with ", " as the Fetch API's
/// `Headers.get` does (so that two `Content-Type` fields are noticed), if
/// any; a value that is not visible ASCII is refused as a whole.
fn joined(headers: &HeaderMap, name: &http::HeaderName) -> Option<String> {
    let values: Vec<&HeaderValue> = headers.get_all(name).iter().collect();
    if values.is_empty() {
        return None;
    }
    let texts: Option<Vec<&str>> = values.iter().map(|value| value.to_str().ok()).collect();
    Some(texts.map_or_else(|| "\u{fffd}".to_owned(), |texts| texts.join(", ")))
}

/// `application/x-www-form-urlencoded`, with no parameter or
/// `charset=utf-8`, compared without case.
fn is_form_type(value: &str) -> bool {
    let (media, parameter) = match value.split_once(';') {
        Some((media, parameter)) => (media, Some(parameter)),
        None => (value, None),
    };
    if trimmed_lower(media) != "application/x-www-form-urlencoded" {
        return false;
    }
    parameter.is_none_or(|parameter| {
        let parameter = trimmed_lower(parameter);
        parameter == "charset=utf-8" || parameter == "charset=\"utf-8\""
    })
}

fn trimmed_lower(text: &str) -> String {
    text.trim_matches([' ', '\t']).to_ascii_lowercase()
}

/// `application/x-www-form-urlencoded` (RFC 6749, Appendix B), strictly:
/// pairs split on `&` only, each with `=`, `+` for a space, percent escapes
/// of UTF-8. A parameter given twice is refused (RFC 6749, Section 3.2),
/// `audience` as `invalid_target`. A parameter without a value is treated
/// as omitted; unknown parameters are kept here and ignored by the caller.
fn parse_form(body: &str) -> Result<BTreeMap<String, String>, ExchangeError> {
    let mut params = BTreeMap::new();
    // A set, as the npm package's: a body of thousands of distinct names
    // costs one lookup each.
    let mut seen: HashSet<String> = HashSet::new();
    if body.is_empty() {
        return Ok(params);
    }
    for pair in body.split('&') {
        let Some((name, value)) = pair.split_once('=').filter(|(name, _)| !name.is_empty()) else {
            return Err(request_error(
                "the request body has a parameter without a name or without =",
            ));
        };
        let name = decode_component(name)?;
        let value = decode_component(value)?;
        if seen.contains(name.as_str()) {
            return if name == "audience" {
                refuse(
                    ErrorCode::ExchangeTarget,
                    "the request names more than one audience; each token is for one service, so \
                     request one per token",
                )
            } else {
                Err(request_error(format!(
                    "the request has {} more than once (RFC 6749, Section 3.2)",
                    quote(Some(&serde_json::Value::String(name)))
                )))
            };
        }
        if !value.is_empty() {
            params.insert(name.clone(), value);
        }
        seen.insert(name);
    }
    Ok(params)
}

/// JavaScript's `decodeURIComponent`, after `+` becomes a space: percent
/// escapes of UTF-8 only.
fn decode_component(text: &str) -> Result<String, ExchangeError> {
    let bad = || request_error("the request body has a percent escape that is not UTF-8");
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'+' => {
                out.push(b' ');
                at += 1;
            }
            b'%' => {
                let hex = bytes.get(at + 1..at + 3).ok_or_else(bad)?;
                let high = char::from(hex[0]).to_digit(16).ok_or_else(bad)?;
                let low = char::from(hex[1]).to_digit(16).ok_or_else(bad)?;
                out.push(u8::try_from(high * 16 + low).map_err(|_| bad())?);
                at += 3;
            }
            byte => {
                out.push(byte);
                at += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| bad())
}

/// The token endpoint of a [`TokenExchange`] as a Tower service, for axum
/// (`Router::route_service`), hyper or any Tower stack: every request gets
/// [`TokenExchange::handle`]'s answer (405 for methods other than `POST`).
/// Cheap to clone: it shares one exchange.
///
/// ```
/// use axum::Router;
/// use latticegate_tower::ServeJwks;
/// use latticegate_tower::exchange::{TokenExchange, Upstream};
/// use latticegate_tower::jose::{Algorithm, SigningKey};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let exchange = TokenExchange::builder()
///     .upstream(
///         Upstream::preset("auth0")
///             .option("domain", "example.us.auth0.com")
///             .option("audience", "https://api.example.com")
///             .build()?,
///     )
///     .issuer("https://edge.example.com")
///     .key(SigningKey::generate(Algorithm::MlDsa65)?)
///     .audience("orders-api")
///     .build()?;
/// let jwks = ServeJwks::new(&exchange.jwk_set())?;
/// let app: Router = Router::new()
///     .route_service("/oauth/token", exchange.into_endpoint())
///     .route_service("/.well-known/jwks.json", jwks);
/// # let _ = app;
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct TokenEndpoint {
    exchange: Arc<TokenExchange>,
}

impl TokenEndpoint {
    /// The endpoint of `exchange`.
    #[must_use]
    pub fn new(exchange: Arc<TokenExchange>) -> Self {
        Self { exchange }
    }

    /// The exchange it answers with.
    #[must_use]
    pub fn exchange(&self) -> &TokenExchange {
        &self.exchange
    }
}

impl<B> Service<Request<B>> for TokenEndpoint
where
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<HookError>,
{
    type Response = Response<String>;
    type Error = Infallible;
    type Future = BoxFuture<Result<Response<String>, Infallible>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<B>) -> Self::Future {
        let exchange = Arc::clone(&self.exchange);
        Box::pin(async move { Ok(exchange.handle(request).await) })
    }
}

#[cfg(test)]
mod tests {
    use super::{decode_component, is_form_type, parse_form};

    #[test]
    fn form_types() {
        for ok in [
            "application/x-www-form-urlencoded",
            "Application/X-WWW-Form-URLEncoded",
            "application/x-www-form-urlencoded; charset=UTF-8",
            "application/x-www-form-urlencoded;charset=\"utf-8\"",
        ] {
            assert!(is_form_type(ok), "{ok}");
        }
        for bad in [
            "application/json",
            "application/x-www-form-urlencoded; charset=iso-8859-1",
            "application/x-www-form-urlencoded, application/json",
            "multipart/form-data; boundary=x",
        ] {
            assert!(!is_form_type(bad), "{bad}");
        }
    }

    #[test]
    fn form_decoding() {
        assert_eq!(decode_component("a+b%20c").expect("decoded"), "a b c");
        for bad in ["%zz", "%ff", "%C0%AF", "%", "%a"] {
            assert!(decode_component(bad).is_err(), "{bad}");
        }
        let params = parse_form("a=1&b=&c=x").expect("form");
        assert_eq!(params.get("a").map(String::as_str), Some("1"));
        assert!(!params.contains_key("b"));
        for bad in ["a=1&", "a=1&&b=2", "flag", "=1", "a=1&a=2", "a=1&%61=2"] {
            assert!(parse_form(bad).is_err(), "{bad}");
        }
    }
}
