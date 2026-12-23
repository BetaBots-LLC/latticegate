//! The extractor, and the errors it answers with.

use core::fmt;
use core::future::{Future, ready};
use core::ops::Deref;
use core::pin::Pin;

use actix_web::dev::Payload;
use actix_web::http::StatusCode;
use actix_web::{Error, FromRequest, HttpMessage as _, HttpRequest, HttpResponse, ResponseError};
use latticegate_tower::jose::Claims;
use latticegate_tower::{AuthLayer, Rejection, VerifiedToken};
use serde::de::DeserializeOwned;

use crate::AuthMiddleware;
use crate::middleware::{answer, authenticate};

type LocalBoxFuture<T> = Pin<Box<dyn Future<Output = T>>>;

/// The token [`AuthMiddleware`] (or this crate's extractor) verified for this
/// request, and the layer that did. Only this crate can make one, so [`Auth`]
/// never takes a value that other middleware put into the request extensions
/// for a verified token.
pub(crate) struct Verified<C> {
    token: VerifiedToken<C>,
    by: AuthLayer<C>,
}

impl<C> Verified<C> {
    pub(crate) fn new(token: VerifiedToken<C>, by: AuthLayer<C>) -> Self {
        Self { token, by }
    }
}

/// The verified token of the request, for actix-web handlers.
///
/// ```
/// use latticegate_actix::Auth;
///
/// async fn orders(Auth(token): Auth) -> String {
///     format!("orders of {}", token.claims.sub.as_deref().unwrap_or("?"))
/// }
/// ```
///
/// Behind [`AuthMiddleware`], it hands over the token the middleware
/// verified; the handler runs only for a valid token. Without the
/// middleware, it verifies the request itself, with the middleware
/// registered as app data (`App::new().app_data(auth.clone())`), and a
/// refused request gets the middleware's answer ([`Refusal`]). Either way it
/// never takes a [`VerifiedToken`] that other middleware put into the
/// request extensions. With neither, extraction fails with
/// [`MissingAuthMiddleware`] (500): a configuration mistake, never a
/// client's.
///
/// With both, the nearest `app_data` always decides: if it holds another
/// [`AuthMiddleware`] than the one that verified the token (the same one is
/// that value or a clone of it, not a second one built from equal settings),
/// `Auth` verifies the request again with it and answers with its refusal.
/// So a scope that registers a stricter middleware as app data keeps its own
/// audience, keys and scopes under an application-wide `.wrap(..)`, and the
/// request has passed both. This compares middleware of the claims type `C`
/// that the handler asks for: app data built with another claims type is not
/// consulted.
///
/// `Auth<T>` reads a token whose claims were deserialized into `T`; build
/// the middleware with [`claims::<T>()`](crate::AuthMiddlewareBuilder::claims).
///
/// The extractor alone runs among the handler's extractors, after actix-web
/// has routed the request: put `Auth` first in the handler's arguments, so
/// that a refused request is answered before a body extractor (`Json`,
/// `Form` …) reads the body. The middleware refuses before any of that.
#[derive(Clone, Debug)]
pub struct Auth<C = Claims>(pub VerifiedToken<C>);

impl<C> Deref for Auth<C> {
    type Target = VerifiedToken<C>;

    fn deref(&self) -> &VerifiedToken<C> {
        &self.0
    }
}

impl<C> FromRequest for Auth<C>
where
    C: DeserializeOwned + Clone + Send + 'static,
{
    type Error = Error;
    type Future = LocalBoxFuture<Result<Self, Error>>;

    fn from_request(request: &HttpRequest, _payload: &mut Payload) -> Self::Future {
        let configured = request.app_data::<AuthMiddleware<C>>();
        if let Some(verified) = request.extensions().get::<Verified<C>>() {
            // Another policy's token is not enough: the nearest app data decides.
            if configured.is_none_or(|own| own.layer().is_same_layer(&verified.by)) {
                let token = verified.token.clone();
                return Box::pin(ready(Ok(Self(token))));
            }
        }
        let Some(middleware) = configured else {
            let missing = MissingAuthMiddleware {
                claims_type: core::any::type_name::<C>(),
            };
            return Box::pin(ready(Err(missing.into())));
        };
        let layer = middleware.layer().clone();
        let request = request.clone();
        Box::pin(async move {
            match authenticate(&layer, request.headers()).await {
                Ok(token) => {
                    let mut extensions = request.extensions_mut();
                    extensions.insert(Verified::new(token.clone(), layer));
                    extensions.insert(token.clone());
                    Ok(Self(token))
                }
                Err(rejection) => Err(Refusal(rejection).into()),
            }
        })
    }
}

/// A request the [`Auth`] extractor refused, used without
/// [`AuthMiddleware`] in front of the route: answered exactly as the
/// middleware answers (the status, `WWW-Authenticate` or `Retry-After`,
/// `Cache-Control: no-store`, the JSON body). The `Display` is the
/// rejection's, for your logs; the client never sees it.
#[derive(Debug)]
pub struct Refusal(pub Rejection);

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for Refusal {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

impl ResponseError for Refusal {
    fn status_code(&self) -> StatusCode {
        StatusCode::from_u16(self.0.status().as_u16()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
    }

    fn error_response(&self) -> HttpResponse {
        answer(&self.0)
    }
}

/// The [`Auth`] extractor ran with no [`AuthMiddleware`] for its claims type
/// in front of the handler and none registered as app data: the route is
/// not protected, and the request is not served.
///
/// The client gets 500 with `Cache-Control: no-store` and the JSON body
/// `{"error":"server_error","message":"Internal error."}`, as from every
/// latticegate middleware
/// ([`server_error_response`](latticegate_tower::server_error_response)):
/// how the server is set up is none of its business. The explanation (which claims type, and what to
/// add) is this value's `Display`; the value is in the response extensions,
/// so a logging middleware can report it:
/// `response.response().extensions().get::<MissingAuthMiddleware>()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MissingAuthMiddleware {
    claims_type: &'static str,
}

impl fmt::Display for MissingAuthMiddleware {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "server misconfiguration: this handler extracts Auth<{}> but no AuthMiddleware<{}> \
             verified the request and none is registered as app data; wrap the routes with \
             .wrap(auth.clone()), or register it with .app_data(auth.clone()), and build it with \
             .claims::<{}>() if you use your own claims type",
            self.claims_type, self.claims_type, self.claims_type
        )
    }
}

impl std::error::Error for MissingAuthMiddleware {}

impl ResponseError for MissingAuthMiddleware {
    fn status_code(&self) -> StatusCode {
        StatusCode::INTERNAL_SERVER_ERROR
    }

    fn error_response(&self) -> HttpResponse {
        let mut response = crate::middleware::server_error();
        response.extensions_mut().insert(*self);
        response
    }
}
