//! The axum extractor (feature `axum`).

use core::fmt;
use core::ops::Deref;

use axum_core::extract::FromRequestParts;
use axum_core::response::{IntoResponse, Response};
use http::request::Parts;
use latticegate_jose::Claims;

use crate::VerifiedToken;

/// The verified token of the request, for axum handlers behind
/// [`AuthLayer`](crate::AuthLayer).
///
/// ```
/// use latticegate_tower::Auth;
///
/// async fn orders(Auth(token): Auth) -> String {
///     format!("orders of {}", token.claims.sub.as_deref().unwrap_or("?"))
/// }
/// ```
///
/// `Auth<T>` reads a token whose claims were deserialized into `T`; the
/// layer must have been built with
/// [`claims::<T>()`](crate::AuthLayerBuilder::claims). If no matching layer
/// ran before the handler, extraction fails with [`MissingAuthLayer`]
/// (500): a configuration mistake, never a client's.
#[derive(Clone, Debug)]
pub struct Auth<C = Claims>(pub VerifiedToken<C>);

impl<C> Deref for Auth<C> {
    type Target = VerifiedToken<C>;

    fn deref(&self) -> &VerifiedToken<C> {
        &self.0
    }
}

impl<S, C> FromRequestParts<S> for Auth<C>
where
    S: Send + Sync,
    C: Clone + Send + Sync + 'static,
{
    type Rejection = MissingAuthLayer;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<VerifiedToken<C>>()
            .cloned()
            .map(Auth)
            .ok_or(MissingAuthLayer {
                claims_type: core::any::type_name::<C>(),
            })
    }
}

/// The [`Auth`] extractor ran without a matching [`AuthLayer`](crate::AuthLayer)
/// in front of the handler: the route is not protected, and the request is
/// not served.
///
/// The client gets [`server_error_response`](crate::server_error_response):
/// 500 with `Cache-Control: no-store` and the JSON body
/// `{"error":"server_error","message":"Internal error."}`, as from every
/// latticegate middleware: how the server is set up is none of its
/// business. The explanation (which claims type, and what to add) is this
/// value's `Display`, and the value itself is in the response extensions,
/// so a logging layer can report it:
/// `response.extensions().get::<MissingAuthLayer>()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MissingAuthLayer {
    claims_type: &'static str,
}

impl fmt::Display for MissingAuthLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "server misconfiguration: this handler extracts Auth<{}> but no AuthLayer verified \
             the request first; add .layer(auth_layer) to the Router after this route, and build \
             the layer with .claims::<{}>() if you use your own claims type",
            self.claims_type, self.claims_type
        )
    }
}

impl std::error::Error for MissingAuthLayer {}

impl IntoResponse for MissingAuthLayer {
    fn into_response(self) -> Response {
        let mut response: Response = crate::server_error_response();
        response.extensions_mut().insert(self);
        response
    }
}
