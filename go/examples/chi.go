package examples

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/BetaBots-LLC/latticegate/go/middleware"
)

// ChiRouter protects every route of a chi router: chi takes net/http
// middleware as it is.
func ChiRouter(auth *middleware.Authenticator, orders http.Handler) http.Handler {
	r := chi.NewRouter()
	r.Use(auth.Handler)
	r.Handle("/api/orders", orders) // in the handler: middleware.FromContext(r.Context())
	return r
}
