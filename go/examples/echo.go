package examples

import (
	"net/http"

	"github.com/labstack/echo/v5"

	"github.com/BetaBots-LLC/latticegate/go/middleware"
)

// EchoRouter protects every route of an echo server: echo wraps net/http
// middleware.
func EchoRouter(auth *middleware.Authenticator, orders http.Handler) http.Handler {
	e := echo.New()
	e.Use(echo.WrapMiddleware(auth.Handler))
	e.Any("/api/orders", echo.WrapHandler(orders)) // in the handler: middleware.FromContext(c.Request().Context())
	return e
}
