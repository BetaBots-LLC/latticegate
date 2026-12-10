package examples

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/BetaBots-LLC/latticegate/go/middleware"
)

// Gin is the middleware as a gin handler: it answers a refused request
// itself and puts the verified token in the request's context.
func Gin(auth *middleware.Authenticator) gin.HandlerFunc {
	return func(c *gin.Context) {
		token, err := auth.Authenticate(c.Request)
		if err != nil {
			auth.WriteFailure(c.Writer, err)
			c.Abort()
			return
		}
		c.Request = c.Request.WithContext(middleware.NewContext(c.Request.Context(), token))
		c.Next()
	}
}

// GinRouter protects every route of a gin engine.
func GinRouter(auth *middleware.Authenticator, orders http.Handler) http.Handler {
	r := gin.New()
	r.Use(Gin(auth))
	r.Any("/api/orders", gin.WrapH(orders)) // in the handler: middleware.FromContext(c.Request.Context())
	return r
}
