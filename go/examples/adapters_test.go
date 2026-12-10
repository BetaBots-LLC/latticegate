package examples

import (
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/BetaBots-LLC/latticegate/go/internal/adaptercases"
	"github.com/BetaBots-LLC/latticegate/go/middleware"
)

// The adapter kit's 57 request cases, against each adapter served by a
// real net/http server on a loopback socket.
func TestAdapters(t *testing.T) {
	gin.SetMode(gin.TestMode)
	file := adaptercases.Load(t, "../../vectors/adapter-cases/cases.json")
	for name, router := range map[string]func(*middleware.Authenticator, http.Handler) http.Handler{
		"chi":  ChiRouter,
		"gin":  GinRouter,
		"echo": EchoRouter,
	} {
		t.Run(name, func(t *testing.T) {
			// Run fails unless all adaptercases.KitCases (57) cases ran.
			adaptercases.Run(t, file, func(config middleware.Config, route http.Handler) http.Handler {
				auth, err := middleware.New(config)
				if err != nil {
					t.Fatal(err)
				}
				return router(auth, route)
			})
		})
	}
}
