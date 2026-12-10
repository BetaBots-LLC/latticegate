package middleware_test

import (
	"net/http"
	"testing"

	"github.com/BetaBots-LLC/latticegate/go/internal/adaptercases"
	"github.com/BetaBots-LLC/latticegate/go/middleware"
)

// The adapter kit's 48 request cases (vectors/adapter-cases/cases.json,
// exported from the npm package), against Handler on a real net/http
// server on a loopback socket.
func TestSharedAdapterCases(t *testing.T) {
	file := adaptercases.Load(t, "../../vectors/adapter-cases/cases.json")
	if len(file.Cases) != 48 {
		t.Errorf("%d cases; the kit has 48", len(file.Cases))
	}
	adaptercases.Run(t, file, func(config middleware.Config, route http.Handler) http.Handler {
		auth, err := middleware.New(config)
		if err != nil {
			t.Fatal(err)
		}
		return auth.Handler(route)
	})
}
