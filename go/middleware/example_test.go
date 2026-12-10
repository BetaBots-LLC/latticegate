package middleware_test

import (
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"

	latticegate "github.com/BetaBots-LLC/latticegate/go"
	"github.com/BetaBots-LLC/latticegate/go/issuer"
	"github.com/BetaBots-LLC/latticegate/go/middleware"
)

// Protect a route: a request reaches it only with a valid access token
// that grants orders:read, and the verified token is in its context.
func Example() {
	// The issuer (in production another service, or your sign-in route).
	key, err := latticegate.GenerateKey(latticegate.MLDSA65)
	if err != nil {
		log.Fatal(err)
	}
	tokens, err := issuer.New(issuer.Config{
		Issuer:   "https://id.example.com",
		Audience: []string{"orders-api"},
		Key:      key,
	})
	if err != nil {
		log.Fatal(err)
	}

	// The API.
	auth, err := middleware.New(middleware.Config{
		Issuer:   "https://id.example.com",
		Audience: []string{"orders-api"},
		Keys:     tokens.JWKSet(), // in production: JWKSURI: "https://id.example.com/.well-known/jwks.json"
		Scopes:   []string{"orders:read"},
	})
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/orders", auth.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, _ := middleware.FromContext(r.Context())
		fmt.Fprintf(w, "orders of %s", token.Claims.Subject())
	})))

	// A request with a token, and one without.
	token, err := tokens.Sign(issuer.Claims{Subject: "user-123", Scope: "orders:read"}, nil)
	if err != nil {
		log.Fatal(err)
	}
	for _, header := range []string{"Bearer " + token, ""} {
		request := httptest.NewRequest(http.MethodGet, "/orders", nil)
		if header != "" {
			request.Header.Set("Authorization", header)
		}
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, request)
		fmt.Println(response.Code, response.Header().Get("WWW-Authenticate"), response.Body)
	}
	// Output:
	// 200  orders of user-123
	// 401 Bearer {"error":"unauthorized","message":"Authentication required."}
}

// Log every refusal with its stable code; the client learns nothing more
// than the status and the generic body.
func ExampleConfig_onError() {
	key, _ := latticegate.GenerateKey(latticegate.MLDSA65)
	auth, err := middleware.New(middleware.Config{
		Issuer:   "https://id.example.com",
		Audience: []string{"orders-api"},
		Keys:     latticegate.NewJWKSet(key.PublicKey()),
		OnError: func(err error, r *http.Request) {
			fmt.Println("refused", r.URL.Path, latticegate.CodeOf(err))
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/orders", nil)
	request.Header.Set("Authorization", "Bearer not-a-token")
	response := httptest.NewRecorder()
	auth.Handler(http.NotFoundHandler()).ServeHTTP(response, request)
	fmt.Println(response.Code, response.Header().Get("WWW-Authenticate"))
	// Output:
	// refused /orders ERR_JWT_MALFORMED
	// 401 Bearer error="invalid_token"
}
