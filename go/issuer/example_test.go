package issuer_test

import (
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"

	latticegate "github.com/BetaBots-LLC/latticegate/go"
	"github.com/BetaBots-LLC/latticegate/go/issuer"
)

// Issue access tokens, and publish the JWK Set that verifies them. In
// production the key comes from a secret store:
// latticegate.ParsePrivateJWK([]byte(os.Getenv("ISSUER_PRIVATE_JWK"))).
func Example() {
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
	token, err := tokens.Sign(issuer.Claims{Subject: "user-123", Scope: "orders:read"}, nil)
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("GET /.well-known/jwks.json", tokens.JWKSHandler())

	response := httptest.NewRecorder()
	mux.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil))
	fmt.Println(strings.Count(token, "."), response.Code, response.Header().Get("Cache-Control"))
	// Output: 2 200 public, max-age=300
}

// Rotate the signing key: publish the next key before its first token,
// and keep the previous one until its last token has expired.
func Example_rotation() {
	current, _ := latticegate.GenerateKey(latticegate.MLDSA65)
	next, _ := latticegate.GenerateKey(latticegate.MLDSA65)
	tokens, err := issuer.New(issuer.Config{
		Issuer:   "https://id.example.com",
		Audience: []string{"orders-api"},
		Key:      current,
		NextKeys: []*latticegate.PublicKey{next.PublicKey()},
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(tokens.JWKSet().Len())
	// Output: 2
}
