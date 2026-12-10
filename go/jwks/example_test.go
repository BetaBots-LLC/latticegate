package jwks_test

import (
	"context"
	"fmt"
	"log"
	"net/http/httptest"

	latticegate "github.com/BetaBots-LLC/latticegate/go"
	"github.com/BetaBots-LLC/latticegate/go/issuer"
	"github.com/BetaBots-LLC/latticegate/go/jwks"
)

// Fetch an issuer's JWK Set and verify its tokens with it. Here the issuer
// is a local server; in production its URL is https.
func Example() {
	key, _ := latticegate.GenerateKey(latticegate.MLDSA65)
	tokens, _ := issuer.New(issuer.Config{Issuer: "https://id.example.com", Audience: []string{"orders-api"}, Key: key})
	server := httptest.NewServer(tokens.JWKSHandler())
	defer server.Close()

	keys, err := jwks.New(server.URL+"/.well-known/jwks.json", nil)
	if err != nil {
		log.Fatal(err)
	}
	verifier, err := latticegate.NewVerifier(latticegate.VerifierConfig{
		Algorithms: []latticegate.Algorithm{latticegate.MLDSA65},
		Issuer:     "https://id.example.com",
		Audience:   []string{"orders-api"},
		Keys:       keys,
		Type:       issuer.AccessTokenType,
	})
	if err != nil {
		log.Fatal(err)
	}
	token, _ := tokens.Sign(issuer.Claims{Subject: "user-123"}, nil)
	verified, err := verifier.Verify(context.Background(), token)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(verified.Claims.Subject())
	// Output: user-123
}
