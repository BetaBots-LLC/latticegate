package latticegate_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"

	latticegate "github.com/BetaBots-LLC/latticegate/go"
)

// Sign a JWT and verify it: the algorithms, the issuer and the audience
// come from the verifier's configuration, never from the token.
func Example() {
	key, err := latticegate.GenerateKey(latticegate.MLDSA65)
	if err != nil {
		log.Fatal(err)
	}
	token, err := latticegate.Sign(key, map[string]any{
		"iss": "https://id.example.com",
		"sub": "user-123",
		"aud": "orders-api",
	}, nil)
	if err != nil {
		log.Fatal(err)
	}

	verifier, err := latticegate.NewVerifier(latticegate.VerifierConfig{
		Algorithms: []latticegate.Algorithm{latticegate.MLDSA65},
		Issuer:     "https://id.example.com",
		Audience:   []string{"orders-api"},
		Keys:       latticegate.NewJWKSet(key.PublicKey()),
	})
	if err != nil {
		log.Fatal(err)
	}
	verified, err := verifier.Verify(context.Background(), token)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(verified.Claims.Subject(), verified.Algorithm)
	// Output: user-123 ML-DSA-65
}

// Make a key: store the private JWK (its seed) in a secret store, and
// publish the public one.
func ExampleGenerateKey() {
	key, err := latticegate.GenerateKey(latticegate.MLDSA65)
	if err != nil {
		log.Fatal(err)
	}
	privateJWK, err := key.MarshalPrivateJWK() // a secret: never log it
	if err != nil {
		log.Fatal(err)
	}
	publicJWK, err := json.Marshal(key.PublicKey())
	if err != nil {
		log.Fatal(err)
	}

	again, err := latticegate.ParsePrivateJWK(privateJWK)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(again.KeyID() == key.KeyID(), len(publicJWK) > 2600, len(key.KeyID()))
	fmt.Println(key.Algorithm(), strings.HasSuffix(fmt.Sprint(key), "seed redacted}"))
	// Output:
	// true true 43
	// ML-DSA-65 true
}

// Every error has a stable code; match on it, never on the message.
func ExampleCodeOf() {
	key, _ := latticegate.GenerateKey(latticegate.MLDSA44)
	verifier, _ := latticegate.NewVerifier(latticegate.VerifierConfig{
		Algorithms: []latticegate.Algorithm{latticegate.MLDSA44},
		Issuer:     "https://id.example.com",
		Audience:   []string{"orders-api"},
		Keys:       latticegate.NewJWKSet(key.PublicKey()),
	})
	_, err := verifier.Verify(context.Background(), "not.a.token")
	switch latticegate.CodeOf(err) {
	case latticegate.CodeJWTMalformed:
		fmt.Println("malformed:", latticegate.KindOf(latticegate.CodeOf(err)))
	default:
		fmt.Println(err)
	}
	// Output: malformed: malformed
}
