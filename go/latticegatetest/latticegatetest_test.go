package latticegatetest_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	latticegate "github.com/BetaBots-LLC/latticegate/go"
	"github.com/BetaBots-LLC/latticegate/go/issuer"
	"github.com/BetaBots-LLC/latticegate/go/latticegatetest"
	"github.com/BetaBots-LLC/latticegate/go/middleware"
)

// The test of a protected route, as an application writes it (the README
// shows this function).
func TestOrdersRoute(t *testing.T) {
	tokens := latticegatetest.NewIssuer(t, latticegatetest.Config{Audience: []string{"orders-api"}})
	config := tokens.MiddlewareConfig(t)
	config.Scopes = []string{"orders:read"}
	auth, err := middleware.New(config)
	if err != nil {
		t.Fatal(err)
	}
	orders := auth.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, _ := middleware.FromContext(r.Context())
		_, _ = io.WriteString(w, "orders of "+token.Claims.Subject())
	}))
	claims := issuer.Claims{Subject: "alice", Scope: "orders:read"}
	for name, c := range map[string]struct {
		token  string
		status int
	}{
		"valid":          {tokens.Token(t, claims), http.StatusOK},
		"expired":        {tokens.Token(t, claims, latticegatetest.Expired()), http.StatusUnauthorized},
		"other audience": {tokens.Token(t, claims, latticegatetest.ForWrongAudience()), http.StatusUnauthorized},
		"other issuer":   {tokens.Token(t, claims, latticegatetest.FromWrongIssuer()), http.StatusUnauthorized},
		"tampered":       {tokens.Token(t, claims, latticegatetest.Tampered()), http.StatusUnauthorized},
		"classical":      {tokens.Token(t, claims, latticegatetest.Classical()), http.StatusUnauthorized},
		"no scope":       {tokens.Token(t, issuer.Claims{Subject: "alice"}), http.StatusForbidden},
	} {
		request := httptest.NewRequest(http.MethodGet, "/orders", nil)
		request.Header.Set("Authorization", "Bearer "+c.token)
		response := httptest.NewRecorder()
		orders.ServeHTTP(response, request)
		if response.Code != c.status {
			t.Errorf("%s: %d, want %d", name, response.Code, c.status)
		}
	}
}

func TestEachFailureHasItsCode(t *testing.T) {
	tokens := latticegatetest.NewIssuer(t, latticegatetest.Config{Audience: []string{"orders-api"}})
	verifier, err := latticegate.NewVerifier(tokens.VerifierConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	claims := issuer.Claims{Subject: "alice"}
	for want, option := range map[latticegate.Code]latticegatetest.TokenOption{
		latticegate.CodeJWTExpired:             latticegatetest.Expired(),
		latticegate.CodeJWTAudienceMismatch:    latticegatetest.ForWrongAudience(),
		latticegate.CodeJWTUnknownIssuer:       latticegatetest.FromWrongIssuer(),
		latticegate.CodeJWTSignatureInvalid:    latticegatetest.Tampered(),
		latticegate.CodeJWTAlgorithmNotAllowed: latticegatetest.Classical(),
	} {
		_, err := verifier.Verify(context.Background(), tokens.Token(t, claims, option))
		if latticegate.CodeOf(err) != want {
			t.Errorf("%s: %v", want, err)
		}
	}
	verified, err := verifier.Verify(context.Background(), tokens.Token(t, claims))
	if err != nil || verified.Claims["latticegate_test_token"] != true {
		t.Errorf("a valid test token: %v", err)
	}
}

// A test issuer's token at a verifier built any other way is refused,
// even with the test issuer's own key.
func TestTestTokensAreRefusedEverywhereElse(t *testing.T) {
	tokens := latticegatetest.NewIssuer(t, latticegatetest.Config{Audience: []string{"orders-api"}})
	config := tokens.VerifierConfig(t)
	config.Keys = tokens.JWKSet()
	verifier, err := latticegate.NewVerifier(config)
	if err != nil {
		t.Fatal(err)
	}
	_, err = verifier.Verify(context.Background(), tokens.Token(t, issuer.Claims{Subject: "alice"}))
	if latticegate.CodeOf(err) != latticegate.CodeJWTTestToken {
		t.Errorf("%v", err)
	}
	production, err := issuer.New(issuer.Config{Issuer: "https://issuer.test", Audience: []string{"orders-api"},
		Key: mustKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	_, err = production.Sign(issuer.Claims{Subject: "alice", Extra: map[string]any{"latticegate_test_token": true}}, nil)
	if latticegate.CodeOf(err) != latticegate.CodeInvalidArgument {
		t.Errorf("a real issuer signed a test token: %v", err)
	}
}

func mustKey(t *testing.T) *latticegate.PrivateKey {
	key, err := latticegate.GenerateKey(latticegate.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestTransportServesOnlyTheJWKSet(t *testing.T) {
	tokens := latticegatetest.NewIssuer(t, latticegatetest.Config{Audience: []string{"orders-api"}})
	client := &http.Client{Transport: tokens.Transport()}
	response, err := client.Get(tokens.JWKSURI())
	if err != nil || response.StatusCode != 200 {
		t.Fatalf("%v", err)
	}
	set, _ := io.ReadAll(response.Body)
	if parsed, err := latticegate.ParseJWKSet(set); err != nil || parsed.Len() != 1 {
		t.Errorf("%s %v", set, err)
	}
	if _, err := client.Get("https://issuer.test/other"); err == nil {
		t.Error("another URL was served")
	}
}

// A handler's unit test, without a token or a middleware in front of it.
func TestWithAuth(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := middleware.FromContext(r.Context())
		if !ok {
			http.Error(w, "no token", http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, token.Claims.Subject()+" "+strings.Join(token.Scopes, ","))
	})
	request := latticegatetest.WithAuth(t, httptest.NewRequest(http.MethodGet, "/orders", nil),
		latticegate.Claims{"sub": "alice", "scope": "orders:read orders:write"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 || response.Body.String() != "alice orders:read,orders:write" {
		t.Errorf("%d %s", response.Code, response.Body)
	}
}
