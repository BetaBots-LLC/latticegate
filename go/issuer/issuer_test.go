package issuer

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"errors"
	latticegate "github.com/BetaBots-LLC/latticegate/go"
	"github.com/BetaBots-LLC/latticegate/go/internal/advice"
)

func newKey(t *testing.T) *latticegate.PrivateKey {
	t.Helper()
	key, err := latticegate.GenerateKey(latticegate.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestIssuesAccessTokensThatVerify(t *testing.T) {
	key := newKey(t)
	now := time.Unix(1_767_225_600, 0)
	iss, err := New(Config{Issuer: "https://id.example.com", Audience: []string{"orders-api"}, Key: key,
		Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	token, err := iss.Sign(Claims{Subject: "user-123", Scope: "orders:read", ClientID: "web",
		Extra: map[string]any{"tenant": "acme"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := latticegate.NewVerifier(latticegate.VerifierConfig{
		Algorithms: []latticegate.Algorithm{latticegate.MLDSA65}, Issuer: "https://id.example.com",
		Audience: []string{"orders-api"}, Keys: iss.JWKSet(), Type: AccessTokenType, Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	verified, err := verifier.Verify(context.Background(), token)
	if err != nil {
		t.Fatal(err)
	}
	claims := verified.Claims
	jti, _ := claims.String("jti")
	exp, _ := claims.Int64("exp")
	iat, _ := claims.Int64("iat")
	if claims.Subject() != "user-123" || claims["scope"] != "orders:read" || claims["client_id"] != "web" ||
		claims["tenant"] != "acme" || len(jti) != 22 || iat != now.Unix() || exp != now.Unix()+300 ||
		verified.Header.Type != "at+jwt" {
		t.Errorf("%v %+v", claims, verified.Header)
	}
	other, _ := iss.Sign(Claims{Subject: "user-123"}, nil)
	otherVerified, _ := verifier.Verify(context.Background(), other)
	if otherJTI, _ := otherVerified.Claims.String("jti"); otherJTI == jti {
		t.Error("two tokens share a jti")
	}
}

func TestRefusesClaimsItSets(t *testing.T) {
	iss, err := New(Config{Issuer: "https://id.example.com", Audience: []string{"orders-api"}, Key: newKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"iss", "aud", "iat", "exp", "nbf", "jti", "sub", "scope", "client_id",
		"latticegate_test_token"} {
		_, err := iss.Sign(Claims{Subject: "a", Extra: map[string]any{name: "x"}}, nil)
		checkAdvice(t, err)
		if latticegate.CodeOf(err) != latticegate.CodeInvalidArgument || !strings.Contains(err.Error(), `"`+name+`"`) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, claims := range map[string]Claims{
		"no subject":     {},
		"leading space":  {Subject: "a", Scope: " orders:read"},
		"double space":   {Subject: "a", Scope: "a  b"},
		"a quote":        {Subject: "a", Scope: `a"b`},
		"non-ASCII":      {Subject: "a", Scope: "café"},
		"a huge claim":   {Subject: "a", Extra: map[string]any{"blob": strings.Repeat("x", 20_000)}},
		"a bad MarshalJ": {Subject: "a", Extra: map[string]any{"v": badJSON{}}},
	} {
		_, err := iss.Sign(claims, nil)
		checkAdvice(t, err)
		if latticegate.CodeOf(err) != latticegate.CodeInvalidArgument {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := iss.Sign(Claims{Subject: "a"}, &SignOptions{ExpiresIn: 25 * time.Hour}); err == nil {
		t.Error("a lifetime over a day was accepted")
	}
	if _, err := iss.Sign(Claims{Subject: "a"}, &SignOptions{Audience: "billing-api"}); err == nil {
		t.Error("an audience the issuer does not have was accepted")
	}
}

type badJSON struct{}

func (badJSON) MarshalJSON() ([]byte, error) { return []byte(`{"a":1,"a":2}`), nil }

func TestSeveralAudiences(t *testing.T) {
	iss, err := New(Config{Issuer: "https://id.example.com", Audience: []string{"orders-api", "billing-api"},
		Key: newKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := iss.Sign(Claims{Subject: "a"}, nil); latticegate.CodeOf(err) != latticegate.CodeInvalidArgument {
		t.Errorf("no audience chosen: %v", err)
	}
	if _, err := iss.Sign(Claims{Subject: "a"}, &SignOptions{Audience: "billing-api"}); err != nil {
		t.Error(err)
	}
}

func TestConfigurationAndRotation(t *testing.T) {
	key, next, previous := newKey(t), newKey(t), newKey(t)
	for name, config := range map[string]Config{
		"no issuer":         {Audience: []string{"a"}, Key: key},
		"no audience":       {Issuer: "https://id.example.com", Key: key},
		"audience twice":    {Issuer: "https://id.example.com", Audience: []string{"a", "a"}, Key: key},
		"no key":            {Issuer: "https://id.example.com", Audience: []string{"a"}},
		"lifetime too long": {Issuer: "https://id.example.com", Audience: []string{"a"}, Key: key, ExpiresIn: 48 * time.Hour},
		"key published twice": {Issuer: "https://id.example.com", Audience: []string{"a"}, Key: key,
			NextKeys: []*latticegate.PublicKey{key.PublicKey()}},
	} {
		_, err := New(config)
		checkAdvice(t, err)
		if latticegate.CodeOf(err) != latticegate.CodeConfiguration {
			t.Errorf("%s: %v", name, err)
		}
	}
	iss, err := New(Config{Issuer: "https://id.example.com", Audience: []string{"a"}, Key: key,
		NextKeys: []*latticegate.PublicKey{next.PublicKey()}, PreviousKeys: []*latticegate.PublicKey{previous.PublicKey()}})
	if err != nil {
		t.Fatal(err)
	}
	keys := iss.JWKSet().Keys()
	if len(keys) != 3 || keys[0].KeyID() != key.KeyID() || keys[1].KeyID() != next.KeyID() ||
		keys[2].KeyID() != previous.KeyID() {
		t.Errorf("the JWK Set is not signing, next, previous: %v", keys)
	}
	recorder := httptest.NewRecorder()
	iss.JWKSHandler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil))
	if recorder.Code != 200 || recorder.Header().Get("Cache-Control") != "public, max-age=300" ||
		recorder.Header().Get("Content-Type") != "application/json; charset=utf-8" ||
		recorder.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("%d %v", recorder.Code, recorder.Header())
	}
	var document struct {
		Keys []map[string]string `json:"keys"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &document); err != nil || len(document.Keys) != 3 {
		t.Errorf("%s %v", recorder.Body, err)
	}
	for _, entry := range document.Keys {
		if _, ok := entry["priv"]; ok {
			t.Error("the JWK Set holds a private key")
		}
	}
	post := httptest.NewRecorder()
	iss.JWKSHandler().ServeHTTP(post, httptest.NewRequest(http.MethodPost, "/", nil))
	if post.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", post.Code)
	}
}

// checkAdvice holds every message to AGENTS.md rule 7: what went wrong,
// then what to do next.
func checkAdvice(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	var e *latticegate.Error
	if !errors.As(err, &e) {
		t.Errorf("not a *latticegate.Error: %v", err)
		return
	}
	advice.Check(t, e.Message)
}

// Zero values fail at construction with an error, not with a panic later.
func TestZeroKeysAreRefused(t *testing.T) {
	for name, config := range map[string]Config{
		"a zero PrivateKey": {Issuer: "https://id.example.com", Audience: []string{"a"}, Key: &latticegate.PrivateKey{}},
		"a zero next key": {Issuer: "https://id.example.com", Audience: []string{"a"}, Key: newKey(t),
			NextKeys: []*latticegate.PublicKey{{}}},
		"a nil previous key": {Issuer: "https://id.example.com", Audience: []string{"a"}, Key: newKey(t),
			PreviousKeys: []*latticegate.PublicKey{nil}},
	} {
		_, err := New(config)
		checkAdvice(t, err)
		if latticegate.CodeOf(err) != latticegate.CodeConfiguration {
			t.Errorf("%s: %v", name, err)
		}
	}
	headers := JWKSHeaders()
	headers["Cache-Control"] = "no-store"
	if JWKSHeaders()["Cache-Control"] != "public, max-age=300" {
		t.Error("JWKSHeaders hands out the map the handler reads")
	}
}
