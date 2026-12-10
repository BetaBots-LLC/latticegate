package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	latticegate "github.com/BetaBots-LLC/latticegate/go"
)

// The cases of crates/tower/src/bearer.rs (values_are_read_as_header_lines_are,
// accepts_the_rfc_6750_syntax, classifies_every_failure), with the npm
// package's classification where the two kits differ: two credentials
// joined by a comma are ERR_BEARER_MULTIPLE, and an over-long value is
// ERR_JWT_TOO_LARGE.
func TestBearerToken(t *testing.T) {
	for _, c := range []struct {
		values []string
		token  string
		code   latticegate.Code
	}{
		{nil, "", latticegate.CodeBearerMissing},
		{[]string{"Bearer abc"}, "abc", ""},
		{[]string{"Bearer abc", "Bearer abc"}, "", latticegate.CodeBearerMultiple},
		{[]string{"Bearer \xff"}, "", latticegate.CodeBearerMalformed},
		{[]string{"Bearer a\r\nb"}, "", latticegate.CodeBearerMalformed},
		{[]string{"Bearer abc.def.ghi"}, "abc.def.ghi", ""},
		{[]string{"bearer abc"}, "abc", ""},
		{[]string{"BEARER abc"}, "abc", ""},
		{[]string{"BeArEr abc"}, "abc", ""},
		{[]string{"Bearer   abc"}, "abc", ""},
		{[]string{"  Bearer abc \t"}, "abc", ""},
		{[]string{"Bearer a-b_c~d+e/f=="}, "a-b_c~d+e/f==", ""},
		{[]string{"Basic dXNlcjpwYXNz"}, "", latticegate.CodeBearerMissing},
		{[]string{"DPoP abc"}, "", latticegate.CodeBearerMissing},
		{[]string{"Bearerabc"}, "", latticegate.CodeBearerMissing},
		{[]string{""}, "", latticegate.CodeBearerMissing},
		{[]string{"Bearer"}, "", latticegate.CodeBearerMalformed},
		{[]string{"Bearer "}, "", latticegate.CodeBearerMalformed},
		{[]string{"Bearer a b"}, "", latticegate.CodeBearerMalformed},
		{[]string{"Bearer a\tb"}, "", latticegate.CodeBearerMalformed},
		{[]string{"Bearer\tabc"}, "", latticegate.CodeBearerMalformed},
		{[]string{"Bearer ==="}, "", latticegate.CodeBearerMalformed},
		{[]string{"Bearer a=b"}, "", latticegate.CodeBearerMalformed},
		{[]string{"Bearer a,b"}, "", latticegate.CodeBearerMalformed},
		{[]string{`Bearer token="abc"`}, "", latticegate.CodeBearerMalformed},
		{[]string{"Bearer \xe2\x82\xac"}, "", latticegate.CodeBearerMalformed},
		{[]string{"Basic dXNlcjpwYXNz, Bearer abc"}, "", latticegate.CodeBearerMultiple},
		{[]string{"Bearer abc, Bearer def"}, "", latticegate.CodeBearerMultiple},
		{[]string{"Bearer abc,bearer"}, "", latticegate.CodeBearerMultiple},
		{[]string{"Bearer abc,Bearerx"}, "", latticegate.CodeBearerMalformed},
		{[]string{"Bearer " + strings.Repeat("a", MaxAuthorizationLength)}, "", latticegate.CodeJWTTooLarge},
	} {
		token, err := BearerToken(c.values)
		if token != c.token || latticegate.CodeOf(err) != c.code {
			t.Errorf("%q: %q %v, want %q %s", c.values, token, err, c.token, c.code)
		}
	}
}

func testKeys(t *testing.T, alg latticegate.Algorithm) (*latticegate.PrivateKey, *latticegate.JWKSet) {
	t.Helper()
	key, err := latticegate.GenerateKey(alg)
	if err != nil {
		t.Fatal(err)
	}
	return key, latticegate.NewJWKSet(key.PublicKey())
}

func TestConfigurationMistakesFailAtStartUp(t *testing.T) {
	_, set := testKeys(t, latticegate.MLDSA65)
	_, set87 := testKeys(t, latticegate.MLDSA87)
	base := Config{Issuer: "https://id.example.com", Audience: []string{"orders-api"}, Keys: set}
	for name, change := range map[string]func(*Config){
		"no issuer":              func(c *Config) { c.Issuer = "" },
		"no audience":            func(c *Config) { c.Audience = nil },
		"both audiences":         func(c *Config) { c.AnyAudience = true },
		"no keys":                func(c *Config) { c.Keys = nil },
		"keys and a URL":         func(c *Config) { c.JWKSURI = "https://id.example.com/jwks" },
		"an http URL":            func(c *Config) { c.Keys = nil; c.JWKSURI = "http://id.example.com/jwks" },
		"algorithms and profile": func(c *Config) { c.Algorithms = []latticegate.Algorithm{"ML-DSA-65"}; c.Profile = "pq-web" },
		"a classical algorithm":  func(c *Config) { c.Algorithms = []latticegate.Algorithm{"RS256"} },
		"an unknown profile":     func(c *Config) { c.Profile = "pq_web" },
		"a scope with a space":   func(c *Config) { c.Scopes = []string{"orders read"} },
		"a scope with a quote":   func(c *Config) { c.Scopes = []string{`a"b`} },
		"ML-DSA-87 keys, pq-web": func(c *Config) { c.Keys = set87 },
		"a tolerance in millis":  func(c *Config) { c.ClockTolerance = 60_000 * time.Second },
	} {
		config := base
		change(&config)
		_, err := New(config)
		if code := latticegate.CodeOf(err); code != latticegate.CodeConfiguration && code != latticegate.CodeUnknownProfile {
			t.Errorf("%s: %v", name, err)
		}
	}
	config := base
	config.Keys = set87
	config.Profile = "cnsa2-strict"
	if _, err := New(config); err != nil {
		t.Errorf("ML-DSA-87 keys under cnsa2-strict: %v", err)
	}
}

func TestAnswersAndScopes(t *testing.T) {
	key, set := testKeys(t, latticegate.MLDSA44)
	var codes []latticegate.Code
	auth, err := New(Config{Issuer: "https://id.example.com", Audience: []string{"orders-api"}, Keys: set,
		Scopes: []string{"orders:read"}, OnError: func(err error, _ *http.Request) {
			codes = append(codes, latticegate.CodeOf(err))
			panic("a panicking hook changes nothing")
		}})
	if err != nil {
		t.Fatal(err)
	}
	handler := auth.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := FromContext(r.Context())
		if !ok {
			t.Error("no token in the context")
			return
		}
		_, _ = w.Write([]byte(token.Claims.Subject() + " " + strings.Join(token.Scopes, ",")))
	}))
	sign := func(claims map[string]any) string {
		claims["iss"], claims["aud"] = "https://id.example.com", "orders-api"
		token, err := latticegate.Sign(key, claims, &latticegate.SignOptions{Type: "at+jwt"})
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	for _, c := range []struct {
		token, body, challenge string
		status                 int
		code                   latticegate.Code
	}{
		{sign(map[string]any{"sub": "alice", "scope": "orders:read orders:write"}), "alice orders:read,orders:write", "", 200, ""},
		{sign(map[string]any{"sub": "alice", "scope": "orders:write"}), `"insufficient_scope"`, `Bearer error="insufficient_scope", scope="orders:read"`, 403, latticegate.CodeInsufficientScope},
		{sign(map[string]any{"sub": "alice", "scope": []string{"orders:read"}}), `"invalid_token"`, `Bearer error="invalid_token"`, 401, latticegate.CodeJWTInvalidClaim},
		{"abc", `"invalid_token"`, `Bearer error="invalid_token"`, 401, latticegate.CodeJWTMalformed},
	} {
		codes = nil
		request := httptest.NewRequest(http.MethodGet, "/orders", nil)
		request.Header.Set("Authorization", "Bearer "+c.token)
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		if recorder.Code != c.status || !strings.Contains(recorder.Body.String(), c.body) ||
			recorder.Header().Get("WWW-Authenticate") != c.challenge {
			t.Errorf("%d %s %v", recorder.Code, recorder.Body, recorder.Header())
		}
		if c.status != 200 && (recorder.Header().Get("Cache-Control") != "no-store" || len(codes) != 1 || codes[0] != c.code) {
			t.Errorf("%v %v", recorder.Header(), codes)
		}
	}
	failure := auth.Failure(latticegate.NewError(latticegate.CodeConfiguration, "x"))
	if failure.Status != 500 || string(failure.Body) != `{"error":"server_error","message":"Internal error."}` {
		t.Errorf("%+v", failure)
	}
	unavailable := auth.Failure(latticegate.NewError(latticegate.CodeJWKSInvalid, "x"))
	if unavailable.Status != 503 || unavailable.Header.Get("Retry-After") != "30" {
		t.Errorf("%+v", unavailable)
	}
}

func TestTheProfileIsEvaluatedPerDay(t *testing.T) {
	_, set := testKeys(t, latticegate.MLDSA65)
	day := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	auth, err := New(Config{Issuer: "https://id.example.com", Audience: []string{"orders-api"}, Keys: set,
		Now: func() time.Time { return day }})
	if err != nil {
		t.Fatal(err)
	}
	first, _ := auth.verifierFor(day)
	same, _ := auth.verifierFor(day.Add(time.Hour))
	next, _ := auth.verifierFor(day.Add(24 * time.Hour))
	if first != same || first != next || auth.day != "2026-12-05" {
		t.Errorf("the verifier was rebuilt although the profile's algorithms did not change")
	}
}
