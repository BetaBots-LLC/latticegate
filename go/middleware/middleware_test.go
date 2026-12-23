package middleware

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"errors"
	latticegate "github.com/BetaBots-LLC/latticegate/go"
	"github.com/BetaBots-LLC/latticegate/go/internal/advice"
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
		// Two credentials are found before the first is read, as latticegate-tower does.
		{[]string{"Bearer\tabc, Bearer def"}, "", latticegate.CodeBearerMultiple},
		{[]string{"Basic x,\tBEARER\ty"}, "", latticegate.CodeBearerMultiple},
		{[]string{"Basic x, Digest y"}, "", latticegate.CodeBearerMissing},
		{[]string{"Basic x, Bearer, Basic y"}, "", latticegate.CodeBearerMultiple},
		{[]string{"Foo a=b, Bearer=c"}, "", latticegate.CodeBearerMissing},
		{[]string{"Basic " + strings.Repeat("a", MaxAuthorizationLength)}, "", latticegate.CodeJWTTooLarge},
		{[]string{"Bearer " + strings.Repeat("a", MaxAuthorizationLength)}, "", latticegate.CodeJWTTooLarge},
	} {
		token, err := BearerToken(c.values)
		checkAdvice(t, err)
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
		checkAdvice(t, err)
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

// An Auth that another handler builds is never taken for a verified token.
func TestAPlantedLookAlikeIsNotReturned(t *testing.T) {
	planted := &Auth{VerifiedToken: &latticegate.VerifiedToken{Claims: latticegate.Claims{"sub": "admin"}},
		Scopes: []string{"admin"}}
	request := httptest.NewRequest(http.MethodGet, "/orders", nil)
	request = request.WithContext(NewContext(request.Context(), planted))
	if auth, ok := FromContext(request.Context()); ok || auth != nil {
		t.Errorf("a planted Auth was returned: %+v", auth)
	}
	copied := *planted
	request = request.WithContext(NewContext(request.Context(), &copied))
	if _, ok := FromContext(request.Context()); ok {
		t.Error("a copy of a planted Auth was returned")
	}
	if _, ok := FromContext(context.Background()); ok {
		t.Error("an empty context returned a token")
	}
}

// New copies the slices of its configuration: a caller who changes them
// later changes nothing.
func TestConfigurationIsCopied(t *testing.T) {
	_, set := testKeys(t, latticegate.MLDSA65)
	audience := []string{"orders-api"}
	scopes := []string{"orders:read"}
	auth, err := New(Config{Issuer: "https://id.example.com", Audience: audience, Keys: set, Scopes: scopes})
	if err != nil {
		t.Fatal(err)
	}
	audience[0], scopes[0] = "billing-api", "admin"
	if auth.config.Audience[0] != "orders-api" || auth.scopes[0] != "orders:read" || auth.config.Scopes[0] != "orders:read" {
		t.Errorf("the configuration follows the caller's slices: %v %v", auth.config.Audience, auth.scopes)
	}
}

// Strings copied from a token into a message are cut and cleaned, and a
// long list is cut short.
func TestScopeMessagesAreSanitized(t *testing.T) {
	key, set := testKeys(t, latticegate.MLDSA65)
	var messages []string
	auth, err := New(Config{Issuer: "https://id.example.com", Audience: []string{"orders-api"}, Keys: set,
		Scopes: []string{"orders:read"}, OnError: func(err error, _ *http.Request) { messages = append(messages, err.Error()) }})
	if err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("x", 500) + "\u202e\x07"
	scopes := []string{long}
	for i := 0; i < 50; i++ {
		scopes = append(scopes, fmt.Sprintf("s%d", i))
	}
	token, err := latticegate.Sign(key, map[string]any{"iss": "https://id.example.com", "aud": "orders-api",
		"sub": "alice", "scope": strings.Join(scopes, " ")}, &latticegate.SignOptions{Type: "at+jwt"})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/orders", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	_, err = auth.Authenticate(request)
	if latticegate.CodeOf(err) != latticegate.CodeInsufficientScope || len(messages) != 1 {
		t.Fatalf("%v %v", err, messages)
	}
	message := messages[0]
	if strings.Contains(message, strings.Repeat("x", 65)) || strings.ContainsAny(message, "\u202e\x07") ||
		strings.Contains(message, "s49") || !strings.Contains(message, "and 43 more") {
		t.Errorf("the message is not cut and cleaned: %s", message)
	}
	checkAdvice(t, err)
}

// The answer when the issuer's fetched set holds no key of an allowed
// algorithm is 500 (ERR_CONFIGURATION), as the npm package's. It is part of
// the API (docs/versioning.md): latticegate-tower and the Python package
// answer 503, and docs/parity.md lists the difference.
func TestAFetchedSetWithNoUsableKeyIs500(t *testing.T) {
	key, set := testKeys(t, latticegate.MLDSA44)
	body, err := set.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	defer server.Close()
	var codes []latticegate.Code
	auth, err := New(Config{Issuer: "https://id.example.com", Audience: []string{"orders-api"}, JWKSURI: server.URL,
		Algorithms: []latticegate.Algorithm{latticegate.MLDSA87},
		OnError:    func(err error, _ *http.Request) { codes = append(codes, latticegate.CodeOf(err)) }})
	if err != nil {
		t.Fatal(err)
	}
	token, err := latticegate.Sign(key, map[string]any{"iss": "https://id.example.com", "aud": "orders-api", "sub": "u"},
		&latticegate.SignOptions{Type: "at+jwt"})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/orders", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	recorder := httptest.NewRecorder()
	auth.Handler(http.NotFoundHandler()).ServeHTTP(recorder, request)
	if recorder.Code != 500 || recorder.Header().Get("Retry-After") != "" || len(codes) != 1 ||
		codes[0] != latticegate.CodeConfiguration {
		t.Errorf("%d %v %v", recorder.Code, recorder.Header(), codes)
	}
}
