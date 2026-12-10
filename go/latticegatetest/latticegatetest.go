// Package latticegatetest is the test helper of the Go module, the
// counterpart of the npm package's latticegate/testing and
// latticegate-tower's testing feature: a test issuer with a fresh ML-DSA
// key that exists only in memory, tokens marked with
// latticegate_test_token: true, valid ones and the failures worth testing
// (expired beyond any tolerance, another audience, another issuer, claims
// changed after signing, a classical algorithm), and the configuration of
// the one verifier that accepts them: MiddlewareConfig and VerifierConfig.
// Every other verifier refuses its tokens (ERR_JWT_TEST_TOKEN), so a test
// issuer wired into production code by mistake lets nothing in.
//
// Every function takes the test's testing.TB and fails the test on a
// mistake, as test helpers do; it runs only in a test binary.
package latticegatetest

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	latticegate "github.com/BetaBots-LLC/latticegate/go"
	"github.com/BetaBots-LLC/latticegate/go/internal/testmark"
	"github.com/BetaBots-LLC/latticegate/go/issuer"
	"github.com/BetaBots-LLC/latticegate/go/jwks"
	"github.com/BetaBots-LLC/latticegate/go/middleware"
)

// DefaultIssuer is the iss of a test issuer's tokens when Config.Issuer is
// empty.
const DefaultIssuer = "https://issuer.test"

// WrongAudience is the aud of a token made with the WrongAudience option.
const WrongAudience = "latticegate-test-wrong-audience"

// Config configures a test issuer.
type Config struct {
	// Issuer is the iss of its tokens: an https URL (http for a loopback
	// host); DefaultIssuer when empty. Its JWK Set is served (by Transport)
	// at <Issuer>/.well-known/jwks.json.
	Issuer string
	// Audience lists the audiences of its tokens. Required.
	Audience []string
	// Algorithm is the algorithm of its key; ML-DSA-65 when empty.
	Algorithm latticegate.Algorithm
}

// Issuer is a test issuer.
type Issuer struct {
	issuer    string
	audience  []string
	algorithm latticegate.Algorithm
	jwksURI   string
	base      *issuer.Issuer
	others    map[string]*issuer.Issuer
	set       []byte
	key       *latticegate.PrivateKey
}

// NewIssuer makes a test issuer with a fresh key. It refuses to run
// outside a test binary: testing.Testing() must report true, which it does
// only in a binary that go test built. The refusal fails t and then panics,
// so that a testing.TB whose Fatal returns cannot carry on.
func NewIssuer(t testing.TB, config Config) *Issuer {
	t.Helper()
	refuseOutsideTests(t)
	name := config.Issuer
	if name == "" {
		name = DefaultIssuer
	}
	parsed, err := url.Parse(name)
	if err != nil || parsed.User != nil || parsed.Host == "" ||
		!(parsed.Scheme == "https" || parsed.Scheme == "http" && isLoopback(parsed.Hostname())) {
		t.Fatalf("latticegatetest: Config.Issuer %q must be an https URL (http only for localhost, 127.0.0.0/8 or "+
			"[::1]), such as \"https://id.example.com\"", name)
	}
	if len(config.Audience) == 0 {
		t.Fatal("latticegatetest: Config.Audience is required, such as []string{\"orders-api\"}")
	}
	algorithm := config.Algorithm
	if algorithm == "" {
		algorithm = latticegate.MLDSA65
	}
	key, err := latticegate.GenerateKey(algorithm)
	if err != nil {
		t.Fatalf("latticegatetest: %v", err)
	}
	newSigner := func(iss string, audience []string) *issuer.Issuer {
		signer, err := issuer.New(issuer.Config{Issuer: iss, Audience: audience, Key: key})
		if err != nil {
			t.Fatalf("latticegatetest: %v", err)
		}
		// Only these issuers may put the test marker in a token.
		testmark.MarkIssuer(signer)
		return signer
	}
	base := newSigner(name, config.Audience)
	set, err := base.JWKSet().MarshalJSON()
	if err != nil {
		t.Fatalf("latticegatetest: %v", err)
	}
	return &Issuer{
		issuer:    name,
		audience:  append([]string(nil), config.Audience...),
		algorithm: algorithm,
		jwksURI:   strings.TrimRight(name, "/") + "/.well-known/jwks.json",
		base:      base,
		others: map[string]*issuer.Issuer{
			"audience": newSigner(name, []string{WrongAudience}),
			"issuer":   newSigner(strings.TrimRight(name, "/")+"/wrong-issuer", config.Audience),
		},
		set: set,
		key: key,
	}
}

const outsideTests = "latticegatetest runs only in a test binary (built by go test): anything that trusts a test " +
	"issuer accepts tokens that whoever runs this code can mint; use package issuer for a real issuer"

func refuseOutsideTests(t testing.TB) {
	if !testing.Testing() {
		t.Fatal(outsideTests)
		panic(outsideTests)
	}
}

func isLoopback(host string) bool {
	return host == "localhost" || host == "::1" || strings.HasPrefix(host, "127.")
}

// IssuerName returns the iss of its tokens.
func (i *Issuer) IssuerName() string { return i.issuer }

// Audience returns its audiences.
func (i *Issuer) Audience() []string { return append([]string(nil), i.audience...) }

// Algorithm returns the algorithm of its key.
func (i *Issuer) Algorithm() latticegate.Algorithm { return i.algorithm }

// KeyID returns the kid of its tokens.
func (i *Issuer) KeyID() string { return i.key.KeyID() }

// JWKSURI returns <Issuer>/.well-known/jwks.json, where Transport serves
// its JWK Set.
func (i *Issuer) JWKSURI() string { return i.jwksURI }

// JWKSet returns its public key.
func (i *Issuer) JWKSet() *latticegate.JWKSet { return i.base.JWKSet() }

// TokenOption asks for a token that fails in one way, or sets its lifetime.
type TokenOption struct {
	fault     string
	expiresIn time.Duration
}

// Expired: a token that expired an hour ago, past any clock tolerance.
func Expired() TokenOption { return TokenOption{fault: "expired"} }

// ForWrongAudience: a token for another audience (WrongAudience).
func ForWrongAudience() TokenOption { return TokenOption{fault: "audience"} }

// FromWrongIssuer: a token whose iss is <Issuer>/wrong-issuer.
func FromWrongIssuer() TokenOption { return TokenOption{fault: "issuer"} }

// Tampered: a token whose sub was changed after signing.
func Tampered() TokenOption { return TokenOption{fault: "tampered"} }

// Classical: a token whose header names RS256, with random bytes for a
// signature.
func Classical() TokenOption { return TokenOption{fault: "classical"} }

// ExpiresIn sets the token's lifetime (default five minutes).
func ExpiresIn(d time.Duration) TokenOption { return TokenOption{expiresIn: d} }

// Token signs an access token of the test issuer with claims, marked as a
// test token, or a token that fails in the one way an option asks for.
func (i *Issuer) Token(t testing.TB, claims issuer.Claims, options ...TokenOption) string {
	t.Helper()
	var fault string
	var expiresIn time.Duration
	for _, option := range options {
		if option.fault != "" {
			if fault != "" {
				t.Fatalf("latticegatetest: the options ask for two failures (%s and %s) in one token; a verifier "+
					"reports only the first, so ask for one per token", fault, option.fault)
			}
			fault = option.fault
		}
		if option.expiresIn != 0 {
			expiresIn = option.expiresIn
		}
	}
	if _, set := claims.Extra[testmark.Claim]; set {
		t.Fatalf("latticegatetest: Claims.Extra[%q] is set by the test issuer on every token; leave it out", testmark.Claim)
	}
	extra := make(map[string]any, len(claims.Extra)+1)
	for name, value := range claims.Extra {
		extra[name] = value
	}
	extra[testmark.Claim] = true
	claims.Extra = extra
	signer := i.base
	sign := &issuer.SignOptions{ExpiresIn: expiresIn}
	switch fault {
	case "expired":
		lifetime := expiresIn
		if lifetime == 0 {
			lifetime = i.base.ExpiresIn()
		}
		sign.IssuedAt = time.Now().Add(-lifetime - time.Hour)
	case "audience", "issuer":
		signer = i.others[fault]
	}
	if len(signer.Audience()) > 1 {
		sign.Audience = signer.Audience()[0]
	}
	token, err := signer.Sign(claims, sign)
	if err != nil {
		t.Fatalf("latticegatetest: %v", err)
	}
	switch fault {
	case "tampered":
		return tamper(t, token)
	case "classical":
		return classical(t, token)
	}
	return token
}

func parts(t testing.TB, token string) (header map[string]any, payload map[string]any, signature string) {
	t.Helper()
	segments := strings.Split(token, ".")
	decode := func(text string) map[string]any {
		raw, err := latticegate.DecodeBase64URL(text)
		if err != nil {
			t.Fatalf("latticegatetest: %v", err)
		}
		var out map[string]any
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		if err := decoder.Decode(&out); err != nil {
			t.Fatalf("latticegatetest: %v", err)
		}
		return out
	}
	return decode(segments[0]), decode(segments[1]), segments[2]
}

func encode(t testing.TB, value any) string {
	t.Helper()
	text, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("latticegatetest: %v", err)
	}
	return latticegate.EncodeBase64URL(text)
}

func tamper(t testing.TB, token string) string {
	segments := strings.Split(token, ".")
	_, payload, signature := parts(t, token)
	sub, _ := payload["sub"].(string)
	payload["sub"] = sub + "-tampered"
	return segments[0] + "." + encode(t, payload) + "." + signature
}

func classical(t testing.TB, token string) string {
	header, payload, _ := parts(t, token)
	signature := make([]byte, 256)
	_, _ = rand.Read(signature)
	return encode(t, map[string]any{"alg": "RS256", "typ": "at+jwt", "kid": header["kid"]}) + "." +
		encode(t, payload) + "." + latticegate.EncodeBase64URL(signature)
}

// Transport serves the test issuer's JWK Set at JWKSURI (GET and HEAD)
// and refuses every other request: give it to a jwks.RemoteSet
// (jwks.Options.Transport) under test.
func (i *Issuer) Transport() http.RoundTripper { return transport{i} }

type transport struct{ i *Issuer }

// RoundTrip answers a GET or HEAD of the JWK Set URL, and refuses anything else.
func (tr transport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Body != nil {
		_ = request.Body.Close()
	}
	target := *request.URL
	target.RawQuery, target.Fragment = "", ""
	if request.URL.String() != tr.i.jwksURI || (request.Method != http.MethodGet && request.Method != http.MethodHead) {
		return nil, latticegate.NewError(latticegate.CodeConfiguration, "the test issuer's transport serves only GET "+
			tr.i.jwksURI+", and was asked for "+request.Method+" "+target.String()+"; configure the verifier under "+
			"test with this issuer's MiddlewareConfig or VerifierConfig")
	}
	header := http.Header{}
	for name, value := range issuer.JWKSHeaders() {
		header.Set(name, value)
	}
	body := tr.i.set
	if request.Method == http.MethodHead {
		body = nil
	}
	return &http.Response{
		StatusCode:    http.StatusOK,
		Status:        "200 OK",
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        header,
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       request,
	}, nil
}

// Keys returns a jwks.RemoteSet of the test issuer's JWK Set, fetched
// through Transport: the one key source whose verifiers accept its tokens.
func (i *Issuer) Keys(t testing.TB) *jwks.RemoteSet {
	t.Helper()
	keys, err := jwks.New(i.jwksURI, &jwks.Options{Transport: i.Transport()})
	if err != nil {
		t.Fatalf("latticegatetest: %v", err)
	}
	testmark.MarkKeys(keys)
	return keys
}

// MiddlewareConfig returns the configuration of a middleware that accepts
// the test issuer's tokens: Issuer, Audience and Keys. Add Scopes and
// OnError as the route under test needs; the algorithms are the default
// profile's (pq-web: ML-DSA-65 and ML-DSA-44), so a test issuer of
// ML-DSA-87 needs Algorithms set too.
func (i *Issuer) MiddlewareConfig(t testing.TB) middleware.Config {
	t.Helper()
	return middleware.Config{Issuer: i.issuer, Audience: i.Audience(), Keys: i.Keys(t)}
}

// WithAuth returns a copy of r whose context carries a verified token with
// these claims, as the middleware's Handler would leave it: for unit tests
// of a handler that reads middleware.FromContext, without a token or a
// middleware in front of it. The token's scopes are those of claims'
// scope string. Nothing outside a test binary can make one.
func WithAuth(t testing.TB, r *http.Request, claims latticegate.Claims) *http.Request {
	t.Helper()
	refuseOutsideTests(t)
	scopes := []string{}
	if scope, ok := claims.String("scope"); ok {
		for _, one := range strings.Split(scope, " ") {
			if one != "" {
				scopes = append(scopes, one)
			}
		}
	}
	token := &latticegate.VerifiedToken{Claims: claims, Algorithm: latticegate.MLDSA65, PostQuantum: true,
		Issuer: claims.Issuer()}
	auth, ok := testmark.NewAuth(token, scopes).(*middleware.Auth)
	if !ok {
		t.Fatal("latticegatetest: the middleware package did not register its constructor; this is a bug")
		panic("latticegatetest: no constructor")
	}
	return r.WithContext(middleware.NewContext(r.Context(), auth))
}

// VerifierConfig returns the configuration of a latticegate.Verifier that
// accepts the test issuer's tokens: its algorithm, Issuer, Audience, Keys
// and the access-token type.
func (i *Issuer) VerifierConfig(t testing.TB) latticegate.VerifierConfig {
	t.Helper()
	return latticegate.VerifierConfig{
		Algorithms: []latticegate.Algorithm{i.algorithm},
		Issuer:     i.issuer,
		Audience:   i.Audience(),
		Keys:       i.Keys(t),
		Type:       issuer.AccessTokenType,
	}
}
