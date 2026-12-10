// Package middleware protects net/http handlers with post-quantum bearer
// tokens: a request reaches the handler only with exactly one
// `Authorization: Bearer <token>` header whose token verifies (ML-DSA,
// RFC 9964), was issued by the configured issuer for this API, is an
// access token (typ "at+jwt"), has not expired, and grants the required
// scopes. The verified token is in the request's context (FromContext).
//
// Every other request is answered here, as the npm package's requireAuth
// and latticegate-tower's AuthLayer answer it, with a short JSON body that
// says nothing about why:
//
//	no token, another scheme        401, WWW-Authenticate: Bearer
//	malformed header, two headers   400, WWW-Authenticate: Bearer error="invalid_request"
//	token refused                   401, WWW-Authenticate: Bearer error="invalid_token"
//	a required scope missing        403, WWW-Authenticate: Bearer error="insufficient_scope", scope="..."
//	the issuer's keys unavailable   503, Retry-After
//	a configuration mistake         500
//
// with Cache-Control: no-store on every refusal. OnError receives the error
// with its stable code for your log. Adapters for chi, gin and echo are a
// few lines over Handler; see the module's README.
package middleware

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	latticegate "github.com/BetaBots-LLC/latticegate/go"
	"github.com/BetaBots-LLC/latticegate/go/internal/testmark"
	"github.com/BetaBots-LLC/latticegate/go/jwks"
	"github.com/BetaBots-LLC/latticegate/go/policy"
)

// DefaultProfile is the policy profile whose ML-DSA algorithms are
// accepted when neither Algorithms nor Profile is set: pq-web (ML-DSA-65
// and ML-DSA-44 today).
const DefaultProfile = "pq-web"

// DefaultType is the typ every token must have when Type is not set: an
// OAuth 2.0 access token (RFC 9068).
const DefaultType = "at+jwt"

// scopeToken: RFC 6749, Section 3.3.
var scopeToken = regexp.MustCompile(`^[\x21\x23-\x5b\x5d-\x7e]+$`)

// Config configures an Authenticator. Issuer, Audience (or AnyAudience)
// and Keys (or JWKSURI) are required; everything else has a safe default.
type Config struct {
	// Issuer is the iss of the tokens, compared exactly.
	Issuer string
	// Audience lists the aud values that name this API.
	Audience []string
	// AnyAudience switches the audience check off; only if the issuer
	// issues tokens for this API alone. Never with Audience.
	AnyAudience bool
	// JWKSURI is the issuer's JWK Set URL; a jwks.RemoteSet with default
	// options is made for it. Give JWKSURI or Keys.
	JWKSURI string
	// Keys are the issuer's public keys: a *latticegate.JWKSet, a
	// *jwks.RemoteSet with your own options, or another KeySource.
	Keys latticegate.KeySource
	// Algorithms are the algorithms accepted. Give Algorithms or Profile.
	Algorithms []latticegate.Algorithm
	// Profile is a built-in policy profile whose ML-DSA algorithms are
	// accepted, evaluated once per UTC day; DefaultProfile when neither is
	// set.
	Profile string
	// Type is the typ every token must have; DefaultType when empty.
	Type string
	// ClockTolerance is the clock-skew allowance for exp, nbf and iat, as
	// latticegate.VerifierConfig.ClockTolerance (60 s by default).
	ClockTolerance time.Duration
	// Scopes are the scopes every token must grant (its scope claim, scope
	// tokens separated by spaces); a token without one of them is answered
	// 403.
	Scopes []string
	// OnError receives every refusal and failure with its stable code
	// (latticegate.CodeOf), and the request; the request is nil for a
	// refetch of the JWK Set at JWKSURI that failed while the cached set
	// was still in use, which no request sees. It must not write to the
	// response; a panic in it is ignored.
	OnError func(err error, r *http.Request)
	// Now is the clock; time.Now when nil.
	Now func() time.Time
}

// Auth is what a request that passed carries in its context: the verified
// token and the scopes it grants. Only this package makes one that
// FromContext returns (latticegatetest.WithAuth makes one for unit tests
// of handlers): an Auth another handler builds and puts in the context is
// never taken for a verified token.
type Auth struct {
	*latticegate.VerifiedToken
	// Scopes are the scopes of the token's scope claim.
	Scopes []string
	// verified is set by Authenticate alone.
	verified bool
}

func init() {
	testmark.NewAuth = func(token any, scopes []string) any {
		verified, _ := token.(*latticegate.VerifiedToken)
		return &Auth{VerifiedToken: verified, Scopes: append([]string(nil), scopes...), verified: verified != nil}
	}
}

// Failure is the answer to a refused request: Authenticator.Failure.
type Failure struct {
	// Status is 400, 401, 403, 500 or 503.
	Status int
	// Header holds Cache-Control, and WWW-Authenticate or Retry-After.
	Header http.Header
	// Body is {"error": ..., "message": ...}, which names no reason.
	Body []byte
}

// Authenticator verifies the bearer token of requests. It is safe for
// concurrent use.
type Authenticator struct {
	config     Config
	keys       latticegate.KeySource
	fixed      []latticegate.Algorithm
	profile    string
	typ        string
	scopes     []string
	now        func() time.Time
	mu         sync.Mutex
	day        string
	verifier   *latticegate.Verifier
	verifierOf []latticegate.Algorithm
}

type contextKey struct{}

// FromContext returns the verified token of a request that Handler (or an
// adapter's call of Authenticate and NewContext) let through, and false for
// any other, including one whose context holds an Auth that this package
// did not make.
func FromContext(ctx context.Context) (*Auth, bool) {
	auth, ok := ctx.Value(contextKey{}).(*Auth)
	if !ok || auth == nil || !auth.verified || auth.VerifiedToken == nil {
		return nil, false
	}
	return auth, true
}

// NewContext returns a copy of ctx that carries auth, the result of
// Authenticate. Handler calls it; use it in an adapter that runs
// Authenticate itself. FromContext returns only an Auth that Authenticate
// made.
func NewContext(ctx context.Context, auth *Auth) context.Context {
	return context.WithValue(ctx, contextKey{}, auth)
}

func configError(message string) error {
	return latticegate.NewError(latticegate.CodeConfiguration, message)
}

// New checks the configuration and returns an Authenticator. Every mistake
// is an ERR_CONFIGURATION error that says what to change, so that it fails
// at start-up.
func New(config Config) (*Authenticator, error) {
	if config.Issuer == "" {
		return nil, configError("Issuer is required: set it to the iss of your tokens, such as \"https://id.example.com\"")
	}
	if config.JWKSURI != "" && config.Keys != nil {
		return nil, configError("Keys and JWKSURI are both set; give one of them")
	}
	keys := config.Keys
	if config.JWKSURI != "" {
		remote, err := jwks.New(config.JWKSURI, &jwks.Options{OnError: func(err error) {
			report(config.OnError, err, nil)
		}})
		if err != nil {
			return nil, err
		}
		keys = remote
	}
	if keys == nil {
		return nil, configError("JWKSURI (the issuer's JWK Set URL) or Keys (its public keys) is required; set one: " +
			"the keys come from your configuration, never from the token")
	}
	if len(config.Algorithms) > 0 && config.Profile != "" {
		return nil, configError("Algorithms and Profile are both set; give one of them")
	}
	profile := config.Profile
	if len(config.Algorithms) == 0 && profile == "" {
		profile = DefaultProfile
	}
	for _, scope := range config.Scopes {
		if !scopeToken.MatchString(scope) {
			return nil, configError("Scopes holds \"" + latticegate.Sanitize(scope) + "\", which is not a scope name; " +
				"use names without spaces, quotes or backslashes (RFC 6749, Section 3.3), such as []string{\"orders:read\"}")
		}
	}
	// Copies: a caller who changes its slices later changes nothing here.
	config.Audience = append([]string(nil), config.Audience...)
	config.Algorithms = append([]latticegate.Algorithm(nil), config.Algorithms...)
	config.Scopes = append([]string(nil), config.Scopes...)
	typ := config.Type
	if typ == "" {
		typ = DefaultType
	}
	now := config.Now
	if now == nil {
		now = time.Now
	}
	a := &Authenticator{
		config:  config,
		keys:    keys,
		fixed:   append([]latticegate.Algorithm(nil), config.Algorithms...),
		profile: profile,
		typ:     typ,
		scopes:  append([]string(nil), config.Scopes...),
		now:     now,
	}
	// Builds the verifier now: a mistake in the algorithms, the profile or
	// the static keys fails here, not at the first request.
	if _, err := a.verifierFor(now()); err != nil {
		return nil, err
	}
	return a, nil
}

// verifierFor returns the verifier for the day of t: the profile's
// decision depends on the date, so it is evaluated once per UTC day.
func (a *Authenticator) verifierFor(t time.Time) (*latticegate.Verifier, error) {
	day := t.UTC().Format(time.DateOnly)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.verifier != nil && (a.profile == "" || a.day == day) {
		return a.verifier, nil
	}
	algorithms := a.fixed
	if a.profile != "" {
		accepted, err := policy.AcceptedTokenAlgorithms(a.profile, t)
		if err != nil {
			return nil, err
		}
		algorithms = accepted
	}
	if a.verifier != nil && equalAlgorithms(algorithms, a.verifierOf) {
		a.day = day
		return a.verifier, nil
	}
	verifier, err := latticegate.NewVerifier(latticegate.VerifierConfig{
		Algorithms:     algorithms,
		Issuer:         a.config.Issuer,
		Audience:       a.config.Audience,
		AnyAudience:    a.config.AnyAudience,
		Keys:           a.keys,
		Type:           a.typ,
		ClockTolerance: a.config.ClockTolerance,
		Now:            a.now,
	})
	if err != nil {
		return nil, err
	}
	a.verifier, a.verifierOf, a.day = verifier, algorithms, day
	return verifier, nil
}

func equalAlgorithms(a, b []latticegate.Algorithm) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func report(onError func(error, *http.Request), err error, r *http.Request) {
	if onError == nil {
		return
	}
	// A logging hook must not change how the request is answered.
	defer func() { _ = recover() }()
	onError(err, r)
}

// Authenticate verifies the request's bearer token and checks its scopes.
// The error is a *latticegate.Error whose code names what failed; it has
// been passed to OnError. Failure turns it into the answer.
func (a *Authenticator) Authenticate(r *http.Request) (*Auth, error) {
	auth, err := a.authenticate(r)
	if err != nil {
		var e *latticegate.Error
		if !errors.As(err, &e) {
			err = &latticegate.Error{Code: latticegate.CodeInternal, Kind: latticegate.KindInternal, Err: err,
				Message: "authentication failed unexpectedly (" + err.Error() + "); this is a bug in latticegate or in " +
					"the key source, please report it"}
		}
		report(a.config.OnError, err, r)
		return nil, err
	}
	return auth, nil
}

func (a *Authenticator) authenticate(r *http.Request) (*Auth, error) {
	token, err := BearerToken(r.Header.Values("Authorization"))
	if err != nil {
		return nil, err
	}
	verifier, err := a.verifierFor(a.now())
	if err != nil {
		return nil, err
	}
	verified, err := verifier.Verify(r.Context(), token)
	if err != nil {
		return nil, err
	}
	granted, err := grantedScopes(verified.Claims, len(a.scopes) > 0)
	if err != nil {
		return nil, err
	}
	var missing []string
	for _, scope := range a.scopes {
		found := false
		for _, have := range granted {
			if have == scope {
				found = true
				break
			}
		}
		if !found {
			missing = append(missing, scope)
		}
	}
	if len(missing) > 0 {
		return nil, latticegate.NewError(latticegate.CodeInsufficientScope, "the token does not grant "+
			quoted(missing)+" (it grants "+quoted(granted)+"); the issuer must put the scope in the token's scope claim")
	}
	return &Auth{VerifiedToken: verified, Scopes: granted, verified: true}, nil
}

// maxQuoted is how many strings an error message quotes from a list.
const maxQuoted = 8

// quoted lists strings for an error message, each through
// latticegate.Sanitize (64 characters, no control or non-ASCII character),
// at most maxQuoted of them.
func quoted(list []string) string {
	if len(list) == 0 {
		return "no scope"
	}
	parts := make([]string, 0, min(len(list), maxQuoted)+1)
	for i, one := range list {
		if i == maxQuoted {
			parts = append(parts, fmt.Sprintf("and %d more", len(list)-maxQuoted))
			break
		}
		parts = append(parts, `"`+latticegate.Sanitize(one)+`"`)
	}
	return strings.Join(parts, ", ")
}

// grantedScopes reads the scope claim: scope tokens separated by spaces. A
// scope claim of another type is an invalid token when scopes are
// required, as in latticegate-tower and the npm package.
func grantedScopes(claims latticegate.Claims, required bool) ([]string, error) {
	value, present := claims["scope"]
	if !present {
		return []string{}, nil
	}
	scope, ok := value.(string)
	if !ok {
		if !required {
			return []string{}, nil
		}
		return nil, latticegate.NewError(latticegate.CodeJWTInvalidClaim, "the token's scope claim is not a string; it "+
			"must be one string of space-separated scopes (RFC 9068, Section 2.2.3)")
	}
	granted := []string{}
	for _, one := range strings.Split(scope, " ") {
		if one != "" {
			granted = append(granted, one)
		}
	}
	return granted, nil
}

// retryAfter asks the key source when the next fetch is allowed.
func (a *Authenticator) retryAfter() int64 {
	if source, ok := a.keys.(interface{ RetryAfter() time.Duration }); ok {
		seconds := int64((source.RetryAfter() + time.Second - 1) / time.Second)
		return max(1, seconds)
	}
	return 30
}

// Failure returns the answer to a request that Authenticate refused, from
// the error's code and kind; it never names the reason.
func (a *Authenticator) Failure(err error) Failure {
	code := latticegate.CodeOf(err)
	kind := latticegate.KindOf(code)
	header := http.Header{}
	header.Set("Cache-Control", "no-store")
	body := func(name, message string) []byte {
		return []byte(`{"error":"` + name + `","message":"` + message + `"}`)
	}
	switch {
	case code == latticegate.CodeBearerMissing:
		header.Set("WWW-Authenticate", "Bearer")
		return Failure{http.StatusUnauthorized, header, body("unauthorized", "Authentication required.")}
	case code == latticegate.CodeBearerMultiple || code == latticegate.CodeBearerMalformed:
		header.Set("WWW-Authenticate", `Bearer error="invalid_request"`)
		return Failure{http.StatusBadRequest, header, body("invalid_request", "Bad request.")}
	case code == latticegate.CodeInsufficientScope:
		// RFC 6750, Section 3: the scope attribute names the scopes needed.
		// Scope tokens cannot hold a quote, a backslash, a space, CR, LF or
		// non-ASCII; they were checked by New and are checked again here.
		challenge := `Bearer error="insufficient_scope"`
		safe := len(a.scopes) > 0
		for _, scope := range a.scopes {
			safe = safe && scopeToken.MatchString(scope)
		}
		if safe {
			challenge += `, scope="` + strings.Join(a.scopes, " ") + `"`
		}
		header.Set("WWW-Authenticate", challenge)
		return Failure{http.StatusForbidden, header, body("insufficient_scope",
			"The access token does not allow this request.")}
	case kind == latticegate.KindUnavailable:
		header.Set("Retry-After", fmt.Sprint(a.retryAfter()))
		return Failure{http.StatusServiceUnavailable, header, body("temporarily_unavailable", "Try again later.")}
	case kind == latticegate.KindMalformed || kind == latticegate.KindPolicy || kind == latticegate.KindSignature:
		header.Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		return Failure{http.StatusUnauthorized, header, body("invalid_token", "The access token is not valid.")}
	default:
		return Failure{http.StatusInternalServerError, header, body("server_error", "Internal error.")}
	}
}

// WriteFailure writes Failure(err) to w.
func (a *Authenticator) WriteFailure(w http.ResponseWriter, err error) {
	failure := a.Failure(err)
	for name, values := range failure.Header {
		w.Header()[name] = values
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Length", fmt.Sprint(len(failure.Body)))
	w.WriteHeader(failure.Status)
	_, _ = w.Write(failure.Body)
}

// Handler returns next protected: it answers every request without a valid
// token itself, before the body is read, and calls next with the verified
// token in the request's context (FromContext) otherwise. Every method is
// protected; leave public routes out of the handler instead.
func (a *Authenticator) Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, err := a.Authenticate(r)
		if err != nil {
			a.WriteFailure(w, err)
			return
		}
		next.ServeHTTP(w, r.WithContext(NewContext(r.Context(), auth)))
	})
}
