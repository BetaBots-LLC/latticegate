// Package issuer issues OAuth 2.0 access tokens (RFC 9068) signed with
// ML-DSA, and publishes the JWK Set that verifies them, with the rules of
// latticegate-jose's AccessTokenIssuer and the npm package's createIssuer:
//
//   - every token is typed "at+jwt"; the issuer sets iss, aud, iat, exp and
//     a random 128-bit jti, and refuses claims that name them (or nbf);
//   - sub is required; scope, if given, is scope tokens separated by single
//     spaces (RFC 6749, Section 3.3);
//   - a lifetime of five minutes by default, at most a day;
//   - a token longer than a verifier accepts by default (16,384 bytes) is not
//     signed, and the error names its largest claim;
//   - the JWK Set lists the signing key, then the keys you will switch to
//     (NextKeys), then the keys you signed with before (PreviousKeys), so
//     that verifiers know a key before its first token and after its last.
package issuer

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	latticegate "github.com/BetaBots-LLC/latticegate/go"
	"github.com/BetaBots-LLC/latticegate/go/internal/strictjson"
	"github.com/BetaBots-LLC/latticegate/go/internal/testmark"
)

// AccessTokenType is the typ of every token an Issuer signs (RFC 9068,
// Section 2.1).
const AccessTokenType = "at+jwt"

// DefaultLifetime is the lifetime of a token when the Config and the
// SignOptions set none: five minutes.
const DefaultLifetime = 5 * time.Minute

// MaxLifetime is the longest lifetime accepted: one day. For longer
// sessions, issue refresh tokens.
const MaxLifetime = 24 * time.Hour

// latestTime is 9999-12-31T23:59:59Z, the last time exp may name.
const latestTime = 253_402_300_799

// jwksHeaders are the headers JWKSHandler sends with the JWK Set, the same
// as the npm package's jwksResponse() and latticegate-tower's ServeJwks.
// Never written after start-up: JWKSHandler reads it on every request.
var jwksHeaders = map[string]string{
	"Content-Type":           "application/json; charset=utf-8",
	"Cache-Control":          "public, max-age=300",
	"X-Content-Type-Options": "nosniff",
}

// JWKSHeaders returns a copy of the headers JWKSHandler sends with the JWK
// Set (Content-Type, Cache-Control: public, max-age=300,
// X-Content-Type-Options: nosniff), for serving the set another way.
func JWKSHeaders() map[string]string {
	out := make(map[string]string, len(jwksHeaders))
	for name, value := range jwksHeaders {
		out[name] = value
	}
	return out
}

// Config configures an Issuer. Issuer, Audience and Key are required.
type Config struct {
	// Issuer is the iss of every token, usually your origin, such as
	// "https://id.example.com"; verifiers trust it by this exact value.
	Issuer string
	// Audience lists the APIs the tokens are for. With one, every token
	// carries it; with several, each token names one in
	// SignOptions.Audience.
	Audience []string
	// Key is the signing key, from the private JWK in your secret store
	// (latticegate.ParsePrivateJWK).
	Key *latticegate.PrivateKey
	// NextKeys are public keys you will switch to, published before their
	// first token.
	NextKeys []*latticegate.PublicKey
	// PreviousKeys are public keys you signed with before, published until
	// their last token has expired.
	PreviousKeys []*latticegate.PublicKey
	// ExpiresIn is the default lifetime: whole seconds from 1s to
	// MaxLifetime; DefaultLifetime when zero.
	ExpiresIn time.Duration
	// Now is the clock; time.Now when nil.
	Now func() time.Time
}

// Claims are the claims of one access token, beside those the issuer sets.
type Claims struct {
	// Subject is sub: the user's ID, or the client's for a token it gets
	// on its own behalf. Required.
	Subject string
	// ClientID is client_id (RFC 9068, Section 2.2), if not empty.
	ClientID string
	// Scope is scope: scope tokens separated by single spaces, such as
	// "orders:read orders:write", if not empty.
	Scope string
	// Extra holds any other claims. It must not name iss, aud, iat, exp,
	// nbf or jti (the issuer sets them), nor sub, client_id or scope (they
	// have their fields).
	Extra map[string]any
}

// SignOptions are the options of one token.
type SignOptions struct {
	// Audience chooses one of the issuer's audiences; required when it has
	// several.
	Audience string
	// ExpiresIn is this token's lifetime, within the same limits as
	// Config.ExpiresIn; the issuer's when zero.
	ExpiresIn time.Duration
	// IssuedAt is the time of issue; now when zero.
	IssuedAt time.Time
}

// Issuer signs access tokens with one key. It is safe for concurrent use.
type Issuer struct {
	issuer    string
	audience  []string
	key       *latticegate.PrivateKey
	published []*latticegate.PublicKey
	expiresIn time.Duration
	now       func() time.Time
	jwks      []byte
}

func configError(message string) error {
	return latticegate.NewError(latticegate.CodeConfiguration, message)
}

func argumentError(message string) error {
	return latticegate.NewError(latticegate.CodeInvalidArgument, message)
}

// New checks the configuration and returns an Issuer. Every mistake is an
// ERR_CONFIGURATION error that says what to change.
func New(config Config) (*Issuer, error) {
	if config.Issuer == "" {
		return nil, configError("Issuer is required: set it to the iss of every token, such as \"https://id.example.com\" " +
			"(usually your origin; verifiers trust it by this exact value)")
	}
	if len(config.Audience) == 0 {
		return nil, configError("Audience is required: the API the tokens are for, such as \"orders-api\"; " +
			"verifiers refuse tokens issued for other APIs (RFC 8725, Section 3.9)")
	}
	for i, audience := range config.Audience {
		if audience == "" {
			return nil, configError("an Audience value is empty: pass the API the tokens are for, such as \"orders-api\"")
		}
		for _, earlier := range config.Audience[:i] {
			if earlier == audience {
				return nil, configError("the audience \"" + latticegate.Sanitize(audience) + "\" is listed twice; name " +
					"each API once")
			}
		}
	}
	if config.Key == nil || config.Key.PublicKey() == nil {
		return nil, configError("Key is required (a nil or zero PrivateKey counts as missing): the private JWK from your secret store " +
			"(latticegate.ParsePrivateJWK); make one with latticegate.GenerateKey(latticegate.MLDSA65) and " +
			"MarshalPrivateJWK, or `latticegate keygen`")
	}
	expiresIn := config.ExpiresIn
	if expiresIn == 0 {
		expiresIn = DefaultLifetime
	}
	if err := checkLifetime(expiresIn, "ExpiresIn"); err != nil {
		return nil, latticegate.NewError(latticegate.CodeConfiguration, err.Error())
	}
	published := []*latticegate.PublicKey{config.Key.PublicKey()}
	for _, list := range [][]*latticegate.PublicKey{config.NextKeys, config.PreviousKeys} {
		for _, candidate := range list {
			if candidate == nil || candidate.Bytes() == nil {
				return nil, configError("NextKeys and PreviousKeys must not contain a nil or zero PublicKey; remove " +
					"it, or pass the key from latticegate.ParsePublicJWK")
			}
			for _, known := range published {
				if known.KeyID() == candidate.KeyID() || known.Equal(candidate) {
					return nil, configError("the key with kid \"" + latticegate.Sanitize(candidate.KeyID()) + "\" is " +
						"published twice (as the signing key, a next key or a previous key, or the same public key " +
						"under two key IDs); list each key once")
				}
			}
			published = append(published, candidate)
		}
	}
	jwks, err := latticegate.NewJWKSet(published...).MarshalJSON()
	if err != nil {
		return nil, err
	}
	now := config.Now
	if now == nil {
		now = time.Now
	}
	return &Issuer{
		issuer:    config.Issuer,
		audience:  append([]string(nil), config.Audience...),
		key:       config.Key,
		published: published,
		expiresIn: expiresIn,
		now:       now,
		jwks:      jwks,
	}, nil
}

func checkLifetime(lifetime time.Duration, name string) error {
	if lifetime < time.Second || lifetime > MaxLifetime || lifetime%time.Second != 0 {
		return fmt.Errorf("%s is %s; a token lifetime must be whole seconds from 1s to 24h (default 5m), and it "+
			"is a time.Duration (use 10*time.Minute, not 600)", name, lifetime)
	}
	return nil
}

// ownedClaim says why name cannot be in Claims.Extra, or "" if it can.
func ownedClaim(name string, testIssuer bool) string {
	shown := latticegate.Sanitize(name)
	switch name {
	case "iss":
		return "claim \"" + shown + "\" is set by the issuer (Config.Issuer); remove it from the claims, or create " +
			"another Issuer for that issuer"
	case "aud":
		return "claim \"" + shown + "\" is set by the issuer (Config.Audience); remove it from the claims, and " +
			"choose among the issuer's audiences with SignOptions.Audience"
	case "iat", "exp", "nbf":
		return "claim \"" + shown + "\" is set by the issuer: remove it from the claims. Tokens are valid from the " +
			"moment they are issued, for Config.ExpiresIn (default 5m, at most 24h), or SignOptions.ExpiresIn"
	case "jti":
		return "claim \"" + shown + "\" is set by the issuer to 128 random bits for every token; remove it from the claims"
	case testmark.Claim:
		if testIssuer {
			return ""
		}
		return "claim \"" + shown + "\" marks the tokens of a test issuer (package latticegatetest), which every " +
			"real verifier refuses; a real issuer never sets it: remove it (and never copy user-editable data into it)"
	case "sub", "client_id", "scope":
		return "claim \"" + shown + "\" has its own field: set it with Claims.Subject, Claims.ClientID or " +
			"Claims.Scope, not in Claims.Extra"
	}
	return ""
}

// isScope: scope-tokens separated by single spaces (RFC 6749, Section 3.3).
func isScope(scope string) bool {
	afterSpace := true
	for i := 0; i < len(scope); i++ {
		c := scope[i]
		switch {
		case c == ' ':
			if afterSpace {
				return false
			}
			afterSpace = true
		case c == 0x21 || (c >= 0x23 && c <= 0x5b) || (c >= 0x5d && c <= 0x7e):
			afterSpace = false
		default:
			return false
		}
	}
	return !afterSpace
}

// Sign signs an access token. It fails with ERR_INVALID_ARGUMENT for claims
// or options it refuses (the message says which and why) and with
// ERR_RANDOM_SOURCE if the random source fails.
func (i *Issuer) Sign(claims Claims, options *SignOptions) (string, error) {
	var opts SignOptions
	if options != nil {
		opts = *options
	}
	if claims.Subject == "" {
		return "", argumentError("Claims.Subject is empty; an access token names its subject (RFC 9068, Section 2.2): " +
			"pass the user's ID, or the calling service's name (\"service:billing\")")
	}
	if claims.Scope != "" && !isScope(claims.Scope) {
		return "", argumentError("Claims.Scope must be scope names separated by single spaces, such as " +
			"\"orders:read orders:write\" (RFC 6749, Section 3.3): no leading, trailing or double spaces, and only " +
			"the characters ! and # to ~ other than \" and \\ in a name. For no scope, leave it empty")
	}
	testIssuer := testmark.IsIssuer(i)
	payload := make(map[string]any, len(claims.Extra)+8)
	for name, value := range claims.Extra {
		if why := ownedClaim(name, testIssuer); why != "" {
			return "", argumentError(why)
		}
		payload[name] = value
	}
	audience, err := i.audienceFor(opts.Audience)
	if err != nil {
		return "", err
	}
	lifetime := opts.ExpiresIn
	if lifetime == 0 {
		lifetime = i.expiresIn
	}
	if err := checkLifetime(lifetime, "SignOptions.ExpiresIn"); err != nil {
		return "", argumentError(err.Error())
	}
	issuedAt := opts.IssuedAt
	if issuedAt.IsZero() {
		issuedAt = i.now()
	}
	iat := issuedAt.Unix()
	if iat < 0 || iat > latestTime {
		return "", argumentError(fmt.Sprintf("the time of issue is %d seconds since 1970-01-01T00:00:00Z, outside 0 to "+
			"%d (9999-12-31T23:59:59Z), so no token was signed; fix the system clock, or Config.Now", iat, int64(latestTime)))
	}
	exp := iat + int64(lifetime/time.Second)
	if exp > latestTime {
		return "", argumentError(fmt.Sprintf("a token issued at %d would expire after 9999-12-31T23:59:59Z, so no "+
			"token was signed; fix the system clock, or Config.Now", iat))
	}
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", &latticegate.Error{Code: latticegate.CodeRandomSource, Kind: latticegate.KindRandom, Err: err,
			Message: "nothing was signed: the random source failed (" + err.Error() + "); retry"}
	}
	payload["sub"] = claims.Subject
	if claims.ClientID != "" {
		payload["client_id"] = claims.ClientID
	}
	if claims.Scope != "" {
		payload["scope"] = claims.Scope
	}
	payload["iss"] = i.issuer
	payload["aud"] = audience
	payload["iat"] = iat
	payload["exp"] = exp
	payload["jti"] = latticegate.EncodeBase64URL(jti)
	text, err := marshalClaims(payload)
	if err != nil {
		return "", err
	}
	token, err := latticegate.SignJWS(i.key, text, &latticegate.JWSOptions{Type: AccessTokenType})
	if err != nil {
		return "", err
	}
	if len(token) > latticegate.DefaultMaxTokenLength {
		return "", argumentError(tooLarge(len(token), payload))
	}
	return token, nil
}

// marshalClaims writes the claims and reads them back with the verifiers'
// reader, so that a value whose MarshalJSON writes something no verifier
// accepts (a member twice, invalid UTF-8, nesting deeper than 127 levels)
// is refused here rather than by every verifier.
func marshalClaims(claims map[string]any) ([]byte, error) {
	var b bytes.Buffer
	encoder := json.NewEncoder(&b)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(claims); err != nil {
		return nil, &latticegate.Error{Code: latticegate.CodeInvalidArgument, Kind: latticegate.KindArgument, Err: err,
			Message: "Claims.Extra could not be written as JSON (" + err.Error() + "); use values encoding/json can " +
				"write (strings, numbers, booleans, slices, maps with string keys, structs)"}
	}
	text := bytes.TrimSuffix(b.Bytes(), []byte("\n"))
	if _, err := strictjson.ParseObject(text); err != nil {
		return nil, argumentError("Claims.Extra holds a value whose JSON every verifier refuses (" + err.Error() +
			"): a member written twice, invalid UTF-8, or nesting deeper than 127 levels; fix that value's MarshalJSON")
	}
	return text, nil
}

func tooLarge(length int, claims map[string]any) string {
	largest, size := "", 0
	for name, value := range claims {
		text, _ := json.Marshal(value)
		if n := len(name) + len(text); n > size {
			largest, size = name, n
		}
	}
	return fmt.Sprintf("the token would be %d bytes, more than the %d a verifier accepts by default, so every "+
		"default verifier would refuse it; its largest claim is \"%s\" (about %d bytes of JSON): keep access tokens "+
		"small, and put large data behind an identifier the API can look up", length, latticegate.DefaultMaxTokenLength,
		latticegate.Sanitize(largest), size)
}

func (i *Issuer) audienceFor(chosen string) (string, error) {
	if chosen != "" {
		for _, audience := range i.audience {
			if audience == chosen {
				return audience, nil
			}
		}
		return "", argumentError(fmt.Sprintf("SignOptions.Audience names \"%s\", which is not one of this issuer's "+
			"audiences %q; name one of them, or add it to Config.Audience", latticegate.Sanitize(chosen), i.audience))
	}
	if len(i.audience) == 1 {
		return i.audience[0], nil
	}
	return "", argumentError(fmt.Sprintf("this issuer has several audiences %q, so each token must name its own: "+
		"Sign(claims, &issuer.SignOptions{Audience: \"orders-api\"}); nothing was signed", i.audience))
}

// JWKSet returns the public keys to publish: the signing key, then
// NextKeys, then PreviousKeys.
func (i *Issuer) JWKSet() *latticegate.JWKSet {
	return latticegate.NewJWKSet(i.published...)
}

// JWKSHandler serves the JWK Set (GET and HEAD) with JWKSHeaders; mount it
// at your jwks_uri, such as /.well-known/jwks.json.
func (i *Issuer) JWKSHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		for name, value := range jwksHeaders {
			w.Header().Set(name, value)
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(i.jwks)))
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(i.jwks)
	})
}

// IssuerName returns the iss of the tokens.
func (i *Issuer) IssuerName() string { return i.issuer }

// Audience returns the issuer's audiences.
func (i *Issuer) Audience() []string { return append([]string(nil), i.audience...) }

// KeyID returns the kid of the tokens.
func (i *Issuer) KeyID() string { return i.key.KeyID() }

// Algorithm returns the algorithm of the tokens.
func (i *Issuer) Algorithm() latticegate.Algorithm { return i.key.Algorithm() }

// PublicKey returns the signing key's public key.
func (i *Issuer) PublicKey() *latticegate.PublicKey { return i.key.PublicKey() }

// ExpiresIn returns the default lifetime.
func (i *Issuer) ExpiresIn() time.Duration { return i.expiresIn }
