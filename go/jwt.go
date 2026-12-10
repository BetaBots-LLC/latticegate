package latticegate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/BetaBots-LLC/latticegate/go/internal/strictjson"
	"github.com/BetaBots-LLC/latticegate/go/internal/testmark"
)

// DefaultLifetime is how long a token signed with Sign is valid when its
// claims have no exp: five minutes.
const DefaultLifetime = 5 * time.Minute

// MaxLifetime is the longest lifetime Sign accepts in SignOptions.ExpiresIn:
// 24 hours. A caller who means a longer one sets exp in the claims.
const MaxLifetime = 24 * time.Hour

// DefaultClockTolerance is the clock-skew allowance for exp, nbf and iat:
// 60 seconds.
const DefaultClockTolerance = 60 * time.Second

// MaxClockTolerance is the largest clock tolerance a Verifier accepts: ten
// minutes. A larger value is far more likely a unit mistake than real
// clock skew, and a large enough one would switch exp off.
const MaxClockTolerance = 10 * time.Minute

// NoClockTolerance, as VerifierConfig.ClockTolerance, compares exp, nbf
// and iat with the clock exactly (a zero ClockTolerance means the default).
const NoClockTolerance time.Duration = -1

// Claims are the claims of a JWT (RFC 7519, Section 4), as read by the
// strict JSON reader: values are string, json.Number, bool, nil, []any and
// map[string]any.
type Claims map[string]any

// String returns a claim that is a string.
func (c Claims) String(name string) (string, bool) {
	value, ok := c[name].(string)
	return value, ok
}

// Int64 returns a claim that is an integer, such as exp, iat or nbf.
func (c Claims) Int64(name string) (int64, bool) {
	number, ok := c[name].(json.Number)
	if !ok {
		return 0, false
	}
	return strictjson.AsInt64(number)
}

// Subject returns sub, or "".
func (c Claims) Subject() string {
	sub, _ := c.String("sub")
	return sub
}

// Issuer returns iss, or "".
func (c Claims) Issuer() string {
	iss, _ := c.String("iss")
	return iss
}

// Audience returns aud as a list: one string or the strings of an array.
func (c Claims) Audience() []string {
	switch aud := c["aud"].(type) {
	case string:
		return []string{aud}
	case []any:
		out := make([]string, 0, len(aud))
		for _, one := range aud {
			if s, ok := one.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// ExpiresAt returns exp as a time, if it is an integer NumericDate.
func (c Claims) ExpiresAt() (time.Time, bool) {
	exp, ok := c.Int64("exp")
	if !ok {
		return time.Time{}, false
	}
	return time.Unix(exp, 0), true
}

// SignOptions are the options of Sign.
type SignOptions struct {
	// ExpiresIn is the lifetime when the claims have no exp: whole seconds
	// from 1 second to MaxLifetime; DefaultLifetime when zero. Giving it
	// while the claims set exp is an error: use one of them.
	ExpiresIn time.Duration
	// Type is the typ header, for example "at+jwt" for OAuth access tokens
	// (RFC 9068); "JWT" when empty.
	Type string
	// Now is the time used for iat; time.Now() when zero.
	Now time.Time
}

// Sign signs claims as a JWT with hedged ML-DSA (RFC 9964) and the header
// {"alg","kid","typ":"JWT"}, alg and kid from the key.
//
// claims is any value that encoding/json writes as a JSON object (a
// map[string]any, Claims, or a struct with json tags). If it has no exp,
// Sign adds iat (now, unless set) and exp (iat plus ExpiresIn, default five
// minutes). iss, sub and jti must be strings, aud a string or a non-empty
// array of strings, and exp, nbf and iat integers in seconds (a value above
// 99999999999 is refused as milliseconds). Include iss and aud: verifiers
// require both.
//
// Sign is the low-level call and checks nothing else; access tokens come
// from package issuer, which sets iss, aud, iat, exp and jti itself and
// limits the lifetime.
func Sign(key *PrivateKey, claims any, options *SignOptions) (string, error) {
	if key == nil {
		return "", newError(CodeInvalidArgument, "the signing key is nil; pass the key from ParsePrivateJWK or GenerateKey")
	}
	if !key.usable() {
		return "", errZeroPrivateKey
	}
	var opts SignOptions
	if options != nil {
		opts = *options
	}
	text, err := marshalJSON(claims)
	if err != nil {
		return "", &Error{Code: CodeInvalidArgument, Kind: KindArgument, Err: err, Message: "the claims could not be " +
			"written as JSON (" + err.Error() + "); pass a map[string]any or a struct with JSON-compatible fields"}
	}
	members, err := strictjson.ParseObject(text)
	if err != nil {
		var e *strictjson.Error
		errors.As(err, &e)
		switch e.Kind {
		case strictjson.NotObject:
			return "", newError(CodeInvalidArgument, "the claims must be a JSON object (RFC 7519, Section 4); pass a "+
				"map[string]any{\"iss\": ..., \"sub\": ..., \"aud\": ...} or a struct, not a string, number or array")
		case strictjson.Duplicate:
			return "", newError(CodeInvalidArgument, "the claims contain the same name twice (a MarshalJSON that "+
				"writes a member twice?); every verifier refuses such a token")
		case strictjson.TooDeep:
			return "", newError(CodeInvalidArgument, "the claims nest arrays or objects more than 127 levels deep, "+
				"more than any latticegate verifier reads; flatten them, or put the nested data behind an identifier "+
				"the API can look up")
		default:
			return "", newError(CodeInvalidArgument, "the claims are not valid JSON once written (a MarshalJSON that "+
				"writes invalid UTF-8?); pass claims whose strings are valid UTF-8")
		}
	}
	if err := checkClaimTypes(members); err != nil {
		return "", err
	}
	if _, hasExp := members["exp"]; hasExp {
		if opts.ExpiresIn != 0 {
			return "", newError(CodeInvalidArgument, "the claims set exp and SignOptions.ExpiresIn is given; use one of "+
				"them: leave ExpiresIn zero, or take exp out of the claims")
		}
	} else {
		lifetime := opts.ExpiresIn
		if lifetime == 0 {
			lifetime = DefaultLifetime
		}
		if lifetime < time.Second || lifetime > MaxLifetime || lifetime%time.Second != 0 {
			return "", newError(CodeInvalidArgument, "SignOptions.ExpiresIn is "+lifetime.String()+"; it must be whole "+
				"seconds between 1s and 24h. Keep tokens short-lived and use refresh tokens for long sessions, or set "+
				"exp in the claims yourself")
		}
		now := opts.Now
		if now.IsZero() {
			now = time.Now()
		}
		iat, hasIat := Claims(members).Int64("iat")
		if !hasIat {
			iat = now.Unix()
			members["iat"] = json.Number(fmt.Sprint(iat))
		}
		members["exp"] = json.Number(fmt.Sprint(iat + int64(lifetime/time.Second)))
	}
	typ := "JWT"
	if options != nil && options.Type != "" {
		typ = options.Type
	}
	payload, err := marshalJSON(members)
	if err != nil {
		return "", newError(CodeInternal, "the claims could not be written again ("+err.Error()+"); this is a bug, please report it")
	}
	return SignJWS(key, payload, &JWSOptions{Type: typ})
}

// checkClaimTypes is check_claim_types of bindings/wasm/src/tokens.rs: the
// registered claims Sign signs must have the types verifiers expect.
func checkClaimTypes(claims map[string]any) error {
	for _, name := range []string{"iss", "sub", "jti"} {
		if value, present := claims[name]; present {
			if _, ok := value.(string); !ok {
				return newError(CodeInvalidArgument, "the "+name+" claim must be a string; pass it as a Go string")
			}
		}
	}
	if value, present := claims["aud"]; present {
		valid := false
		switch aud := value.(type) {
		case string:
			valid = true
		case []any:
			valid = len(aud) > 0
			for _, one := range aud {
				if _, ok := one.(string); !ok {
					valid = false
				}
			}
		}
		if !valid {
			return newError(CodeInvalidArgument, "the aud claim must be a string or a non-empty array of strings; pass "+
				"a string, or a []string with at least one audience")
		}
	}
	for _, name := range []string{"exp", "nbf", "iat"} {
		value, present := claims[name]
		if !present {
			continue
		}
		number, ok := value.(json.Number)
		seconds, isInt := strictjson.AsInt64(number)
		if !ok || !isInt {
			return newError(CodeInvalidArgument, "the "+name+" claim must be an integer number of seconds since "+
				"1970-01-01 (NumericDate, RFC 7519, Section 2), not milliseconds or a string; use time.Now().Unix()")
		}
		// Milliseconds since 1970 are above 10^11 for any date after 1973;
		// seconds stay below that until the year 5138.
		if seconds > 99_999_999_999 {
			return newError(CodeInvalidArgument, "the "+name+" claim looks like milliseconds; JWT times are seconds "+
				"since 1970-01-01 (use time.Now().Unix())")
		}
	}
	return nil
}

// KeySource provides the issuer's public keys to a Verifier. A *JWKSet is
// one (fixed keys); a *jwks.RemoteSet is one that fetches the issuer's JWK
// Set and keeps it current. The keys always come from configuration, never
// from the token.
type KeySource interface {
	// CurrentKeys returns the keys to verify with now. An error that is
	// not an *Error is reported as ERR_JWKS_UNAVAILABLE.
	CurrentKeys(ctx context.Context) (*JWKSet, error)
}

// RefreshingKeySource is a KeySource that can fetch its keys again when a
// token names a key it does not have (the issuer may have rotated its
// keys). A Verifier asks once per token; the source decides whether a fetch
// is allowed now (package jwks: one per cool-down).
type RefreshingKeySource interface {
	KeySource
	// RefreshKeys returns a newer set than seen, or seen when no newer one
	// may be had now.
	RefreshKeys(ctx context.Context, seen *JWKSet) (*JWKSet, error)
}

// VerifierConfig configures a Verifier. Algorithms, Issuer, Keys and
// Audience (or AnyAudience) are required; nothing is taken from the token.
type VerifierConfig struct {
	// Algorithms are the algorithms accepted: required, with no default,
	// because an allow-list you wrote is what stops algorithm-confusion
	// attacks (RFC 8725, Section 3.1). For new deployments: MLDSA65.
	Algorithms []Algorithm
	// Issuer is the iss your issuer puts in its tokens, compared exactly.
	Issuer string
	// Audience lists the aud values that name this service; a token must
	// carry one of them (RFC 8725, Section 3.9).
	Audience []string
	// AnyAudience switches the audience check off. Set it only if the
	// issuer issues tokens for this service alone; never with Audience.
	AnyAudience bool
	// Keys are the issuer's public keys: a *JWKSet, a *jwks.RemoteSet, or
	// another KeySource.
	Keys KeySource
	// Type, if set, is the typ header every token must have, compared as a
	// media type (case-insensitive, "application/" optional), for example
	// "at+jwt" for access tokens (RFC 9068).
	Type string
	// ClockTolerance is the clock-skew allowance for exp, nbf and iat: whole
	// seconds, at most MaxClockTolerance; DefaultClockTolerance when zero,
	// none with NoClockTolerance.
	ClockTolerance time.Duration
	// MaxTokenLength is the longest token accepted, in bytes, checked
	// before any work; DefaultMaxTokenLength when zero.
	MaxTokenLength int
	// Now is the clock; time.Now when nil.
	Now func() time.Time
}

// Verifier verifies JWTs: ML-DSA signatures (RFC 9964) by the configured
// issuer's keys, with every check of latticegate-jose's Verifier in its
// order. It is safe for concurrent use.
type Verifier struct {
	algorithms []Algorithm
	issuer     string
	audience   []string
	anyAud     bool
	keys       KeySource
	typ        string
	leeway     int64
	maxLength  int
	now        func() time.Time
}

// VerifiedToken is a token that passed every check.
type VerifiedToken struct {
	// Claims are the token's claims.
	Claims Claims
	// Header is the protected header.
	Header Header
	// Algorithm is the algorithm that verified the signature.
	Algorithm Algorithm
	// PostQuantum is true: the Go module verifies ML-DSA tokens only.
	PostQuantum bool
	// Issuer is the trusted issuer whose key verified the token.
	Issuer string
	// KeyID is the ID of the key that verified the token.
	KeyID string
	// Payload is the verified payload, the claims as the issuer wrote them.
	// To decode it into a struct, prefer encoding/json/v2 (Go 1.27), which
	// matches names exactly and refuses duplicates; encoding/json (v1)
	// matches field names without regard to case.
	Payload []byte
}

// NewVerifier checks the configuration and returns a Verifier. Every
// mistake is an ERR_CONFIGURATION error that says what to change, so that
// it fails at start-up.
func NewVerifier(config VerifierConfig) (*Verifier, error) {
	if err := mldsaAvailable(); err != nil {
		return nil, err
	}
	if len(config.Algorithms) == 0 {
		return nil, configError("Algorithms is required and has no default: name the algorithms you accept, for " +
			"example []latticegate.Algorithm{latticegate.MLDSA65}")
	}
	var algorithms []Algorithm
	for _, alg := range config.Algorithms {
		if _, err := ParseAlgorithm(string(alg)); err != nil {
			var e *Error
			errors.As(err, &e)
			return nil, configError("Algorithms: " + e.Message)
		}
		if !containsAlgorithm(algorithms, alg) {
			algorithms = append(algorithms, alg)
		}
	}
	if config.Issuer == "" {
		return nil, configError("Issuer is required: set it to the iss value your issuer puts in its tokens, for " +
			"example \"https://id.example.com\"")
	}
	if len(config.Audience) == 0 && !config.AnyAudience {
		return nil, configError("Audience is required: the aud value that names this service, so that tokens " +
			"issued for other services are refused (RFC 8725, Section 3.9). Only if the issuer issues tokens for " +
			"this service alone, set AnyAudience instead")
	}
	if len(config.Audience) > 0 && config.AnyAudience {
		return nil, configError("both Audience and AnyAudience are set; keep Audience, which refuses tokens issued " +
			"for other services, and remove AnyAudience")
	}
	for _, audience := range config.Audience {
		if audience == "" {
			return nil, configError("Audience values must not be empty")
		}
	}
	leeway := config.ClockTolerance
	switch {
	case leeway == 0:
		leeway = DefaultClockTolerance
	case leeway == NoClockTolerance:
		leeway = 0
	case leeway < 0 || leeway > MaxClockTolerance || leeway%time.Second != 0:
		return nil, configError("ClockTolerance is " + leeway.String() + "; it covers clock skew only and must be " +
			"whole seconds from 1s to 10m (or NoClockTolerance); the default, 60s, is right for most services")
	}
	if config.Type != "" && !validType(config.Type) {
		return nil, configError("Type \"" + Sanitize(config.Type) + "\" is not a media type: give the typ value tokens " +
			"must carry, such as \"at+jwt\" (an access token, RFC 9068) or \"application/at+jwt\", or leave Type " +
			"empty for no check")
	}
	maxLength := config.MaxTokenLength
	if maxLength == 0 {
		maxLength = DefaultMaxTokenLength
	}
	if maxLength < 0 {
		return nil, configError("MaxTokenLength must be a positive number of bytes; leave it zero for the default " +
			"(16 KiB)")
	}
	if isNil(config.Keys) {
		return nil, configError("Keys is required: the issuer's public keys (a *latticegate.JWKSet) or its JWK Set " +
			"URL (jwks.New); the keys come from your configuration, never from the token. A typed nil pointer counts " +
			"as missing")
	}
	if set, ok := config.Keys.(*JWKSet); ok {
		if _, err := usableKeys(set, algorithms); err != nil {
			return nil, err
		}
	}
	now := config.Now
	if now == nil {
		now = time.Now
	}
	return &Verifier{
		algorithms: algorithms,
		issuer:     config.Issuer,
		audience:   append([]string(nil), config.Audience...),
		anyAud:     config.AnyAudience,
		keys:       config.Keys,
		typ:        config.Type,
		leeway:     int64(leeway / time.Second),
		maxLength:  maxLength,
		now:        now,
	}, nil
}

// isNil reports whether v is nil or holds a nil pointer, map, slice,
// channel or function: a typed nil KeySource would panic on the first
// request instead of failing at start-up.
func isNil(v any) bool {
	if v == nil {
		return true
	}
	value := reflect.ValueOf(v)
	switch value.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Chan, reflect.Func, reflect.Interface,
		reflect.UnsafePointer:
		return value.IsNil()
	}
	return false
}

// validType: a media type (RFC 6838, Section 4.2: restricted-name
// characters), with or without the "application/" prefix typ allows to
// leave out (RFC 7515, Section 4.1.9); what is left after the prefix must
// not be empty.
func validType(typ string) bool {
	rest := typ
	const prefix = "application/"
	if len(rest) >= len(prefix) && equalFoldASCII(rest[:len(prefix)], prefix) {
		rest = rest[len(prefix):]
	}
	if rest == "" {
		return false
	}
	slashes := 0
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$&-^_.+", c) >= 0:
		case c == '/' && i > 0 && i < len(rest)-1:
			slashes++
		default:
			return false
		}
	}
	return slashes <= 1
}

func containsAlgorithm(list []Algorithm, alg Algorithm) bool {
	for _, one := range list {
		if one == alg {
			return true
		}
	}
	return false
}

// usableKeys returns the keys of set for an allowed algorithm, refusing a
// set with none and one with two keys of the same algorithm and key ID, as
// the npm package's verifier does (bindings/wasm/src/tokens.rs,
// verifier_for).
func usableKeys(set *JWKSet, algorithms []Algorithm) ([]*PublicKey, error) {
	if err := set.check(); err != nil {
		return nil, err
	}
	var usable []*PublicKey
	for _, key := range set.keys {
		if containsAlgorithm(algorithms, key.alg) {
			usable = append(usable, key)
		}
	}
	if len(usable) == 0 {
		found := make([]string, 0, len(set.keys))
		for _, key := range set.keys {
			found = append(found, string(key.alg))
		}
		have := "none"
		if len(found) > 0 {
			have = strings.Join(found, ", ")
		}
		allowed := make([]string, 0, len(algorithms))
		for _, alg := range algorithms {
			allowed = append(allowed, string(alg))
		}
		return nil, configError("none of the keys is for an allowed algorithm: the keys are " + have + ", Algorithms " +
			"allows " + strings.Join(allowed, ", ") + "; pass the issuer's keys of an allowed algorithm (the issuer " +
			"must sign with one). Add the keys' algorithm to Algorithms only if this service's configuration is the " +
			"mistake")
	}
	for i, key := range usable {
		for _, earlier := range usable[:i] {
			if earlier.alg == key.alg && earlier.kid == key.kid {
				return nil, configError("two " + string(key.alg) + " keys have the same kid \"" + Sanitize(key.kid) +
					"\"; key IDs must pick exactly one key")
			}
		}
	}
	return usable, nil
}

// Verify verifies token and returns it with its claims. The error is an
// *Error whose code names the first check that failed, in this order:
// length; compact form; header (alg known, kid, typ and cty strings, crit,
// b64); alg in Algorithms; typ; claims JSON; iss equals Issuer; the key,
// chosen by alg and kid among the configured keys (keys embedded in the
// token are never used); signature; exp (required), nbf, iat; aud; last, a
// test token of package latticegatetest (ERR_JWT_TEST_TOKEN), unless the
// keys are a test issuer's. With a RefreshingKeySource, a token whose key
// is not in the current set makes the source fetch again (at most once per
// cool-down) before it is refused.
func (v *Verifier) Verify(ctx context.Context, token string) (*VerifiedToken, error) {
	if strings.HasPrefix(token, "Bearer ") || strings.HasPrefix(token, "bearer ") {
		return nil, newError(CodeInvalidArgument, "the token starts with 'Bearer '; pass only the token after the "+
			"scheme, or use package middleware, which reads the Authorization header")
	}
	// The length first, before any key is looked up or fetched: a token no
	// verifier reads cannot make a remote key set fetch (latticegate-tower,
	// the npm package and Python answer it so too).
	if len(token) > v.maxLength {
		_, err := parseCompact(token, v.maxLength)
		return nil, err
	}
	set, err := v.current(ctx)
	if err != nil {
		return nil, err
	}
	verified, err := v.verifyWith(token, set)
	if CodeOf(err) == CodeJWTKeyNotFound {
		if refresher, ok := v.keys.(RefreshingKeySource); ok {
			fresh, refreshErr := refresher.RefreshKeys(ctx, set)
			if refreshErr == nil && fresh != nil && fresh != set {
				verified, err = v.verifyWith(token, fresh)
			}
		}
	}
	if err != nil {
		return nil, err
	}
	// After every other check, so that only a token a trusted key really
	// signed is reported as a test token.
	if _, marked := verified.Claims[testmark.Claim]; marked && !testmark.AcceptsTestTokens(v.keys) {
		return nil, newError(CodeJWTTestToken, "the token carries "+testmark.Claim+": a test issuer (package "+
			"latticegatetest) made it, and a test token reached a real verifier, which never accepts one. A test "+
			"issuer is wired into code that verifies real requests, or its key is trusted there: remove it. In tests, "+
			"build the verifier from the test issuer's VerifierConfig or MiddlewareConfig")
	}
	return verified, nil
}

func (v *Verifier) current(ctx context.Context) (*JWKSet, error) {
	set, err := v.keys.CurrentKeys(ctx)
	if err != nil {
		var e *Error
		if errors.As(err, &e) {
			return nil, err
		}
		return nil, &Error{Code: CodeJWKSUnavailable, Kind: KindUnavailable, Err: err, Message: "the issuer's keys " +
			"are not available (" + err.Error() + "); check that the key source can reach the issuer"}
	}
	if set == nil {
		return nil, newError(CodeJWKSUnavailable, "the key source returned no keys; check that it can reach the issuer")
	}
	return set, nil
}

func (v *Verifier) verifyWith(token string, set *JWKSet) (*VerifiedToken, error) {
	usable, err := usableKeys(set, v.algorithms)
	if err != nil {
		return nil, err
	}
	parsed, err := parseCompact(token, v.maxLength)
	if err != nil {
		return nil, err
	}
	alg := parsed.header.Algorithm
	if !containsAlgorithm(v.algorithms, alg) {
		return nil, algorithmNotAllowed(string(alg))
	}
	// The presence of the typ member decides, not an empty string: a token
	// without typ never matches a required type.
	_, hasType := parsed.header.Members["typ"]
	if v.typ != "" && (!hasType || !sameMediaType(parsed.header.Type, v.typ)) {
		return nil, newError(CodeJWTTypeMismatch, "token type (typ header) is not the one this service requires, so "+
			"it is another kind of token (an ID token, for example); the issuer must issue the kind this service "+
			"requires (an access token is typed \"at+jwt\", as package issuer issues it). Change the required type "+
			"only if this service's configuration is the mistake")
	}
	claims, err := strictjson.ParseObject(parsed.payload)
	if err != nil {
		var e *strictjson.Error
		errors.As(err, &e)
		switch e.Kind {
		case strictjson.Duplicate:
			return nil, malformed("the claims have a duplicate member name")
		case strictjson.NotObject:
			return nil, malformed("the payload is not a JSON object, so it is not a JWT")
		case strictjson.TooDeep:
			return nil, malformed("the claims are nested more than 127 levels deep")
		default:
			return nil, malformed("the payload is not valid UTF-8 JSON")
		}
	}
	var issuer string
	switch iss := claims["iss"].(type) {
	case string:
		issuer = iss
	case nil:
		if _, present := claims["iss"]; present {
			return nil, invalidClaim("iss must be a string")
		}
		return nil, missingClaim("iss")
	default:
		return nil, invalidClaim("iss must be a string")
	}
	if issuer != v.issuer {
		return nil, newError(CodeJWTUnknownIssuer, "issuer \""+Sanitize(issuer)+"\" is not one this service trusts; "+
			"refuse the token, and have the client get one from this service's issuer. Change Issuer only if this "+
			"service's configuration is the mistake")
	}
	key, err := selectKey(usable, alg, parsed.header)
	if err != nil {
		return nil, err
	}
	if !key.verify([]byte(parsed.signingInput), parsed.signature) {
		return nil, signatureInvalid()
	}
	if err := v.validate(claims); err != nil {
		return nil, err
	}
	return &VerifiedToken{
		Claims:      claims,
		Header:      parsed.header,
		Algorithm:   alg,
		PostQuantum: true,
		Issuer:      v.issuer,
		KeyID:       key.kid,
		Payload:     parsed.payload,
	}, nil
}

func invalidClaim(what string) *Error {
	return newError(CodeJWTInvalidClaim, "invalid claim: "+what+"; the issuer must write the claim as RFC 7519 defines it")
}

func missingClaim(name string) *Error {
	return newError(CodeJWTMissingClaim, "required claim \""+name+"\" is missing; the issuer must include it "+
		"(package issuer sets iss, aud and exp on every token)")
}

// selectKey chooses the key by alg and kid (crates/jose/src/verifier.rs,
// select_key): with a kid, the key of that algorithm and key ID; without
// one, the only key of the algorithm.
func selectKey(keys []*PublicKey, alg Algorithm, header Header) (*PublicKey, error) {
	var candidates []*PublicKey
	for _, key := range keys {
		if key.alg == alg {
			candidates = append(candidates, key)
		}
	}
	if _, hasKid := header.Members["kid"]; hasKid {
		for _, key := range candidates {
			if key.kid == header.KeyID {
				return key, nil
			}
		}
		return nil, newError(CodeJWTKeyNotFound, "no trusted key with kid \""+Sanitize(header.KeyID)+"\" for this "+
			"issuer and algorithm; refuse the token, and if the issuer rotated its keys, reload its published JWK Set "+
			"(a *jwks.RemoteSet does this by itself)")
	}
	switch len(candidates) {
	case 0:
		return nil, newError(CodeJWTKeyNotFound, "no trusted key of this issuer matches the token's algorithm; the "+
			"issuer must sign with a key it publishes, for an algorithm this service allows")
	case 1:
		return candidates[0], nil
	default:
		return nil, newError(CodeJWTAmbiguousKey, fmt.Sprintf("token has no kid and the issuer has %d keys for its "+
			"algorithm; issue tokens with a kid header", len(candidates)))
	}
}

// validate checks the registered claims (RFC 7519, Section 4.1; RFC 8725,
// Sections 3.8 and 3.9) in the order of crates/jose/src/jwt.rs, validate.
func (v *Verifier) validate(claims map[string]any) error {
	for _, name := range []string{"sub", "jti"} {
		if value, present := claims[name]; present {
			if _, ok := value.(string); !ok {
				return invalidClaim(name + " must be a string")
			}
		}
	}
	now := v.now().Unix()
	exp, present, ok := numericDate(claims, "exp")
	if !ok {
		return invalidClaim("exp must be an integer NumericDate")
	}
	if !present {
		return missingClaim("exp")
	}
	if now >= saturatingAdd(exp, v.leeway) {
		return newError(CodeJWTExpired, fmt.Sprintf("token expired (exp %d, now %d, clock tolerance applied); the "+
			"client must get a new token", exp, now))
	}
	if nbf, present, ok := numericDate(claims, "nbf"); !ok {
		return invalidClaim("nbf must be an integer NumericDate")
	} else if present && saturatingAdd(now, v.leeway) < nbf {
		return newError(CodeJWTNotYetValid, fmt.Sprintf("token is not valid yet (nbf %d, now %d, clock tolerance "+
			"applied); retry once nbf has passed, or synchronise the issuer's and this server's clocks", nbf, now))
	}
	if iat, present, ok := numericDate(claims, "iat"); !ok {
		return invalidClaim("iat must be an integer NumericDate")
	} else if present && iat > saturatingAdd(now, v.leeway) {
		return newError(CodeJWTIssuedInFuture, fmt.Sprintf("token was issued in the future (iat %d, now %d); "+
			"synchronise the issuer's and this server's clocks (NTP)", iat, now))
	}
	var audiences []string
	audience, hasAudience := claims["aud"]
	switch aud := audience.(type) {
	case nil:
		if hasAudience {
			return invalidClaim("aud must be a string or an array of strings")
		}
	case string:
		audiences = []string{aud}
	case []any:
		for _, one := range aud {
			s, ok := one.(string)
			if !ok {
				return invalidClaim("aud must be a string or an array of strings")
			}
			audiences = append(audiences, s)
		}
	default:
		return invalidClaim("aud must be a string or an array of strings")
	}
	if v.anyAud {
		return nil
	}
	if !hasAudience {
		return missingClaim("aud")
	}
	for _, one := range audiences {
		for _, accepted := range v.audience {
			if one == accepted {
				return nil
			}
		}
	}
	return newError(CodeJWTAudienceMismatch, "token was issued for another audience (aud claim), not for this "+
		"service; the client must get a token issued for this service's audience. Change Audience only if this "+
		"service's configuration is the mistake")
}

// numericDate reads an integer NumericDate. Non-integer values, which RFC
// 7519 allows, are refused: no mainstream issuer emits them, and
// latticegate-jose refuses them too.
func numericDate(claims map[string]any, name string) (value int64, present, ok bool) {
	raw, present := claims[name]
	if !present {
		return 0, false, true
	}
	number, isNumber := raw.(json.Number)
	if !isNumber {
		return 0, true, false
	}
	value, ok = strictjson.AsInt64(number)
	return value, true, ok
}

func saturatingAdd(a, b int64) int64 {
	sum := a + b
	if b > 0 && sum < a {
		return 1<<63 - 1
	}
	return sum
}

// sameMediaType compares typ values as RFC 7515, Section 4.1.9 says:
// case-insensitively, with "application/" optional.
func sameMediaType(received, required string) bool {
	strip := func(value string) string {
		const prefix = "application/"
		if len(value) >= len(prefix) && equalFoldASCII(value[:len(prefix)], prefix) {
			return value[len(prefix):]
		}
		return value
	}
	return equalFoldASCII(strip(received), strip(required))
}

func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}
