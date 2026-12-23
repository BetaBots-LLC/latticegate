package latticegate

import (
	"context"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/BetaBots-LLC/latticegate/go/internal/advice"
	"github.com/BetaBots-LLC/latticegate/go/internal/testmark"
)

const (
	testIssuer   = "https://id.example.com"
	testAudience = "orders-api"
)

var testNow = time.Unix(1_767_225_600, 0) // 2026-01-01T00:00:00Z

// rfc9964 holds RFC 9964, Appendix A.1 (Figures 3 to 5), as
// crates/jose/tests/vectors/rfc9964/extract.py extracted it.
type rfc9964Vector struct {
	JWK          map[string]string `json:"jwk"`
	JWS          string            `json:"jws"`
	Priv         string            `json:"priv"`
	RawPublicKey string            `json:"raw_public_key"`
	RawSignature string            `json:"raw_signature"`
	RawToSign    string            `json:"raw_to_be_signed"`
}

func rfc9964Vectors(t *testing.T) map[string]rfc9964Vector {
	t.Helper()
	text, err := os.ReadFile("../crates/jose/tests/vectors/rfc9964/appendix-a1-jose.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors map[string]rfc9964Vector
	if err := json.Unmarshal(text, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) != 3 {
		t.Fatalf("%d vectors", len(vectors))
	}
	return vectors
}

func TestRFC9964AppendixA(t *testing.T) {
	for name, v := range rfc9964Vectors(t) {
		privateJWK, _ := json.Marshal(v.JWK)
		key, err := ParsePrivateJWK(privateJWK)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		public := key.PublicKey()
		if hex.EncodeToString(public.Bytes()) != v.RawPublicKey {
			t.Errorf("%s: the public key derived from the seed is not the RFC's", name)
		}
		if public.Thumbprint() != v.JWK["kid"] || key.KeyID() != v.JWK["kid"] {
			t.Errorf("%s: thumbprint %s, kid %s, the RFC's %s", name, public.Thumbprint(), key.KeyID(), v.JWK["kid"])
		}
		verified, err := VerifyJWS(v.JWS, public)
		if err != nil {
			t.Fatalf("%s: the RFC's JWS does not verify: %v", name, err)
		}
		if string(verified.Payload) == "" || verified.Header.Algorithm != key.Algorithm() {
			t.Errorf("%s: %+v", name, verified.Header)
		}
		toSign, _ := hex.DecodeString(v.RawToSign)
		if strings.Join(strings.Split(v.JWS, ".")[:2], ".") != string(toSign) {
			t.Errorf("%s: the signing input differs from the RFC's", name)
		}
		// The RFC's examples are deterministic signatures with the empty
		// context: crypto/mldsa reproduces them byte for byte.
		signature, err := key.key.open().SignDeterministic(toSign, nil)
		if err != nil || hex.EncodeToString(signature) != v.RawSignature {
			t.Errorf("%s: crypto/mldsa's deterministic signature is not the RFC's (%v)", name, err)
		}
		publicJWK, _ := public.MarshalJSON()
		again, err := ParsePublicJWK(publicJWK)
		if err != nil || !again.Equal(public) || again.KeyID() != public.KeyID() {
			t.Errorf("%s: the public JWK does not round-trip: %v", name, err)
		}
	}
}

func mustKey(t *testing.T, alg Algorithm) *PrivateKey {
	t.Helper()
	key, err := GenerateKey(alg)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func verifierFor(t *testing.T, keys KeySource, config VerifierConfig) *Verifier {
	t.Helper()
	if config.Algorithms == nil {
		config.Algorithms = Algorithms()
	}
	if config.Issuer == "" {
		config.Issuer = testIssuer
	}
	if config.Audience == nil && !config.AnyAudience {
		config.Audience = []string{testAudience}
	}
	config.Keys = keys
	if config.Now == nil {
		config.Now = func() time.Time { return testNow }
	}
	verifier, err := NewVerifier(config)
	if err != nil {
		t.Fatal(err)
	}
	return verifier
}

func validClaims() map[string]any {
	return map[string]any{"iss": testIssuer, "sub": "user-123", "aud": testAudience, "scope": "orders:read"}
}

func TestSignAndVerifyEveryAlgorithm(t *testing.T) {
	for _, alg := range Algorithms() {
		key := mustKey(t, alg)
		token, err := Sign(key, validClaims(), &SignOptions{Now: testNow, Type: "at+jwt"})
		if err != nil {
			t.Fatal(err)
		}
		verified, err := verifierFor(t, NewJWKSet(key.PublicKey()), VerifierConfig{Type: "at+jwt"}).Verify(context.Background(), token)
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		exp, _ := verified.Claims.Int64("exp")
		if verified.Claims.Subject() != "user-123" || exp != testNow.Unix()+300 || verified.KeyID != key.KeyID() ||
			verified.Algorithm != alg || !verified.PostQuantum || verified.Header.Type != "at+jwt" {
			t.Errorf("%s: %+v", alg, verified)
		}
		if got := len(strings.Split(token, ".")[2]); got != len(EncodeBase64URL(make([]byte, alg.SignatureSize()))) {
			t.Errorf("%s: signature part of %d characters", alg, got)
		}
	}
}

// rawToken signs any header and payload text, for the checks Sign would
// never let through.
func rawToken(t *testing.T, key *PrivateKey, header, payload string) string {
	t.Helper()
	input := EncodeBase64URL([]byte(header)) + "." + EncodeBase64URL([]byte(payload))
	signature, err := key.sign([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + EncodeBase64URL(signature)
}

func claimsText(extra string) string {
	base := fmt.Sprintf(`"iss":%q,"sub":"user-123","aud":%q,"iat":%d,"exp":%d`, testIssuer, testAudience,
		testNow.Unix(), testNow.Unix()+300)
	if extra == "" {
		return "{" + base + "}"
	}
	return "{" + base + "," + extra + "}"
}

// Every check of the verifier, in its order, with the code of the first
// that fails (crates/jose/src/verifier.rs, verify_with; the npm package's
// ErrorCode order).
func TestEveryCheckInOrder(t *testing.T) {
	key := mustKey(t, MLDSA65)
	other := mustKey(t, MLDSA65)
	kid := key.KeyID()
	head := func(extra string) string {
		if extra == "" {
			return fmt.Sprintf(`{"alg":"ML-DSA-65","kid":%q,"typ":"at+jwt"}`, kid)
		}
		return fmt.Sprintf(`{"alg":"ML-DSA-65","kid":%q,"typ":"at+jwt",%s}`, kid, extra)
	}
	valid := rawToken(t, key, head(""), claimsText(""))
	parts := strings.Split(valid, ".")
	flipped := []byte(parts[2])
	if flipped[0] == 'A' {
		flipped[0] = 'B'
	} else {
		flipped[0] = 'A'
	}
	verifier := verifierFor(t, NewJWKSet(key.PublicKey()), VerifierConfig{Type: "at+jwt", MaxTokenLength: 16384,
		Algorithms: []Algorithm{MLDSA44, MLDSA65}})
	cases := []struct {
		name  string
		token string
		code  Code
	}{
		{"valid", valid, ""},
		{"too long", valid + strings.Repeat("A", 16384), CodeJWTTooLarge},
		{"five parts", valid + ".a.b", CodeJWTMalformed},
		{"two parts", parts[0] + "." + parts[1], CodeJWTMalformed},
		{"padded header", parts[0] + "=." + parts[1] + "." + parts[2], CodeJWTMalformed},
		{"standard alphabet", strings.Replace(valid, "-", "+", 1) + "", CodeJWTMalformed},
		{"header not JSON", EncodeBase64URL([]byte("{")) + "." + parts[1] + "." + parts[2], CodeJWTMalformed},
		{"duplicate header member", rawToken(t, key, `{"alg":"ML-DSA-65","alg":"ML-DSA-65"}`, claimsText("")), CodeJWTMalformed},
		{"alg none", EncodeBase64URL([]byte(`{"alg":"none"}`)) + "." + parts[1] + ".", CodeJWTAlgorithmNotAllowed},
		{"alg HS256", EncodeBase64URL([]byte(`{"alg":"HS256"}`)) + "." + parts[1] + "." + parts[2], CodeJWTAlgorithmNotAllowed},
		{"alg not a string", rawToken(t, key, `{"alg":65}`, claimsText("")), CodeJWTMalformed},
		{"no alg", rawToken(t, key, `{"kid":"x"}`, claimsText("")), CodeJWTMalformed},
		// A classical name is checked after the rest of the header.
		{"RS256 with a kid that is not a string", rawToken(t, key, `{"alg":"RS256","kid":1}`, claimsText("")), CodeJWTMalformed},
		{"RS256", rawToken(t, key, `{"alg":"RS256","typ":"at+jwt"}`, claimsText("")), CodeJWTAlgorithmNotAllowed},
		{"kid not a string", rawToken(t, key, `{"alg":"ML-DSA-65","kid":1}`, claimsText("")), CodeJWTMalformed},
		{"crit unknown", rawToken(t, key, head(`"crit":["exp"],"exp":1`), claimsText("")), CodeJWTCriticalHeader},
		{"crit registered", rawToken(t, key, head(`"crit":["kid"]`), claimsText("")), CodeJWTMalformed},
		{"crit empty", rawToken(t, key, head(`"crit":[]`), claimsText("")), CodeJWTMalformed},
		{"crit b64 absent", rawToken(t, key, head(`"crit":["b64"]`), claimsText("")), CodeJWTMalformed},
		{"b64 false", rawToken(t, key, head(`"crit":["b64"],"b64":false`), claimsText("")), CodeJWTUnencodedPayload},
		{"b64 true", rawToken(t, key, head(`"crit":["b64"],"b64":true`), claimsText("")), ""},
		{"b64 not a boolean", rawToken(t, key, head(`"b64":1`), claimsText("")), CodeJWTMalformed},
		{"payload not base64url", parts[0] + ".!." + parts[2], CodeJWTMalformed},
		{"ML-DSA-87 not allowed", rawToken(t, key, `{"alg":"ML-DSA-87"}`, claimsText("")), CodeJWTAlgorithmNotAllowed},
		{"typ JWT", rawToken(t, key, fmt.Sprintf(`{"alg":"ML-DSA-65","kid":%q,"typ":"JWT"}`, kid), claimsText("")), CodeJWTTypeMismatch},
		{"typ application/AT+JWT", rawToken(t, key, fmt.Sprintf(`{"alg":"ML-DSA-65","kid":%q,"typ":"application/AT+JWT"}`, kid), claimsText("")), ""},
		{"claims duplicate", rawToken(t, key, head(""), claimsText(`"sub":"admin"`)), CodeJWTMalformed},
		{"claims not an object", rawToken(t, key, head(""), `[]`), CodeJWTMalformed},
		{"claims invalid UTF-8", rawToken(t, key, head(""), "{\"iss\":\"\xff\"}"), CodeJWTMalformed},
		{"iss not a string", rawToken(t, key, head(""), `{"iss":1}`), CodeJWTInvalidClaim},
		{"no iss", rawToken(t, key, head(""), `{"sub":"a"}`), CodeJWTMissingClaim},
		{"unknown issuer", rawToken(t, key, head(""), `{"iss":"https://evil.example"}`), CodeJWTUnknownIssuer},
		{"unknown kid", rawToken(t, key, `{"alg":"ML-DSA-65","kid":"other","typ":"at+jwt"}`, claimsText("")), CodeJWTKeyNotFound},
		{"no kid, one key", rawToken(t, key, `{"alg":"ML-DSA-65","typ":"at+jwt"}`, claimsText("")), ""},
		{"tampered signature", parts[0] + "." + parts[1] + "." + string(flipped), CodeJWTSignatureInvalid},
		{"signed by another key", rawToken(t, other, head(""), claimsText("")), CodeJWTSignatureInvalid},
		{"short signature", parts[0] + "." + parts[1] + ".AAAA", CodeJWTSignatureInvalid},
		{"sub not a string", rawToken(t, key, head(""), claimsText(`"jti":5`)), CodeJWTInvalidClaim},
		{"exp a string", rawToken(t, key, head(""), fmt.Sprintf(`{"iss":%q,"aud":%q,"exp":"1"}`, testIssuer, testAudience)), CodeJWTInvalidClaim},
		{"exp a fraction", rawToken(t, key, head(""), fmt.Sprintf(`{"iss":%q,"aud":%q,"exp":%d.5}`, testIssuer, testAudience, testNow.Unix()+60)), CodeJWTInvalidClaim},
		{"exp -0", rawToken(t, key, head(""), fmt.Sprintf(`{"iss":%q,"aud":%q,"exp":-0}`, testIssuer, testAudience)), CodeJWTInvalidClaim},
		{"no exp", rawToken(t, key, head(""), fmt.Sprintf(`{"iss":%q,"aud":%q}`, testIssuer, testAudience)), CodeJWTMissingClaim},
		{"expired", rawToken(t, key, head(""), fmt.Sprintf(`{"iss":%q,"aud":%q,"exp":%d}`, testIssuer, testAudience, testNow.Unix()-60)), CodeJWTExpired},
		{"expired within tolerance", rawToken(t, key, head(""), fmt.Sprintf(`{"iss":%q,"aud":%q,"exp":%d}`, testIssuer, testAudience, testNow.Unix()-59)), ""},
		{"not yet valid", rawToken(t, key, head(""), claimsText(fmt.Sprintf(`"nbf":%d`, testNow.Unix()+61))), CodeJWTNotYetValid},
		{"issued in the future", rawToken(t, key, head(""), fmt.Sprintf(`{"iss":%q,"aud":%q,"iat":%d,"exp":%d}`, testIssuer, testAudience, testNow.Unix()+61, testNow.Unix()+300)), CodeJWTIssuedInFuture},
		{"aud a number", rawToken(t, key, head(""), fmt.Sprintf(`{"iss":%q,"aud":1,"exp":%d}`, testIssuer, testNow.Unix()+60)), CodeJWTInvalidClaim},
		{"no aud", rawToken(t, key, head(""), fmt.Sprintf(`{"iss":%q,"exp":%d}`, testIssuer, testNow.Unix()+60)), CodeJWTMissingClaim},
		{"another aud", rawToken(t, key, head(""), fmt.Sprintf(`{"iss":%q,"aud":["billing-api"],"exp":%d}`, testIssuer, testNow.Unix()+60)), CodeJWTAudienceMismatch},
		{"aud in a list", rawToken(t, key, head(""), fmt.Sprintf(`{"iss":%q,"aud":["billing-api",%q],"exp":%d}`, testIssuer, testAudience, testNow.Unix()+60)), ""},
		{"a test token", rawToken(t, key, head(""), claimsText(`"latticegate_test_token":true`)), CodeJWTTestToken},
		{"a test token whatever its value", rawToken(t, key, head(""), claimsText(`"latticegate_test_token":false`)), CodeJWTTestToken},
	}
	for _, c := range cases {
		_, err := verifier.Verify(context.Background(), c.token)
		checkAdvice(t, err)
		if CodeOf(err) != c.code {
			t.Errorf("%s: got %v, want %s", c.name, err, c.code)
		}
		var e *Error
		if err != nil && (!asError(err, &e) || e.Kind != KindOf(e.Code) || e.Message == "") {
			t.Errorf("%s: error without kind or message: %#v", c.name, err)
		}
	}
}

func asError(err error, target **Error) bool {
	e, ok := err.(*Error)
	*target = e
	return ok
}

func TestKeySelection(t *testing.T) {
	a, b := mustKey(t, MLDSA65), mustKey(t, MLDSA65)
	noKid := `{"alg":"ML-DSA-65"}`
	verifier := verifierFor(t, NewJWKSet(a.PublicKey(), b.PublicKey()), VerifierConfig{})
	if _, err := verifier.Verify(context.Background(), rawToken(t, a, noKid, claimsText(""))); CodeOf(err) != CodeJWTAmbiguousKey {
		t.Errorf("no kid, two keys: %v", err)
	}
	withKid := rawToken(t, b, fmt.Sprintf(`{"alg":"ML-DSA-65","kid":%q}`, b.KeyID()), claimsText(""))
	if verified, err := verifier.Verify(context.Background(), withKid); err != nil || verified.KeyID != b.KeyID() {
		t.Errorf("kid of the second key: %v", err)
	}
	only44 := verifierFor(t, NewJWKSet(mustKey(t, MLDSA44).PublicKey(), a.PublicKey()), VerifierConfig{})
	if _, err := only44.Verify(context.Background(), rawToken(t, a, `{"alg":"ML-DSA-87"}`, claimsText(""))); CodeOf(err) != CodeJWTKeyNotFound {
		t.Errorf("no key of the algorithm: %v", err)
	}
}

func TestTestTokensOnlyWithMarkedKeys(t *testing.T) {
	key := mustKey(t, MLDSA65)
	token := rawToken(t, key, `{"alg":"ML-DSA-65"}`, claimsText(`"latticegate_test_token":true`))
	set := NewJWKSet(key.PublicKey())
	if _, err := verifierFor(t, set, VerifierConfig{}).Verify(context.Background(), token); CodeOf(err) != CodeJWTTestToken {
		t.Fatalf("unmarked: %v", err)
	}
	marked := NewJWKSet(key.PublicKey())
	testmark.MarkKeys(marked)
	if _, err := verifierFor(t, marked, VerifierConfig{}).Verify(context.Background(), token); err != nil {
		t.Errorf("marked: %v", err)
	}
}

func TestConfigurationMistakesFailAtStartUp(t *testing.T) {
	key := mustKey(t, MLDSA65)
	set := NewJWKSet(key.PublicKey())
	for name, config := range map[string]VerifierConfig{
		"no algorithms":        {Issuer: testIssuer, Audience: []string{testAudience}, Keys: set},
		"RS256":                {Algorithms: []Algorithm{"RS256"}, Issuer: testIssuer, Audience: []string{testAudience}, Keys: set},
		"misspelt":             {Algorithms: []Algorithm{"mldsa65"}, Issuer: testIssuer, Audience: []string{testAudience}, Keys: set},
		"no issuer":            {Algorithms: Algorithms(), Audience: []string{testAudience}, Keys: set},
		"no audience":          {Algorithms: Algorithms(), Issuer: testIssuer, Keys: set},
		"both audiences":       {Algorithms: Algorithms(), Issuer: testIssuer, Audience: []string{testAudience}, AnyAudience: true, Keys: set},
		"no keys":              {Algorithms: Algorithms(), Issuer: testIssuer, Audience: []string{testAudience}},
		"keys of another alg":  {Algorithms: []Algorithm{MLDSA87}, Issuer: testIssuer, Audience: []string{testAudience}, Keys: set},
		"tolerance in millis":  {Algorithms: Algorithms(), Issuer: testIssuer, Audience: []string{testAudience}, Keys: set, ClockTolerance: 60000 * time.Second},
		"fractional tolerance": {Algorithms: Algorithms(), Issuer: testIssuer, Audience: []string{testAudience}, Keys: set, ClockTolerance: 1500 * time.Millisecond},
		"duplicate kid":        {Algorithms: Algorithms(), Issuer: testIssuer, Audience: []string{testAudience}, Keys: NewJWKSet(key.PublicKey(), mustKey(t, MLDSA65).PublicKey().WithKeyID(key.KeyID()))},
	} {
		_, err := NewVerifier(config)
		checkAdvice(t, err)
		if CodeOf(err) != CodeConfiguration {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSignChecksClaimsAndOptions(t *testing.T) {
	key := mustKey(t, MLDSA44)
	for name, c := range map[string]struct {
		claims  any
		options *SignOptions
	}{
		"not an object":        {[]string{"a"}, nil},
		"iss not a string":     {map[string]any{"iss": 1}, nil},
		"empty aud list":       {map[string]any{"aud": []string{}}, nil},
		"exp in milliseconds":  {map[string]any{"exp": time.Now().UnixMilli()}, nil},
		"exp and ExpiresIn":    {map[string]any{"exp": 1}, &SignOptions{ExpiresIn: time.Minute}},
		"lifetime over a day":  {map[string]any{}, &SignOptions{ExpiresIn: 25 * time.Hour}},
		"fractional lifetime":  {map[string]any{}, &SignOptions{ExpiresIn: 1500 * time.Millisecond}},
		"exp a float":          {map[string]any{"exp": 1.5}, nil},
		"unmarshallable value": {map[string]any{"f": func() {}}, nil},
	} {
		_, err := Sign(key, c.claims, c.options)
		checkAdvice(t, err)
		if CodeOf(err) != CodeInvalidArgument {
			t.Errorf("%s: %v", name, err)
		}
	}
	type typed struct {
		Issuer   string `json:"iss"`
		Audience string `json:"aud"`
		Tenant   string `json:"tenant"`
	}
	token, err := Sign(key, typed{testIssuer, testAudience, "acme"}, &SignOptions{Now: testNow, ExpiresIn: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	verified, err := verifierFor(t, NewJWKSet(key.PublicKey()), VerifierConfig{}).Verify(context.Background(), token)
	if err != nil {
		t.Fatal(err)
	}
	if exp, _ := verified.Claims.Int64("exp"); exp != testNow.Unix()+3600 || verified.Header.Type != "JWT" {
		t.Errorf("%v %v", verified.Claims, verified.Header)
	}
}

func TestJWKChecks(t *testing.T) {
	key := mustKey(t, MLDSA44)
	public := key.PublicKey()
	pub := EncodeBase64URL(public.Bytes())
	jwk := func(extra string) []byte {
		return []byte(fmt.Sprintf(`{"kty":"AKP","alg":"ML-DSA-44","pub":%q%s}`, pub, extra))
	}
	if k, err := ParsePublicJWK(jwk("")); err != nil || k.KeyID() != public.Thumbprint() {
		t.Fatalf("a JWK without kid: %v", err)
	}
	if k, err := ParsePublicJWK(jwk(`,"kid":"k1","use":"sig","key_ops":["verify"]`)); err != nil || k.KeyID() != "k1" {
		t.Errorf("kid, use, key_ops: %v", err)
	}
	for name, text := range map[string][]byte{
		"duplicate member": jwk(`,"kid":"a","kid":"b"`),
		"not an object":    []byte(`[]`),
		"kty EC":           []byte(fmt.Sprintf(`{"kty":"EC","alg":"ML-DSA-44","pub":%q}`, pub)),
		"no kty":           []byte(fmt.Sprintf(`{"alg":"ML-DSA-44","pub":%q}`, pub)),
		"alg ML-DSA-65":    []byte(fmt.Sprintf(`{"kty":"AKP","alg":"ML-DSA-65","pub":%q}`, pub)),
		"alg missing":      []byte(fmt.Sprintf(`{"kty":"AKP","pub":%q}`, pub)),
		"foreign member":   jwk(`,"crv":"P-256"`),
		"padded pub":       []byte(fmt.Sprintf(`{"kty":"AKP","alg":"ML-DSA-44","pub":"%s="}`, pub)),
		"short pub":        []byte(`{"kty":"AKP","alg":"ML-DSA-44","pub":"AAAA"}`),
		"use enc":          jwk(`,"use":"enc"`),
		"key_ops sign":     jwk(`,"key_ops":["sign"]`),
		"key_ops twice":    jwk(`,"key_ops":["verify","verify"]`),
		"kid a number":     jwk(`,"kid":1`),
		"a private JWK":    jwk(`,"priv":"AAAA"`),
		"name in capitals": []byte(fmt.Sprintf(`{"KTY":"AKP","alg":"ML-DSA-44","pub":%q}`, pub)),
	} {
		_, err := ParsePublicJWK(text)
		checkAdvice(t, err)
		if CodeOf(err) != CodeJWKInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
	privateJWK, err := key.MarshalPrivateJWK()
	if err != nil {
		t.Fatal(err)
	}
	again, err := ParsePrivateJWK(privateJWK)
	if err != nil || !again.PublicKey().Equal(public) || again.KeyID() != key.KeyID() {
		t.Fatalf("the private JWK does not round-trip: %v", err)
	}
	other := mustKey(t, MLDSA44)
	otherJWK, _ := other.MarshalPrivateJWK()
	var members map[string]string
	_ = json.Unmarshal(otherJWK, &members)
	for name, text := range map[string]string{
		"mismatched pub": fmt.Sprintf(`{"kty":"AKP","alg":"ML-DSA-44","pub":%q,"priv":%q}`, pub, members["priv"]),
		"short seed":     fmt.Sprintf(`{"kty":"AKP","alg":"ML-DSA-44","pub":%q,"priv":"AAAA"}`, pub),
		"no priv":        fmt.Sprintf(`{"kty":"AKP","alg":"ML-DSA-44","pub":%q}`, pub),
		"priv a number":  fmt.Sprintf(`{"kty":"AKP","alg":"ML-DSA-44","pub":%q,"priv":1}`, pub),
	} {
		_, err := ParsePrivateJWK([]byte(text))
		checkAdvice(t, err)
		if CodeOf(err) != CodeJWKInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := NewPrivateKeyFromSeed(MLDSA44, make([]byte, 2560)); CodeOf(err) != CodeInvalidLength {
		t.Errorf("an expanded key: %v", err)
	}
	if _, err := NewPublicKey(MLDSA65, public.Bytes()); CodeOf(err) != CodeInvalidLength {
		t.Errorf("a key of another parameter set: %v", err)
	}
}

func TestPrivateKeysNeverPrintTheirSeed(t *testing.T) {
	key, err := NewPrivateKeyFromSeed(MLDSA65, []byte(strings.Repeat("\x5a", 32)))
	if err != nil {
		t.Fatal(err)
	}
	seedHex := hex.EncodeToString(key.key.open().Bytes())
	seed64 := EncodeBase64URL(key.key.open().Bytes())
	var logged strings.Builder
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("key", "key", key)
	_, jsonErr := json.Marshal(key)
	for _, shown := range []string{
		fmt.Sprint(key), fmt.Sprintf("%v %+v %#v %s %x %q %d", key, key, key, key, key, key, key),
		fmt.Sprintf("%v", struct{ K *PrivateKey }{key}), logged.String(),
	} {
		if strings.Contains(shown, seedHex) || strings.Contains(shown, seed64) || strings.Contains(shown, "5a5a5a") {
			t.Errorf("the seed is printed: %s", shown)
		}
	}
	if jsonErr == nil {
		t.Error("json.Marshal of a private key succeeded")
	}
}

// Every fmt verb and flag, log/slog and encoding/json, over a key held in
// every way: fmt calls no method on an unexported field, nor a pointer
// method on a value.
func TestNoFormOfAPrivateKeyShowsItsSeed(t *testing.T) {
	key, err := GenerateKey(MLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	seed := key.key.open().Bytes()
	private, err := key.MarshalPrivateJWK()
	if err != nil {
		t.Fatal(err)
	}
	part := [4]byte(seed[8:12])
	type exported struct{ Key PrivateKey }
	type unexported struct{ key PrivateKey }
	type pointer struct{ key *PrivateKey }
	var none *PrivateKey
	holders := map[string]any{
		"k": key, "*k": *key, "a struct by value": exported{*key}, "an unexported field": unexported{*key},
		"a pointer to it": &unexported{*key}, "a pointer field": pointer{key}, "a slice": []PrivateKey{*key},
		"a map": map[string]PrivateKey{"k": *key}, "an any": struct{ k any }{*key}, "nil": none, "a nil field": pointer{},
		"a zero value": PrivateKey{},
	}
	// Inside a value of another type, fmt may render the bytes under another
	// verb than the one asked for (%s of a pointer to a struct prints decimals).
	shows := func(verb, text string) bool {
		for _, rendering := range []string{verb, "%d", "%x", "%#x", "% x", "%q", "%b", "%o"} {
			for _, bytes := range []any{part, [4]any{part[0], part[1], part[2], part[3]}} {
				if strings.Contains(text, strings.Trim(fmt.Sprintf(rendering, bytes), "[]{}")) {
					return true
				}
			}
		}
		return strings.Contains(text, encodeB64(seed)) || strings.Contains(strings.ToLower(text), hex.EncodeToString(part[:]))
	}
	bare := struct{ key *struct{ seed []byte } }{&struct{ seed []byte }{seed}}
	verb := "%s" // a variable: go vet refuses the constant, which is what this checks
	//lint:ignore SA5009 the verb that does not fit the value is what this checks
	if !shows(verb, fmt.Sprintf(verb, bare)) || !shows("%d", fmt.Sprint(seed)) ||
		!shows("%v", string(private)) {
		t.Fatal("this test does not see a seed that is shown")
	}
	for name, holder := range holders {
		for _, flags := range []string{"", "+", "#", " ", "0", "-", "40", ".3", "# "} {
			for verb := 'A'; verb <= 'z'; verb++ {
				if verb > 'Z' && verb < 'a' {
					continue
				}
				format := "%" + flags + string(verb)
				if text := fmt.Sprintf(format, holder); shows(format, text) {
					t.Errorf("%s with %s shows the seed: %.200s", name, format, text)
				}
			}
		}
		var text, asJSON strings.Builder
		slog.New(slog.NewTextHandler(&text, nil)).Info("key", "key", holder)
		slog.New(slog.NewJSONHandler(&asJSON, nil)).Info("key", "key", holder)
		marshalled, _ := json.Marshal(holder)
		for _, out := range []string{text.String(), asJSON.String(), string(marshalled), fmt.Sprint(holder), fmt.Sprintln(holder)} {
			if shows("%v", out) || shows("%d", out) {
				t.Errorf("%s shows the seed: %.200s", name, out)
			}
			if strings.Contains(out, "panicked") {
				t.Errorf("%s: %.200s", name, out)
			}
		}
	}
	for name, text := range map[string]string{
		"k": fmt.Sprintf("%v", key), "*k": fmt.Sprintf("%s", *key), "a field": fmt.Sprintf("%v", exported{*key}),
	} {
		if !strings.Contains(text, "ML-DSA-44, kid "+key.KeyID()+", seed redacted") {
			t.Errorf("%s does not name the key: %s", name, text)
		}
	}
	if _, err := json.Marshal(*key); err == nil {
		t.Error("json.Marshal of a private key held by value succeeded")
	}
	if none.String() != "latticegate.PrivateKey(nil)" {
		t.Errorf("nil: %s", none)
	}
}

func TestJWKSetSkipsWhatItCannotUse(t *testing.T) {
	key := mustKey(t, MLDSA65)
	public, _ := key.PublicKey().MarshalJSON()
	private, _ := key.MarshalPrivateJWK()
	document := `{"keys":[` + string(public) + `,1,{"kty":"EC","crv":"P-256"},` + string(private) +
		`,{"kty":"AKP","alg":"ML-DSA-65","pub":"AAAA","kid":"short"}]}`
	set, err := ParseJWKSet([]byte(document))
	if err != nil {
		t.Fatal(err)
	}
	if set.Len() != 1 || len(set.Skipped()) != 4 || set.Skipped()[3].KeyID != "short" {
		t.Errorf("%d keys, skipped %+v", set.Len(), set.Skipped())
	}
	for _, text := range []string{`{"keys":{}}`, `{"keys":[],"keys":[]}`, `[]`} {
		if _, err := ParseJWKSet([]byte(text)); CodeOf(err) != CodeJWKInvalid {
			t.Errorf("%s: %v", text, err)
		}
	}
	out, _ := NewJWKSet(key.PublicKey()).MarshalJSON()
	if again, err := ParseJWKSet(out); err != nil || again.Len() != 1 {
		t.Errorf("the set does not round-trip: %v", err)
	}
}

func TestAlgorithmNames(t *testing.T) {
	for name, code := range map[string]Code{
		"ML-DSA-65": "", "mldsa65": CodeUnknownAlgorithm, "none": CodeUnknownAlgorithm, "HS256": CodeUnknownAlgorithm,
		"ES256": CodeAlgorithmNotEnabled, "Dilithium3": CodeUnknownAlgorithm,
	} {
		_, err := ParseAlgorithm(name)
		checkAdvice(t, err)
		if CodeOf(err) != code {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := ParseAlgorithm("ml-dsa-65"); err == nil || !strings.Contains(err.Error(), `did you mean "ML-DSA-65"`) {
		t.Errorf("no suggestion: %v", err)
	}
}

func TestBase64URLIsStrict(t *testing.T) {
	for text, ok := range map[string]bool{
		"AA": true, "AB": false, "AAA": true, "AAB": false, "AA==": false, "A": false, "A+": false, "A/": false,
		"AA AA": false, "AA\nAA": false, "": true, "_-8": true,
	} {
		if _, err := DecodeBase64URL(text); (err == nil) != ok {
			t.Errorf("%q: %v", text, err)
		}
	}
}

func TestErrorDocsAndIs(t *testing.T) {
	err := error(NewError(CodeJWTExpired, "x"))
	var e *Error
	if !asError(err, &e) || e.Docs() != "https://latticegate.dev/docs/reference/errors#err_jwt_expired" {
		t.Errorf("docs: %v", e)
	}
	wrapped := fmt.Errorf("verify: %w", err)
	if CodeOf(wrapped) != CodeJWTExpired {
		t.Errorf("CodeOf through a wrap")
	}
	if !isCode(wrapped, CodeJWTExpired) || isCode(wrapped, CodeJWTMalformed) {
		t.Errorf("errors.Is with a code")
	}
	if got := Sanitize("a\x00bé" + strings.Repeat("c", 100)); len(got) != 64 || !strings.HasPrefix(got, "a?b?c") {
		t.Errorf("Sanitize: %q", got)
	}
}

// checkAdvice holds every message of the package to AGENTS.md rule 7: what
// went wrong, then what to do next.
func checkAdvice(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	var e *Error
	if !errors.As(err, &e) {
		t.Errorf("not an *Error: %v", err)
		return
	}
	advice.Check(t, e.Message)
}

func isCode(err error, code Code) bool {
	return errors.Is(err, &Error{Code: code})
}

// A required type is a media type; a token without typ never has it
// (crates/jose/src/verifier.rs: header.typ().is_some_and(..)).
func TestRequiredType(t *testing.T) {
	key := mustKey(t, MLDSA65)
	set := NewJWKSet(key.PublicKey())
	for _, typ := range []string{"application/", "APPLICATION/", "at jwt", "at+jwt\x00", "/jwt", "at+jwt/", "a/b/c", "é"} {
		_, err := NewVerifier(VerifierConfig{Algorithms: Algorithms(), Issuer: testIssuer,
			Audience: []string{testAudience}, Keys: set, Type: typ})
		checkAdvice(t, err)
		if CodeOf(err) != CodeConfiguration {
			t.Errorf("Type %q: %v", typ, err)
		}
	}
	for _, typ := range []string{"at+jwt", "application/at+jwt", "JWT", "application/example+jwt", "text/plain"} {
		if _, err := NewVerifier(VerifierConfig{Algorithms: Algorithms(), Issuer: testIssuer,
			Audience: []string{testAudience}, Keys: set, Type: typ}); err != nil {
			t.Errorf("Type %q: %v", typ, err)
		}
	}
	verifier := verifierFor(t, set, VerifierConfig{Type: "at+jwt"})
	for header, want := range map[string]Code{
		fmt.Sprintf(`{"alg":"ML-DSA-65","kid":%q}`, key.KeyID()):                CodeJWTTypeMismatch,
		fmt.Sprintf(`{"alg":"ML-DSA-65","kid":%q,"typ":""}`, key.KeyID()):       CodeJWTTypeMismatch,
		fmt.Sprintf(`{"alg":"ML-DSA-65","kid":%q,"typ":"AT+JWT"}`, key.KeyID()): "",
	} {
		_, err := verifier.Verify(context.Background(), rawToken(t, key, header, claimsText("")))
		if CodeOf(err) != want {
			t.Errorf("%s: %v, want %s", header, err, want)
		}
	}
}

// An empty kid in a private JWK stays empty on both halves, as
// latticegate-jose keeps it: its tokens select its own public key.
func TestEmptyKidIsKeptOnBothHalves(t *testing.T) {
	key := mustKey(t, MLDSA44)
	text, _ := key.MarshalPrivateJWK()
	var members map[string]any
	_ = json.Unmarshal(text, &members)
	members["kid"] = ""
	withEmpty, _ := json.Marshal(members)
	parsed, err := ParsePrivateJWK(withEmpty)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.KeyID() != "" || parsed.PublicKey().KeyID() != "" {
		t.Fatalf("kid %q, public kid %q", parsed.KeyID(), parsed.PublicKey().KeyID())
	}
	publicJWK, _ := parsed.PublicKey().MarshalJSON()
	public, err := ParsePublicJWK(publicJWK)
	if err != nil || public.KeyID() != "" {
		t.Fatalf("the public JWK: %v %q", err, public.KeyID())
	}
	token, err := Sign(parsed, validClaims(), &SignOptions{Now: testNow})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifierFor(t, NewJWKSet(public), VerifierConfig{}).Verify(context.Background(), token); err != nil {
		t.Errorf("a token of a key with an empty kid: %v", err)
	}
}

// Nil and zero values fail with an error at construction, never with a
// panic at a request.
func TestNilAndZeroValues(t *testing.T) {
	var remote *nilSource
	for name, keys := range map[string]KeySource{
		"NewJWKSet(nil)":        NewJWKSet(nil),
		"a zero PublicKey":      NewJWKSet(&PublicKey{}),
		"a nil *JWKSet":         (*JWKSet)(nil),
		"a typed nil pointer":   remote,
		"a set with a nil, too": NewJWKSet(mustKey(t, MLDSA65).PublicKey(), nil),
	} {
		_, err := NewVerifier(VerifierConfig{Algorithms: Algorithms(), Issuer: testIssuer,
			Audience: []string{testAudience}, Keys: keys})
		checkAdvice(t, err)
		if CodeOf(err) != CodeConfiguration {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := NewJWKSet(nil).MarshalJSON(); CodeOf(err) != CodeConfiguration {
		t.Errorf("MarshalJSON of a set with nil: %v", err)
	}
	if _, err := PublicKeyFromMLDSA(&mldsa.PublicKey{}); CodeOf(err) != CodeInvalidArgument {
		t.Errorf("a zero mldsa.PublicKey: %v", err)
	}
	if _, err := PrivateKeyFromMLDSA(&mldsa.PrivateKey{}); CodeOf(err) != CodeInvalidArgument {
		t.Errorf("a zero mldsa.PrivateKey: %v", err)
	}
	if _, err := Sign(&PrivateKey{}, validClaims(), nil); CodeOf(err) != CodeInvalidArgument {
		t.Errorf("Sign with a zero PrivateKey: %v", err)
	}
	if _, err := (&PrivateKey{}).MarshalPrivateJWK(); CodeOf(err) != CodeInvalidArgument {
		t.Errorf("MarshalPrivateJWK of a zero PrivateKey: %v", err)
	}
	if _, err := (&PublicKey{}).MarshalJSON(); err == nil || (&PublicKey{}).Equal(&PublicKey{}) {
		t.Errorf("a zero PublicKey marshals or equals: %v", err)
	}
	if (*PublicKey)(nil).String() == "" || (*PrivateKey)(nil).String() == "" {
		t.Error("a nil key does not print")
	}
}

type nilSource struct{}

func (*nilSource) CurrentKeys(context.Context) (*JWKSet, error) { return nil, nil }

// A key source of any shape: one whose dynamic value cannot be a map key
// (a struct with an interface field holding a map) must not panic the
// check for test tokens.
type wrappedSource struct {
	inner KeySource
	extra any
}

func (w wrappedSource) CurrentKeys(ctx context.Context) (*JWKSet, error) {
	return w.inner.CurrentKeys(ctx)
}

func TestTestTokenCheckWithAnyKeySource(t *testing.T) {
	key := mustKey(t, MLDSA65)
	source := wrappedSource{inner: NewJWKSet(key.PublicKey()), extra: map[string]int{"a": 1}}
	token := rawToken(t, key, `{"alg":"ML-DSA-65"}`, claimsText(`"latticegate_test_token":true`))
	_, err := verifierFor(t, source, VerifierConfig{}).Verify(context.Background(), token)
	if CodeOf(err) != CodeJWTTestToken {
		t.Errorf("%v", err)
	}
	testmark.MarkKeys(source) // not a pointer: never marked
	if testmark.AcceptsTestTokens(source) {
		t.Error("a value that is not a pointer was marked")
	}
}

// unreachableKeys is a key source whose keys can never be had, counting
// how often it is asked.
type unreachableKeys struct{ asked int }

func (u *unreachableKeys) CurrentKeys(context.Context) (*JWKSet, error) {
	u.asked++
	return nil, errors.New("connection refused")
}

// A token no verifier reads is refused before any key is looked up, so it
// cannot make a remote key set fetch, even while the keys are unavailable
// (latticegate-tower, the npm package and Python answer it so too).
func TestAnOverLongTokenIsRefusedBeforeTheKeys(t *testing.T) {
	keys := &unreachableKeys{}
	verifier := verifierFor(t, keys, VerifierConfig{})
	_, err := verifier.Verify(context.Background(), strings.Repeat("A", DefaultMaxTokenLength+1))
	if CodeOf(err) != CodeJWTTooLarge || keys.asked != 0 {
		t.Fatalf("got %v after %d key lookups; want ERR_JWT_TOO_LARGE and none", err, keys.asked)
	}
	_, err = verifier.Verify(context.Background(), strings.Repeat("A", DefaultMaxTokenLength))
	if CodeOf(err) != CodeJWKSUnavailable || keys.asked != 1 {
		t.Fatalf("at the limit: got %v after %d key lookups; want ERR_JWKS_UNAVAILABLE after one", err, keys.asked)
	}
}
