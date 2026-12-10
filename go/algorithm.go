package latticegate

import (
	"crypto/mldsa"
	"encoding/base64"
	"strings"
)

// Algorithm is a JWS alg value of RFC 9964: one of the three ML-DSA
// parameter sets of FIPS 204. The module signs and verifies these three and
// nothing else: no classical algorithm, no "none", no HMAC.
type Algorithm string

// The ML-DSA algorithms (RFC 9964, Section 8.1.4).
const (
	// MLDSA44 is ML-DSA-44, FIPS 204 security category 2.
	MLDSA44 Algorithm = "ML-DSA-44"
	// MLDSA65 is ML-DSA-65, FIPS 204 security category 3; the default.
	MLDSA65 Algorithm = "ML-DSA-65"
	// MLDSA87 is ML-DSA-87, FIPS 204 security category 5.
	MLDSA87 Algorithm = "ML-DSA-87"
)

// DefaultAlgorithm is the algorithm of new keys when none is named:
// ML-DSA-65, the default of the pq-web and nist-default profiles.
const DefaultAlgorithm = MLDSA65

// Algorithms returns the three ML-DSA algorithms, smallest first.
func Algorithms() []Algorithm {
	return []Algorithm{MLDSA44, MLDSA65, MLDSA87}
}

// classicalNames are the JWS alg values of classical algorithms that
// latticegate-jose knows (crates/jose/src/alg.rs). The Go module verifies
// none of them; ParseAlgorithm says so instead of calling them unknown.
var classicalNames = []string{
	"ES256", "ES384", "ES512", "Ed25519", "EdDSA", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
}

// ParseAlgorithm checks an algorithm name from configuration. Names are
// exact and case-sensitive (RFC 7515, Section 4.1.1).
func ParseAlgorithm(name string) (Algorithm, error) {
	switch Algorithm(name) {
	case MLDSA44, MLDSA65, MLDSA87:
		return Algorithm(name), nil
	}
	for _, classical := range classicalNames {
		if name == classical {
			return "", newError(CodeAlgorithmNotEnabled, name+" is a classical, quantum-vulnerable algorithm; the Go "+
				"module signs and verifies ML-DSA-44, ML-DSA-65 and ML-DSA-87 only. To verify classical tokens during "+
				"a migration, use latticegate-jose with the classical feature (Rust)")
		}
	}
	lower := strings.ToLower(name)
	if lower == "none" || strings.HasPrefix(lower, "hs") {
		return "", newError(CodeUnknownAlgorithm, "\""+Sanitize(name)+"\" is never accepted: unsigned and HMAC tokens "+
			"are not post-quantum signatures; use ML-DSA-65")
	}
	message := "unknown JWS algorithm \"" + Sanitize(name) + "\"; use ML-DSA-44, ML-DSA-65 or ML-DSA-87, exactly as written"
	if suggestion := suggestAlgorithm(name); suggestion != "" {
		message += " (did you mean \"" + string(suggestion) + "\"? names are exact)"
	}
	return "", newError(CodeUnknownAlgorithm, message)
}

// suggestAlgorithm finds the ML-DSA name that name is a near miss of
// ("mldsa65", "ML DSA 65", "ml-dsa-65"): the same name once letter case and
// separators are ignored.
func suggestAlgorithm(name string) Algorithm {
	key := func(s string) string {
		var b strings.Builder
		for _, r := range strings.ToLower(s) {
			if r != '-' && r != '_' && r != ' ' {
				b.WriteRune(r)
			}
		}
		return b.String()
	}
	for _, alg := range Algorithms() {
		if key(name) == key(string(alg)) {
			return alg
		}
	}
	return ""
}

func isClassicalName(name string) bool {
	for _, classical := range classicalNames {
		if name == classical {
			return true
		}
	}
	return false
}

func (a Algorithm) valid() bool {
	return a == MLDSA44 || a == MLDSA65 || a == MLDSA87
}

func (a Algorithm) parameters() mldsa.Parameters {
	switch a {
	case MLDSA44:
		return mldsa.MLDSA44()
	case MLDSA87:
		return mldsa.MLDSA87()
	default:
		return mldsa.MLDSA65()
	}
}

// PublicKeySize is the length in bytes of a public key (FIPS 204, Table 2),
// or 0 for a name that is not an ML-DSA algorithm.
func (a Algorithm) PublicKeySize() int {
	if !a.valid() {
		return 0
	}
	return a.parameters().PublicKeySize()
}

// SignatureSize is the length in bytes of a signature (FIPS 204, Table 2),
// or 0 for a name that is not an ML-DSA algorithm.
func (a Algorithm) SignatureSize() int {
	if !a.valid() {
		return 0
	}
	return a.parameters().SignatureSize()
}

// String returns the name.
func (a Algorithm) String() string { return string(a) }

// b64 is base64url without padding (RFC 7515, Section 2).
var b64 = base64.RawURLEncoding

// decodeB64 decodes strict base64url without padding, as
// crates/jose/src/b64.rs does: padding, whitespace (encoding/base64 skips
// CR and LF), characters outside the URL-safe alphabet and non-canonical
// encodings (trailing bits that are not zero) are refused, so that every
// value has exactly one encoding.
func decodeB64(text string) ([]byte, bool) {
	if len(text)%4 == 1 {
		return nil, false
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return nil, false
		}
	}
	out, err := b64.Strict().DecodeString(text)
	if err != nil {
		return nil, false
	}
	return out, true
}

func encodeB64(data []byte) string {
	return b64.EncodeToString(data)
}

// EncodeBase64URL encodes data as base64url without padding (RFC 7515,
// Section 2), the encoding of every part of a token and of a JWK's members.
func EncodeBase64URL(data []byte) string {
	return encodeB64(data)
}

// DecodeBase64URL decodes base64url without padding as strictly as the
// verifiers do: padding, whitespace, characters outside the URL-safe
// alphabet and non-canonical encodings are refused (ERR_INVALID_ARGUMENT).
func DecodeBase64URL(text string) ([]byte, error) {
	out, ok := decodeB64(text)
	if !ok {
		return nil, newError(CodeInvalidArgument, "the text is not canonical base64url without padding (RFC 7515, "+
			"Section 2); pass it exactly as it was encoded")
	}
	return out, nil
}
