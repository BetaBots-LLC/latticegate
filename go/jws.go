package latticegate

import (
	"errors"
	"strings"

	"github.com/BetaBots-LLC/latticegate/go/internal/strictjson"
)

// DefaultMaxTokenLength is the longest token accepted for verification by
// default: 16 KiB, Node.js's default limit for all HTTP headers together.
// The largest ML-DSA-87 token with a typical OIDC payload is under 7 KB.
const DefaultMaxTokenLength = 16 * 1024

// registeredHeaderNames are the header parameters registered by RFC 7515,
// Section 4.1, which must not appear in crit (Section 4.1.11).
var registeredHeaderNames = []string{"alg", "jku", "jwk", "kid", "x5u", "x5c", "x5t", "x5t#S256", "typ", "cty", "crit"}

// Header is the protected header of a token (RFC 7515, Section 4).
type Header struct {
	// Algorithm is alg. Only ML-DSA algorithms reach a verified token.
	Algorithm Algorithm
	// KeyID is kid, or "" when the header has none.
	KeyID string
	// Type is typ, or "" when the header has none.
	Type string
	// ContentType is cty, or "" when the header has none.
	ContentType string
	// Members holds every member of the header as parsed (alg, kid, typ
	// and cty included): string, json.Number, bool, nil, []any or
	// map[string]any.
	Members map[string]any
}

// JWSOptions are the header parameters of a token signed with SignJWS.
// alg and kid always come from the key.
type JWSOptions struct {
	// Type is the typ header, such as "JWT" or "at+jwt" (RFC 8725,
	// Section 3.11); none when empty.
	Type string
	// ContentType is the cty header; none when empty.
	ContentType string
}

// JWS is a compact JWS whose signature verified.
type JWS struct {
	// Header is the protected header.
	Header Header
	// Payload is the decoded payload.
	Payload []byte
}

// SignJWS signs payload and returns the compact serialization
// BASE64URL(header) '.' BASE64URL(payload) '.' BASE64URL(signature)
// (RFC 7515, Section 7.1). The signature is hedged ML-DSA with the empty
// context over the ASCII signing input (RFC 9964, Section 5). The header is
// {"alg","kid"} from the key, with typ and cty if the options set them.
//
// Most applications sign JWTs with Sign or with package issuer instead;
// SignJWS is for payloads that are not JWT claims (the RFC 9964 examples
// sign plain text).
func SignJWS(key *PrivateKey, payload []byte, options *JWSOptions) (string, error) {
	if key == nil {
		return "", newError(CodeInvalidArgument, "the signing key is nil; pass the key from ParsePrivateJWK or GenerateKey")
	}
	header := map[string]string{"alg": string(key.alg), "kid": key.kid}
	if options != nil {
		if options.Type != "" {
			header["typ"] = options.Type
		}
		if options.ContentType != "" {
			header["cty"] = options.ContentType
		}
	}
	headerJSON, err := marshalJSON(header)
	if err != nil {
		return "", newError(CodeInternal, "the header could not be written as JSON ("+err.Error()+"); this is a bug, please report it")
	}
	input := encodeB64(headerJSON) + "." + encodeB64(payload)
	signature, err := key.sign([]byte(input))
	if err != nil {
		return "", err
	}
	return input + "." + encodeB64(signature), nil
}

// VerifyJWS verifies a compact JWS with one key that you chose: the
// header's alg must be the key's algorithm (RFC 8725, Section 3.1), crit
// may list only b64, "b64": false is refused, and a token longer than
// DefaultMaxTokenLength is refused before anything is decoded. The kid
// header is not consulted: you chose the key. For JWTs, use a Verifier,
// which also checks the claims.
func VerifyJWS(token string, key *PublicKey) (*JWS, error) {
	if key == nil {
		return nil, newError(CodeInvalidArgument, "the verification key is nil; pass the issuer's public key")
	}
	compact, err := parseCompact(token, DefaultMaxTokenLength)
	if err != nil {
		return nil, err
	}
	if compact.header.Algorithm != key.alg {
		return nil, algorithmNotAllowed(string(compact.header.Algorithm))
	}
	if !key.verify([]byte(compact.signingInput), compact.signature) {
		return nil, signatureInvalid()
	}
	return &JWS{Header: compact.header, Payload: compact.payload}, nil
}

// compact is a token split and decoded, with its header checked but
// nothing verified.
type compact struct {
	header       Header
	signingInput string
	payload      []byte
	signature    []byte
}

func malformed(what string) *Error {
	return newError(CodeJWTMalformed, "malformed token: "+what+"; pass the token exactly as the issuer produced it "+
		"(three base64url parts separated by '.', nothing added, cut or re-encoded)")
}

func algorithmNotAllowed(alg string) *Error {
	if alg == "none" {
		return newError(CodeJWTAlgorithmNotAllowed, "token is unsigned (alg \"none\"); unsigned tokens are never "+
			"accepted: the issuer must sign its tokens with ML-DSA")
	}
	return newError(CodeJWTAlgorithmNotAllowed, "algorithm \""+Sanitize(alg)+"\" is not allowed here; the issuer must "+
		"sign with an algorithm this service allows (ML-DSA) and with the key's own algorithm. Add it to Algorithms "+
		"only if this service's configuration is the mistake")
}

func signatureInvalid() *Error {
	return newError(CodeJWTSignatureInvalid, "signature verification failed: the token was altered after signing, "+
		"or was not signed by the key it names; refuse it, and if every token fails, check that you trust the "+
		"issuer's current public key")
}

// parseCompact splits and decodes a compact JWS as crates/jose/src/jws.rs
// does: the length limit first, then the structure, then the header; it
// never touches a key.
func parseCompact(token string, maxLength int) (*compact, error) {
	if len(token) > maxLength {
		return nil, newError(CodeJWTTooLarge, "token is "+itoa(len(token))+" bytes, more than the "+itoa(maxLength)+
			"-byte limit; the issuer must issue smaller tokens (fewer or shorter claims). Raise MaxTokenLength only if "+
			"this service's configuration is the mistake (its issuer's tokens are meant to be this large)")
	}
	switch dots := strings.Count(token, "."); dots {
	case 2:
	case 4:
		return nil, malformed("this has five parts: it looks like an encrypted JWE, not a signed JWS")
	default:
		return nil, malformed("a compact JWS has exactly three base64url parts separated by '.'")
	}
	first := strings.IndexByte(token, '.')
	second := first + 1 + strings.IndexByte(token[first+1:], '.')
	headerB64, payloadB64, signatureB64 := token[:first], token[first+1:second], token[second+1:]
	headerBytes, ok := decodeB64(headerB64)
	if !ok {
		return nil, malformed("the header is not canonical base64url without padding")
	}
	header, err := parseHeader(headerBytes)
	if err != nil {
		return nil, err
	}
	payload, ok := decodeB64(payloadB64)
	if !ok {
		return nil, malformed("the payload is not canonical base64url without padding")
	}
	signature, ok := decodeB64(signatureB64)
	if !ok {
		return nil, malformed("the signature is not canonical base64url without padding")
	}
	return &compact{header: header, signingInput: token[:second], payload: payload, signature: signature}, nil
}

// parseHeader parses and checks a received header (RFC 7515, Sections 4
// and 5.2; RFC 7797; RFC 8725, Section 3.1), in the order of
// latticegate-jose's Header::parse.
func parseHeader(data []byte) (Header, error) {
	var header Header
	members, err := strictjson.ParseObject(data)
	if err != nil {
		var e *strictjson.Error
		errors.As(err, &e)
		switch e.Kind {
		case strictjson.Duplicate:
			return header, malformed("the header has a duplicate member name")
		case strictjson.NotObject:
			return header, malformed("the header is not a JSON object")
		case strictjson.TooDeep:
			return header, malformed("the header is nested more than 127 levels deep")
		default:
			return header, malformed("the header is not valid UTF-8 JSON")
		}
	}
	header.Members = members
	switch alg := members["alg"].(type) {
	case string:
		// As latticegate-jose: a name it knows (ML-DSA, and the classical
		// names, which no Go verifier allows) is checked against the
		// allowed algorithms later, after the rest of the header; "none",
		// HMAC and unknown names are refused here.
		if !Algorithm(alg).valid() && !isClassicalName(alg) {
			return header, algorithmNotAllowed(alg)
		}
		header.Algorithm = Algorithm(alg)
	case nil:
		if _, present := members["alg"]; present {
			return header, malformed("the header's alg is not a string")
		}
		return header, malformed("the header has no alg")
	default:
		return header, malformed("the header's alg is not a string")
	}
	if value, present := members["kid"]; present {
		kid, ok := value.(string)
		if !ok {
			return header, malformed("the header's kid is not a string")
		}
		header.KeyID = kid
	}
	if value, present := members["typ"]; present {
		typ, ok := value.(string)
		if !ok {
			return header, malformed("the header's typ is not a string")
		}
		header.Type = typ
	}
	if value, present := members["cty"]; present {
		cty, ok := value.(string)
		if !ok {
			return header, malformed("the header's cty is not a string")
		}
		header.ContentType = cty
	}
	if err := checkCritical(members); err != nil {
		return header, err
	}
	switch b64value, present := members["b64"]; {
	case !present, b64value == true:
	case b64value == false:
		return header, newError(CodeJWTUnencodedPayload, "unencoded payloads (\"b64\": false, RFC 7797) are not "+
			"supported; the issuer must sign the base64url-encoded payload (leave b64 out of the header)")
	default:
		return header, malformed("the header's b64 is not a boolean")
	}
	return header, nil
}

// checkCritical: crit is a non-empty array of distinct names of header
// parameters that are present, are not registered by RFC 7515, and must
// all be understood (RFC 7515, Section 4.1.11). The one understood here is
// b64 (RFC 7797), and only as "b64": true.
func checkCritical(members map[string]any) error {
	value, present := members["crit"]
	if !present {
		return nil
	}
	names, ok := value.([]any)
	if !ok {
		return malformed("crit is not an array")
	}
	if len(names) == 0 {
		return malformed("crit is an empty array (RFC 7515, Section 4.1.11)")
	}
	seen := map[string]bool{}
	for _, item := range names {
		name, ok := item.(string)
		if !ok {
			return malformed("crit contains a value that is not a string")
		}
		if seen[name] {
			return malformed("crit lists a name twice")
		}
		seen[name] = true
		for _, registered := range registeredHeaderNames {
			if name == registered {
				return malformed("crit lists a header parameter registered by RFC 7515")
			}
		}
		if name != "b64" {
			return newError(CodeJWTCriticalHeader, "header marks \""+Sanitize(name)+"\" as critical (crit) and this "+
				"verifier does not process it; the issuer must not mark that extension critical, or the token is not "+
				"meant for this verifier")
		}
		if _, present := members[name]; !present {
			return malformed("crit lists a header parameter that is not present")
		}
	}
	return nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	negative := n < 0
	if negative {
		n = -n
	}
	var digits [20]byte
	i := len(digits)
	for n > 0 {
		i--
		digits[i] = byte('0' + n%10)
		n /= 10
	}
	if negative {
		i--
		digits[i] = '-'
	}
	return string(digits[i:])
}
