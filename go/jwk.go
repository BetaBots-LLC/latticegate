package latticegate

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"

	"github.com/BetaBots-LLC/latticegate/go/internal/strictjson"
)

// SeedSize is the length of an ML-DSA private key: the 32-byte seed ξ of
// FIPS 204, Algorithm 1. The seed is the private key everywhere in
// latticegate (ADR 0004); expanded private keys are never imported.
const SeedSize = mldsa.PrivateKeySize

// foreignMembers are members of other key types (crv, x, y, d, n, e, ...),
// which an AKP key must not have (crates/jose/src/jwk.rs).
var foreignMembers = []string{"crv", "x", "y", "d", "n", "e", "p", "q", "dp", "dq", "qi", "oth", "k"}

// privateMembers are the members that carry private or symmetric key
// material in any key type.
var privateMembers = []string{"priv", "d", "p", "q", "dp", "dq", "qi", "k"}

var (
	availableOnce sync.Once
	availableErr  error
)

// mldsaAvailable reports whether crypto/mldsa works in this build. With the
// FIPS 140-3 Go Cryptographic Module v1.0.0 selected (GOFIPS140=v1.0.0) its
// constructors and Verify return errors; everything here then fails closed.
func mldsaAvailable() error {
	availableOnce.Do(func() {
		if _, err := mldsa.NewPublicKey(mldsa.MLDSA44(), make([]byte, mldsa.MLDSA44PublicKeySize)); err != nil {
			availableErr = configError("crypto/mldsa is unavailable in this build (" + err.Error() + "): the FIPS 140-3 " +
				"Go Cryptographic Module v1.0.0 has no ML-DSA. Build with GOFIPS140=latest, or a module version v1.26.0 or " +
				"later")
		}
	})
	return availableErr
}

// keyAdvice is what to do about a JWK that does not import, as
// latticegate-jose's InvalidKey says it.
const keyAdvice = "; pass an AKP JWK as PrivateKey.MarshalPrivateJWK (private) or PublicKey.MarshalJSON (public) " +
	"writes it, or as RFC 9964 defines it"

func keyError(message string) *Error {
	return newError(CodeJWKInvalid, message+keyAdvice)
}

// ---------------------------------------------------------------- public keys

// PublicKey is an ML-DSA public key with its key ID: a public AKP JWK of
// RFC 9964. It is safe for concurrent use.
type PublicKey struct {
	alg Algorithm
	key *mldsa.PublicKey
	kid string
}

// NewPublicKey makes a public key from its encoding (FIPS 204,
// Algorithm 22, pkEncode). Its key ID is its RFC 9964 thumbprint. FIPS 204,
// Algorithm 23 (pkDecode) accepts every encoding of the right length: the
// length is the whole check.
func NewPublicKey(alg Algorithm, encoding []byte) (*PublicKey, error) {
	if !alg.valid() {
		_, err := ParseAlgorithm(string(alg))
		return nil, err
	}
	if err := mldsaAvailable(); err != nil {
		return nil, err
	}
	if len(encoding) != alg.PublicKeySize() {
		return nil, newError(CodeInvalidLength, fmt.Sprintf("an %s public key is %d bytes, not %d; pass the key of "+
			"the algorithm you name (FIPS 204, Table 2)", alg, alg.PublicKeySize(), len(encoding)))
	}
	key, err := mldsa.NewPublicKey(alg.parameters(), encoding)
	if err != nil {
		return nil, newError(CodeInternal, "crypto/mldsa refused a public key of the right length ("+err.Error()+
			"); this is a bug, please report it")
	}
	public := &PublicKey{alg: alg, key: key}
	public.kid = public.Thumbprint()
	return public, nil
}

// PublicKeyFromMLDSA wraps a crypto/mldsa public key. Its key ID is its
// RFC 9964 thumbprint.
func PublicKeyFromMLDSA(key *mldsa.PublicKey) (*PublicKey, error) {
	params, encoding, ok := mldsaPublic(key)
	if !ok {
		return nil, newError(CodeInvalidArgument, "the crypto/mldsa public key is nil or a zero value; pass one "+
			"from mldsa.NewPublicKey or PrivateKey.PublicKey")
	}
	return NewPublicKey(algorithmOf(params), encoding)
}

// mldsaPublic reads a crypto/mldsa public key, which panics when it is a
// zero value (&mldsa.PublicKey{}).
func mldsaPublic(key *mldsa.PublicKey) (params mldsa.Parameters, encoding []byte, ok bool) {
	if key == nil {
		return params, nil, false
	}
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	params = key.Parameters()
	if params != mldsa.MLDSA44() && params != mldsa.MLDSA65() && params != mldsa.MLDSA87() {
		return params, nil, false
	}
	return params, key.Bytes(), true
}

func algorithmOf(params mldsa.Parameters) Algorithm {
	switch params {
	case mldsa.MLDSA44():
		return MLDSA44
	case mldsa.MLDSA87():
		return MLDSA87
	default:
		return MLDSA65
	}
}

// ParsePublicJWK imports a public AKP JWK (RFC 9964, Sections 3 and 6),
// with every check of latticegate-jose's VerifyingKey::from_jwk: a strict
// JSON object; kty "AKP"; alg one of the three ML-DSA names; no member of
// another key type; pub canonical base64url of the length FIPS 204 gives the
// algorithm; use "sig" if present; key_ops, if present, an array of distinct
// strings with "verify"; kid a string. A JWK with priv is refused: publish
// and import public keys only. Without a kid, the key ID is the thumbprint.
func ParsePublicJWK(data []byte) (*PublicKey, error) {
	members, err := parseJWKText(data)
	if err != nil {
		return nil, err
	}
	return publicFromMembers(members)
}

func publicFromMembers(members map[string]any) (*PublicKey, error) {
	if _, ok := members["priv"]; ok {
		return nil, newError(CodeJWKInvalid, "this JWK contains a private key (priv); publish and import only the "+
			"public JWK (PrivateKey.PublicKey().MarshalJSON()), or use ParsePrivateJWK")
	}
	parsed, err := parseAKP(members, "verify")
	if err != nil {
		return nil, err
	}
	key, err := NewPublicKey(parsed.alg, parsed.public)
	if err != nil {
		return nil, err
	}
	if parsed.hasKid {
		key.kid = parsed.kid
	}
	return key, nil
}

// usable reports whether k was made by this package, not a nil pointer or
// a zero value.
func (k *PublicKey) usable() bool { return k != nil && k.key != nil && k.alg.valid() }

// Algorithm returns the key's algorithm.
func (k *PublicKey) Algorithm() Algorithm { return k.alg }

// KeyID returns the key ID: the JWK's kid, or the RFC 9964 thumbprint.
func (k *PublicKey) KeyID() string { return k.kid }

// WithKeyID returns a copy of the key with another key ID; "" restores the
// thumbprint.
func (k *PublicKey) WithKeyID(kid string) *PublicKey {
	copied := *k
	if kid == "" {
		kid = k.Thumbprint()
	}
	copied.kid = kid
	return &copied
}

// Bytes returns the key's encoding (nil for a zero PublicKey).
func (k *PublicKey) Bytes() []byte {
	if !k.usable() {
		return nil
	}
	return k.key.Bytes()
}

// MLDSAKey returns the key as a crypto/mldsa public key, for use with the
// standard library (crypto/x509, crypto/tls).
func (k *PublicKey) MLDSAKey() *mldsa.PublicKey { return k.key }

// Equal reports whether both keys have the same algorithm and encoding.
// Key IDs are not compared.
func (k *PublicKey) Equal(other *PublicKey) bool {
	return k.usable() && other.usable() && k.alg == other.alg && bytes.Equal(k.key.Bytes(), other.key.Bytes())
}

// Thumbprint returns the RFC 7638 thumbprint of the key as RFC 9964,
// Section 6 defines it for AKP keys: the base64url SHA-256 of
// {"alg":...,"kty":"AKP","pub":...}, members in that order.
func (k *PublicKey) Thumbprint() string {
	if !k.usable() {
		return ""
	}
	canonical := `{"alg":"` + string(k.alg) + `","kty":"AKP","pub":"` + encodeB64(k.key.Bytes()) + `"}`
	sum := sha256.Sum256([]byte(canonical))
	return encodeB64(sum[:])
}

// MarshalJSON returns the public JWK: {"alg","kid","kty":"AKP","pub"}.
func (k *PublicKey) MarshalJSON() ([]byte, error) {
	if !k.usable() {
		return nil, errZeroPublicKey
	}
	return marshalJSON(k.jwkMembers())
}

var errZeroPublicKey = newError(CodeInvalidArgument, "the PublicKey is nil or a zero value; make public keys with "+
	"ParsePublicJWK, NewPublicKey or PrivateKey.PublicKey")

func (k *PublicKey) jwkMembers() map[string]string {
	return map[string]string{"alg": string(k.alg), "kid": k.kid, "kty": "AKP", "pub": encodeB64(k.key.Bytes())}
}

// String describes the key without its encoding.
func (k *PublicKey) String() string {
	if k == nil {
		return "latticegate.PublicKey(nil)"
	}
	return "latticegate.PublicKey{" + string(k.alg) + ", kid " + k.kid + "}"
}

func (k *PublicKey) verify(message, signature []byte) bool {
	return k.usable() && mldsa.Verify(k.key, message, signature, nil) == nil
}

// ---------------------------------------------------------------- private keys

// PrivateKey is an ML-DSA private key: its 32-byte seed (ADR 0004), with
// its algorithm and key ID. It is safe for concurrent use.
//
// It never prints its seed: fmt, log/slog and encoding/json show only the
// algorithm and the key ID (MarshalJSON refuses; export it with
// MarshalPrivateJWK, deliberately). That holds for a *PrivateKey, for a
// PrivateKey copied by value, and for a struct that has either as a field,
// exported or not. Go cannot promise that the seed is
// wiped from memory when the key is no longer used: crypto/mldsa keeps it,
// and the garbage collector may have copied it.
type PrivateKey struct {
	alg    Algorithm
	key    *sealedKey
	kid    string
	public *PublicKey
}

// sealedKey keeps a crypto/mldsa key where reflection cannot follow it: in
// a function. Methods are not enough: fmt calls none on an unexported field,
// nor a pointer method on a value, and then prints what the field points to,
// seed included.
type sealedKey struct {
	open func() *mldsa.PrivateKey
}

func seal(key *mldsa.PrivateKey) *sealedKey {
	return &sealedKey{open: func() *mldsa.PrivateKey { return key }}
}

// GenerateKey makes a new private key from the system's random source.
func GenerateKey(alg Algorithm) (*PrivateKey, error) {
	if !alg.valid() {
		_, err := ParseAlgorithm(string(alg))
		return nil, err
	}
	if err := mldsaAvailable(); err != nil {
		return nil, err
	}
	key, err := mldsa.GenerateKey(alg.parameters())
	if err != nil {
		return nil, &Error{Code: CodeRandomSource, Kind: KindRandom, Err: err, Message: "no key was generated (" +
			err.Error() + "); retry, and check the system's random source if it keeps failing"}
	}
	return newPrivateKey(alg, key)
}

// NewPrivateKeyFromSeed makes the private key of a 32-byte seed (FIPS 204,
// Algorithm 6, ML-DSA.KeyGen_internal). An expanded private key (2,560,
// 4,032 or 4,896 bytes) is refused: pass the seed.
func NewPrivateKeyFromSeed(alg Algorithm, seed []byte) (*PrivateKey, error) {
	if !alg.valid() {
		_, err := ParseAlgorithm(string(alg))
		return nil, err
	}
	if err := mldsaAvailable(); err != nil {
		return nil, err
	}
	if len(seed) != SeedSize {
		return nil, newError(CodeInvalidLength, fmt.Sprintf("a private key is the %d-byte ML-DSA seed, not %d bytes; "+
			"expanded private keys are not supported (ADR 0004): pass the seed (the priv member of an AKP JWK)", SeedSize,
			len(seed)))
	}
	key, err := mldsa.NewPrivateKey(alg.parameters(), seed)
	if err != nil {
		return nil, newError(CodeInternal, "crypto/mldsa refused a 32-byte seed ("+err.Error()+"); this is a bug, "+
			"please report it")
	}
	return newPrivateKey(alg, key)
}

// PrivateKeyFromMLDSA wraps a crypto/mldsa private key. Its key ID is the
// thumbprint of its public key. The module never hands the crypto/mldsa key
// back out: printed with fmt, a *mldsa.PrivateKey shows its seed.
func PrivateKeyFromMLDSA(key *mldsa.PrivateKey) (*PrivateKey, error) {
	var public *mldsa.PublicKey
	if key != nil {
		func() {
			defer func() { _ = recover() }()
			public = key.PublicKey()
		}()
	}
	params, _, ok := mldsaPublic(public)
	if !ok {
		return nil, newError(CodeInvalidArgument, "the crypto/mldsa private key is nil or a zero value; pass one "+
			"from mldsa.GenerateKey or mldsa.NewPrivateKey")
	}
	return newPrivateKey(algorithmOf(params), key)
}

func newPrivateKey(alg Algorithm, key *mldsa.PrivateKey) (*PrivateKey, error) {
	public, err := NewPublicKey(alg, key.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}
	return &PrivateKey{alg: alg, key: seal(key), kid: public.kid, public: public}, nil
}

// ParsePrivateJWK imports a private AKP JWK (RFC 9964, Sections 3, 4 and
// 7.4), with every check of ParsePublicJWK (key_ops, if present, must allow
// "sign"), and: priv is the 32-byte seed, canonical base64url, and the
// public key derived from it is pub.
func ParsePrivateJWK(data []byte) (*PrivateKey, error) {
	members, err := parseJWKText(data)
	if err != nil {
		return nil, err
	}
	privText, hasPriv := members["priv"]
	delete(members, "priv")
	if hasPriv {
		if _, ok := privText.(string); !ok {
			return nil, keyError("priv must be a base64url string")
		}
	}
	parsed, err := parseAKP(members, "sign")
	if err != nil {
		return nil, err
	}
	if !hasPriv {
		return nil, newError(CodeJWKInvalid, "this is a public JWK (no priv member); use ParsePublicJWK")
	}
	text := privText.(string)
	seed, ok := decodeB64(text)
	if !ok || len(text) != 43 || len(seed) != SeedSize {
		return nil, keyError("priv must be the 32-byte ML-DSA seed, base64url-encoded without padding " +
			"(RFC 9964, Section 4); expanded private keys are not supported")
	}
	key, err := NewPrivateKeyFromSeed(parsed.alg, seed)
	clear(seed)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(key.public.Bytes(), parsed.public) {
		return nil, keyError("pub does not match the public key derived from priv (RFC 9964, Section 7.4)")
	}
	if parsed.hasKid {
		// The same kid on both halves, even an empty one, as
		// latticegate-jose's SigningKey::from_jwk keeps it: the kid the
		// key's tokens carry always selects its own public key.
		key.kid = parsed.kid
		public := *key.public
		public.kid = parsed.kid
		key.public = &public
	}
	return key, nil
}

// Algorithm returns the key's algorithm.
func (k *PrivateKey) Algorithm() Algorithm { return k.alg }

// KeyID returns the key ID: the JWK's kid, or the thumbprint of the public
// key. Tokens signed with the key carry it in their kid header.
func (k *PrivateKey) KeyID() string { return k.kid }

// WithKeyID returns a copy of the key with another key ID; "" restores the
// thumbprint.
func (k *PrivateKey) WithKeyID(kid string) *PrivateKey {
	copied := *k
	copied.public = k.public.WithKeyID(kid)
	copied.kid = copied.public.kid
	return &copied
}

// PublicKey returns the public key, with the same key ID (nil for a zero
// PrivateKey).
func (k *PrivateKey) PublicKey() *PublicKey {
	if k == nil {
		return nil
	}
	return k.public
}

func (k *PrivateKey) usable() bool { return k != nil && k.key != nil && k.public.usable() }

// MarshalPrivateJWK returns the private JWK, {"alg","kid","kty":"AKP",
// "priv","pub"}, priv being the seed. It is a secret: store it in a secret
// store, never in a log, a repository or a client.
func (k *PrivateKey) MarshalPrivateJWK() ([]byte, error) {
	if !k.usable() {
		return nil, errZeroPrivateKey
	}
	seed := k.key.open().Bytes()
	defer clear(seed)
	kid, err := marshalJSON(k.kid)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	b.Grow(200 + 4*len(k.public.Bytes())/3)
	b.WriteString(`{"alg":"`)
	b.WriteString(string(k.alg))
	b.WriteString(`","kid":`)
	b.Write(kid)
	b.WriteString(`,"kty":"AKP","priv":"`)
	b.WriteString(encodeB64(seed))
	b.WriteString(`","pub":"`)
	b.WriteString(encodeB64(k.public.Bytes()))
	b.WriteString(`"}`)
	return b.Bytes(), nil
}

// MarshalJSON refuses: a private key is not written as JSON by accident
// (in a log line or an API response). Use MarshalPrivateJWK.
func (PrivateKey) MarshalJSON() ([]byte, error) {
	return nil, errors.New("latticegate: a PrivateKey is not marshalled to JSON; export it deliberately with " +
		"MarshalPrivateJWK, or marshal PublicKey() for the public JWK")
}

var errZeroPrivateKey = newError(CodeInvalidArgument, "the PrivateKey is nil or a zero value; make private keys "+
	"with ParsePrivateJWK, GenerateKey or NewPrivateKeyFromSeed")

// String describes the key without its seed.
func (k *PrivateKey) String() string {
	if k == nil {
		return "latticegate.PrivateKey(nil)"
	}
	return "latticegate.PrivateKey{" + string(k.alg) + ", kid " + k.kid + ", seed redacted}"
}

// Format prints String for every verb, so that no fmt verb shows the seed,
// for a key held by value too (fmt prints a nil *PrivateKey as <nil>).
func (k PrivateKey) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(k.String()))
}

// LogValue is what log/slog records for the key: its algorithm and key ID.
func (k *PrivateKey) LogValue() slog.Value {
	if k == nil {
		return slog.StringValue(k.String())
	}
	return slog.GroupValue(slog.String("alg", string(k.alg)), slog.String("kid", k.kid))
}

// sign signs message with hedged ML-DSA and the empty context (RFC 9964,
// Section 5; FIPS 204, Algorithm 2).
func (k *PrivateKey) sign(message []byte) ([]byte, error) {
	if !k.usable() {
		return nil, errZeroPrivateKey
	}
	signature, err := k.key.open().Sign(nil, message, nil)
	if err != nil {
		return nil, &Error{Code: CodeRandomSource, Kind: KindRandom, Err: err, Message: "nothing was signed (" +
			err.Error() + "); retry, and check the system's random source if it keeps failing"}
	}
	return signature, nil
}

// ---------------------------------------------------------------- AKP members

type akp struct {
	alg    Algorithm
	public []byte
	kid    string
	hasKid bool
}

func parseJWKText(data []byte) (map[string]any, error) {
	members, err := strictjson.ParseObject(data)
	if err != nil {
		var e *strictjson.Error
		errors.As(err, &e)
		switch e.Kind {
		case strictjson.Duplicate:
			return nil, keyError("the JWK has a duplicate member name")
		case strictjson.NotObject:
			return nil, keyError("a JWK is a JSON object (RFC 7517, Section 4)")
		case strictjson.TooDeep:
			return nil, keyError("the JWK is nested more than 127 levels deep")
		default:
			return nil, keyError("the JWK is not valid JSON")
		}
	}
	return members, nil
}

// parseAKP checks the members every AKP key has (crates/jose/src/jwk.rs,
// parse_akp_common), in its order.
func parseAKP(members map[string]any, use string) (akp, error) {
	var out akp
	switch kty := members["kty"].(type) {
	case string:
		if kty != "AKP" {
			return out, keyError("kty is not AKP; ML-DSA keys are AKP keys (RFC 9964), and the Go module imports no " +
				"classical keys")
		}
	case nil:
		if _, present := members["kty"]; present {
			return out, keyError("kty must be a string")
		}
		return out, keyError("the JWK has no kty member")
	default:
		return out, keyError("kty must be a string")
	}
	switch alg := members["alg"].(type) {
	case string:
		if !Algorithm(alg).valid() {
			return out, keyError("alg is not ML-DSA-44, ML-DSA-65 or ML-DSA-87")
		}
		out.alg = Algorithm(alg)
	case nil:
		if _, present := members["alg"]; present {
			return out, keyError("alg must be a string")
		}
		return out, keyError("alg is required on AKP keys (RFC 9964, Section 3); it binds the key to one algorithm")
	default:
		return out, keyError("alg must be a string")
	}
	for _, name := range foreignMembers {
		if _, present := members[name]; present {
			return out, keyError("the JWK has a member of another key type (crv, x, y, d, n, e, …); AKP keys have " +
				"only alg, pub and priv")
		}
	}
	switch pub := members["pub"].(type) {
	case string:
		decoded, ok := decodeB64(pub)
		if !ok {
			return out, keyError("pub is not canonical base64url without padding")
		}
		out.public = decoded
	case nil:
		if _, present := members["pub"]; present {
			return out, keyError("pub must be a base64url string")
		}
		return out, keyError("the JWK has no pub member (RFC 9964, Section 3)")
	default:
		return out, keyError("pub must be a base64url string")
	}
	if len(out.public) != out.alg.PublicKeySize() {
		return out, keyError("pub has the wrong length for the key's alg (FIPS 204, Table 2)")
	}
	if value, present := members["use"]; present && value != "sig" {
		return out, keyError("use must be \"sig\" for a signature key")
	}
	if value, present := members["key_ops"]; present {
		ops, ok := value.([]any)
		if !ok {
			return out, keyError("key_ops must be an array of strings")
		}
		seen := map[string]bool{}
		for _, op := range ops {
			name, ok := op.(string)
			if !ok {
				return out, keyError("key_ops must be an array of strings")
			}
			if seen[name] {
				return out, keyError("key_ops has a duplicate value (RFC 7517, Section 4.3)")
			}
			seen[name] = true
		}
		if !seen[use] {
			return out, keyError("key_ops does not permit this use of the key (sign or verify)")
		}
	}
	if value, present := members["kid"]; present {
		kid, ok := value.(string)
		if !ok {
			return out, keyError("kid must be a string")
		}
		out.kid, out.hasKid = kid, true
	}
	return out, nil
}

// ---------------------------------------------------------------- JWK Sets

// SkippedKey is an entry of a JWK Set that was not imported, and why.
type SkippedKey struct {
	// Index is the entry's position in the keys array.
	Index int
	// KeyID is the entry's kid, if it had a string one.
	KeyID string
	// Reason says why it was skipped.
	Reason string
}

// JWKSet is a set of public keys (RFC 7517, Section 5). It is also a
// KeySource that always returns itself: pass it as the keys of a Verifier
// to trust exactly these keys.
type JWKSet struct {
	keys    []*PublicKey
	skipped []SkippedKey
	// invalid says why a set made with NewJWKSet cannot be used (a nil or
	// zero key); NewVerifier, MarshalJSON and CurrentKeys report it.
	invalid string
}

// NewJWKSet returns a set of these keys, in this order. A nil or zero
// PublicKey makes the set unusable: NewVerifier, MarshalJSON and
// CurrentKeys then return ERR_CONFIGURATION instead of using it.
func NewJWKSet(keys ...*PublicKey) *JWKSet {
	set := &JWKSet{keys: append([]*PublicKey(nil), keys...)}
	for i, key := range keys {
		if !key.usable() {
			set.invalid = fmt.Sprintf("NewJWKSet's key %d is nil or a zero PublicKey; pass keys from ParsePublicJWK, "+
				"NewPublicKey or PrivateKey.PublicKey", i)
			break
		}
	}
	return set
}

func (s *JWKSet) check() error {
	if s == nil {
		return configError("the JWK Set is nil; pass the issuer's public keys (NewJWKSet, ParseJWKSet)")
	}
	if s.invalid != "" {
		return configError(s.invalid)
	}
	return nil
}

// ParseJWKSet reads a JWK Set document, {"keys":[...]}, as latticegate-jose's
// JwkSet::from_json does: the document is read strictly; entries that are
// not objects, that carry private key material, that are not AKP keys, or
// that fail ParsePublicJWK's checks are skipped (RFC 7517, Section 5: keys a
// reader cannot use are ignored) and listed in Skipped.
func ParseJWKSet(data []byte) (*JWKSet, error) {
	document, err := strictjson.ParseObject(data)
	if err != nil {
		var e *strictjson.Error
		errors.As(err, &e)
		switch e.Kind {
		case strictjson.Duplicate:
			return nil, keyError("the JWK Set has a duplicate member name")
		case strictjson.NotObject:
			return nil, keyError("a JWK Set is a JSON object with a keys array")
		case strictjson.TooDeep:
			return nil, keyError("the JWK Set is nested more than 127 levels deep")
		default:
			return nil, keyError("the JWK Set is not valid JSON")
		}
	}
	entries, ok := document["keys"].([]any)
	if !ok {
		return nil, keyError("a JWK Set has a keys member whose value is an array (RFC 7517, Section 5)")
	}
	set := &JWKSet{}
	for index, entry := range entries {
		members, ok := entry.(map[string]any)
		if !ok {
			set.skipped = append(set.skipped, SkippedKey{Index: index, Reason: "not a JSON object"})
			continue
		}
		kid, _ := members["kid"].(string)
		key, reason := setEntry(members)
		if key == nil {
			set.skipped = append(set.skipped, SkippedKey{Index: index, KeyID: kid, Reason: reason})
			continue
		}
		set.keys = append(set.keys, key)
	}
	return set, nil
}

func setEntry(members map[string]any) (*PublicKey, string) {
	for _, name := range privateMembers {
		if _, present := members[name]; present {
			return nil, "contains private key material; a published key set must not"
		}
	}
	kty, ok := members["kty"].(string)
	if !ok {
		return nil, "missing or non-string kty"
	}
	if kty != "AKP" {
		return nil, "not an AKP key; the Go module verifies ML-DSA keys only"
	}
	key, err := publicFromMembers(members)
	if err != nil {
		var e *Error
		if errors.As(err, &e) {
			return nil, strings.TrimSuffix(e.Message, keyAdvice)
		}
		return nil, "invalid AKP key"
	}
	return key, ""
}

// Keys returns the imported keys, in document order.
func (s *JWKSet) Keys() []*PublicKey {
	if s == nil {
		return nil
	}
	return append([]*PublicKey(nil), s.keys...)
}

// Skipped returns the entries that were not imported.
func (s *JWKSet) Skipped() []SkippedKey {
	if s == nil {
		return nil
	}
	return append([]SkippedKey(nil), s.skipped...)
}

// Len returns the number of imported keys.
func (s *JWKSet) Len() int {
	if s == nil {
		return 0
	}
	return len(s.keys)
}

// MarshalJSON returns the JWK Set document, {"keys":[public JWKs]}, for a
// jwks_uri.
func (s *JWKSet) MarshalJSON() ([]byte, error) {
	if err := s.check(); err != nil {
		return nil, err
	}
	keys := make([]map[string]string, 0, len(s.keys))
	for _, key := range s.keys {
		keys = append(keys, key.jwkMembers())
	}
	return marshalJSON(map[string]any{"keys": keys})
}

// CurrentKeys returns the set itself: a JWKSet is a KeySource of fixed keys.
func (s *JWKSet) CurrentKeys(context.Context) (*JWKSet, error) {
	if err := s.check(); err != nil {
		return nil, err
	}
	return s, nil
}

// marshalJSON writes JSON without encoding/json's HTML escaping of <, > and &.
func marshalJSON(value any) ([]byte, error) {
	var b bytes.Buffer
	encoder := json.NewEncoder(&b)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}
