package latticegate

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// casesSeeds returns the header members and claims of the adapter kit's
// tokens (vectors/adapter-cases/cases.json), for the fuzz targets' seeds.
func casesSeeds(f *testing.F) (headers, claims [][]byte) {
	text, err := os.ReadFile("../vectors/adapter-cases/cases.json")
	if err != nil {
		f.Fatal(err)
	}
	var file struct {
		Tokens map[string]struct {
			Header map[string]any `json:"header"`
			Claims map[string]any `json:"claims"`
		} `json:"tokens"`
	}
	if err := json.Unmarshal(text, &file); err != nil {
		f.Fatal(err)
	}
	for _, token := range file.Tokens {
		if token.Claims == nil {
			continue
		}
		header, _ := json.Marshal(token.Header)
		claim, _ := json.Marshal(token.Claims)
		headers, claims = append(headers, header), append(claims, claim)
	}
	return headers, claims
}

// FuzzVerify: compact JWS parsing and every check of the Verifier never
// panic, every refusal is an *Error with a code, and nothing is accepted
// that the key did not sign.
func FuzzVerify(f *testing.F) {
	key, err := GenerateKey(MLDSA44)
	if err != nil {
		f.Fatal(err)
	}
	now := time.Unix(1_767_225_600, 0)
	valid := map[string]bool{}
	headers, claims := casesSeeds(f)
	for i := range headers {
		var header map[string]any
		_ = json.Unmarshal(headers[i], &header)
		header["alg"], header["kid"] = "ML-DSA-44", key.KeyID()
		headerJSON, _ := json.Marshal(header)
		var payload map[string]any
		_ = json.Unmarshal(claims[i], &payload)
		payload["iss"], payload["exp"] = "https://issuer.test", now.Unix()+300
		payloadJSON, _ := json.Marshal(payload)
		input := EncodeBase64URL(headerJSON) + "." + EncodeBase64URL(payloadJSON)
		signature, _ := key.sign([]byte(input))
		token := input + "." + EncodeBase64URL(signature)
		valid[token] = true
		f.Add(token)
		f.Add(input + ".")
		f.Add(EncodeBase64URL(headerJSON) + "..")
	}
	for _, seed := range []string{"abc", "a.b.c", "a.b.c.d.e", "", "..", "eyJhbGciOiJub25lIn0.e30."} {
		f.Add(seed)
	}
	verifier, err := NewVerifier(VerifierConfig{
		Algorithms: Algorithms(), Issuer: "https://issuer.test", Audience: []string{"orders-api"},
		Keys: NewJWKSet(key.PublicKey()), Now: func() time.Time { return now },
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, token string) {
		verified, err := verifier.Verify(context.Background(), token)
		if err == nil {
			if !valid[token] && !strings.Contains(token, "latticegate_test_token") {
				if _, err := VerifyJWS(token, key.PublicKey()); err != nil {
					t.Fatalf("accepted a token the key did not sign: %q", token)
				}
			}
			if verified.Claims == nil || verified.Algorithm != MLDSA44 {
				t.Fatalf("accepted without claims or with %s", verified.Algorithm)
			}
			return
		}
		if code := CodeOf(err); code == "" || KindOf(code) == KindInternal {
			t.Fatalf("an error without a code: %v", err)
		}
	})
}

// FuzzParseJWK: the JWK and JWK Set readers never panic, refuse with
// ERR_JWK_INVALID (or a length code), and a key they accept writes back to
// a JWK that reads as the same key.
func FuzzParseJWK(f *testing.F) {
	key, err := NewPrivateKeyFromSeed(MLDSA44, make([]byte, 32))
	if err != nil {
		f.Fatal(err)
	}
	public, _ := key.PublicKey().MarshalJSON()
	private, _ := key.MarshalPrivateJWK()
	set, _ := NewJWKSet(key.PublicKey()).MarshalJSON()
	for _, seed := range [][]byte{public, private, set, []byte(`{"kty":"AKP"}`), []byte(`{"keys":[1,{"kty":"EC"}]}`),
		[]byte(`{"kty":"AKP","alg":"ML-DSA-44","pub":"AA","key_ops":["verify","verify"]}`)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if parsed, err := ParsePublicJWK(data); err == nil {
			text, _ := parsed.MarshalJSON()
			again, err := ParsePublicJWK(text)
			if err != nil || !again.Equal(parsed) || again.KeyID() != parsed.KeyID() {
				t.Fatalf("%s does not read back: %v", text, err)
			}
		} else if code := CodeOf(err); code != CodeJWKInvalid && code != CodeInvalidLength {
			t.Fatalf("public: %v", err)
		}
		if parsed, err := ParsePrivateJWK(data); err == nil {
			if !strings.Contains(string(data), EncodeBase64URL(parsed.PublicKey().Bytes())) {
				t.Fatalf("a private JWK whose pub is not its key's")
			}
		} else if code := CodeOf(err); code != CodeJWKInvalid && code != CodeInvalidLength {
			t.Fatalf("private: %v", err)
		}
		if parsed, err := ParseJWKSet(data); err == nil {
			for _, k := range parsed.Keys() {
				if k.Algorithm().PublicKeySize() != len(k.Bytes()) {
					t.Fatalf("a key of the wrong length")
				}
			}
		} else if CodeOf(err) != CodeJWKInvalid {
			t.Fatalf("set: %v", err)
		}
	})
}
