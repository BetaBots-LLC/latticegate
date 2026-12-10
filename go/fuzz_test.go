package latticegate

import (
	"bytes"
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
		// A derived token (from another, changed after signing) has no
		// header of its own.
		if token.Claims == nil || token.Header == nil {
			continue
		}
		header, _ := json.Marshal(token.Header)
		claim, _ := json.Marshal(token.Claims)
		headers, claims = append(headers, header), append(claims, claim)
	}
	return headers, claims
}

// FuzzVerify: compact JWS parsing and every check of the Verifier never
// panic, every refusal is an *Error with a code, and the oracle: the only
// tokens accepted are the valid ones signed here, byte for byte. A
// different encoding of the same parts is refused (base64url is canonical),
// and no second valid signature can be made without the key, so any other
// accepted input is a check that failed open. The seeds are the adapter
// kit's tokens without the test marker (signed here, as valid tokens), and
// tokens the key signed whose claims a verifier must refuse (expired,
// another audience, another issuer, not yet valid, no exp): those catch a
// claims check that stops working, the valid ones a signature check.
func FuzzVerify(f *testing.F) {
	key, err := GenerateKey(MLDSA44)
	if err != nil {
		f.Fatal(err)
	}
	const issuer, audience = "https://issuer.test", "orders-api"
	now := time.Unix(1_767_225_600, 0)
	sign := func(header, payload map[string]any) string {
		headerJSON, _ := json.Marshal(header)
		payloadJSON, _ := json.Marshal(payload)
		input := EncodeBase64URL(headerJSON) + "." + EncodeBase64URL(payloadJSON)
		signature, err := key.sign([]byte(input))
		if err != nil {
			f.Fatal(err)
		}
		return input + "." + EncodeBase64URL(signature)
	}
	valid := map[string]bool{}
	var refused []string
	headers, claims := casesSeeds(f)
	for i := range headers {
		var header, payload map[string]any
		_ = json.Unmarshal(headers[i], &header)
		_ = json.Unmarshal(claims[i], &payload)
		header["alg"], header["kid"] = "ML-DSA-44", key.KeyID()
		delete(payload, "latticegate_test_token")
		payload["iss"], payload["aud"], payload["iat"], payload["exp"] = issuer, audience, now.Unix(), now.Unix()+300
		token := sign(header, payload)
		valid[token] = true
		f.Add(token)
		bad := func(change func(map[string]any)) {
			copied := map[string]any{}
			for k, v := range payload {
				copied[k] = v
			}
			change(copied)
			token := sign(header, copied)
			refused = append(refused, token)
			f.Add(token)
		}
		bad(func(p map[string]any) { p["exp"] = now.Unix() - 3600 })
		bad(func(p map[string]any) { p["aud"] = "billing-api" })
		bad(func(p map[string]any) { p["iss"] = "https://evil.example" })
		bad(func(p map[string]any) { p["nbf"] = now.Unix() + 3600 })
		bad(func(p map[string]any) { delete(p, "exp") })
	}
	for _, seed := range []string{"abc", "a.b.c", "a.b.c.d.e", "", "..", "eyJhbGciOiJub25lIn0.e30."} {
		f.Add(seed)
	}
	verifier, err := NewVerifier(VerifierConfig{
		Algorithms: Algorithms(), Issuer: issuer, Audience: []string{audience},
		Keys: NewJWKSet(key.PublicKey()), Now: func() time.Time { return now },
	})
	if err != nil {
		f.Fatal(err)
	}
	// The oracle is only as good as its seeds: every valid one verifies,
	// and every one signed with bad claims is refused.
	if len(valid) == 0 {
		f.Fatal("no valid seed: the oracle would accept nothing and prove nothing")
	}
	for token := range valid {
		if _, err := verifier.Verify(context.Background(), token); err != nil {
			f.Fatalf("a valid seed is refused: %v", err)
		}
	}
	for _, token := range refused {
		if _, err := verifier.Verify(context.Background(), token); err == nil {
			f.Fatalf("a seed signed with bad claims is accepted")
		}
	}
	f.Fuzz(func(t *testing.T, token string) {
		verified, err := verifier.Verify(context.Background(), token)
		if err == nil {
			if !valid[token] {
				t.Fatalf("accepted a token that is not one of the valid ones signed here: %q", token)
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
	// A private JWK whose pub is another key's: refused, and the property
	// below catches a reader that stops checking it.
	other, err := NewPrivateKeyFromSeed(MLDSA44, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		f.Fatal(err)
	}
	var members map[string]any
	_ = json.Unmarshal(private, &members)
	members["pub"] = EncodeBase64URL(other.PublicKey().Bytes())
	mismatched, _ := json.Marshal(members)
	for _, seed := range [][]byte{public, private, set, mismatched, []byte(`{"kty":"AKP"}`),
		[]byte(`{"keys":[1,{"kty":"EC"}]}`),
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
