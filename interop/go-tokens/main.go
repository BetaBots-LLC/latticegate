// Command go-tokens is the Go module's side of the token interop of
// scripts/interop.sh: tokens and JWKs cross between Go (this program, on
// github.com/BetaBots-LLC/latticegate/go), Rust (latticegate-jose, in
// ../src/tokens.rs) and TypeScript (the npm package, ../node/tokens.mjs) in
// every direction.
//
//	go-tokens emit CASES.json [N]       write keys and tokens: for each ML-DSA
//	                                    parameter set, N keys, a valid token per
//	                                    key and the mutations of it, each with the
//	                                    error code a verifier must give
//	go-tokens check CASES.json OUT.json import another implementation's keys and
//	                                    verify its tokens; write what agreed
//
// The case file format is latticegate-token-cases/v1, the results format
// latticegate-token-results/v1 (described in ../README.md). Exit status: 0
// when everything agreed, 1 on any disagreement (with OUT.json written), 2
// on a usage or I/O error.
package main

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	latticegate "github.com/BetaBots-LLC/latticegate/go"
)

const (
	casesFormat   = "latticegate-token-cases/v1"
	resultsFormat = "latticegate-token-results/v1"
	issuer        = "https://tokens.interop.example"
	audience      = "interop-api"
	now           = 1_767_225_600 // 2026-01-01T00:00:00Z
)

var implementation = "go (github.com/BetaBots-LLC/latticegate/go, " + runtime.Version() + ")"

type keyCase struct {
	Algorithm  string          `json:"algorithm"`
	PrivateJWK json.RawMessage `json:"private_jwk"`
	PublicJWK  json.RawMessage `json:"public_jwk"`
	Thumbprint string          `json:"thumbprint"`
}

type tokenCase struct {
	Algorithm string `json:"algorithm"`
	Case      int    `json:"case"`
	Mutation  string `json:"mutation"`
	Token     string `json:"token"`
	Expect    string `json:"expect"`
	Sub       string `json:"sub,omitempty"`
}

type caseFile struct {
	Format   string          `json:"format"`
	Producer string          `json:"producer"`
	Issuer   string          `json:"issuer"`
	Audience string          `json:"audience"`
	Now      int64           `json:"now"`
	Keys     []keyCase       `json:"keys"`
	JWKS     json.RawMessage `json:"jwks"`
	Tokens   []tokenCase     `json:"tokens"`
}

type row struct {
	Operation string `json:"operation"`
	Agreed    int    `json:"agreed"`
	Disagreed int    `json:"disagreed"`
}

type results struct {
	Format        string   `json:"format"`
	Producer      string   `json:"producer"`
	Checker       string   `json:"checker"`
	Rows          []row    `json:"rows"`
	Disagreements []string `json:"disagreements"`
}

func main() {
	if len(os.Args) < 3 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "emit":
		n := 4
		if len(os.Args) > 3 {
			if n, err = strconv.Atoi(os.Args[3]); err != nil || n < 1 {
				usage()
			}
		}
		err = emit(os.Args[2], n)
	case "check":
		if len(os.Args) != 4 {
			usage()
		}
		var agreed bool
		agreed, err = check(os.Args[2], os.Args[3])
		if err == nil && !agreed {
			os.Exit(1)
		}
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "go-tokens:", err)
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: go-tokens emit CASES.json [N] | check CASES.json RESULTS.json")
	os.Exit(2)
}

// ---------------------------------------------------------------- emit

func b64(data []byte) string { return latticegate.EncodeBase64URL(data) }

func validClaims(alg latticegate.Algorithm, i int) map[string]any {
	return map[string]any{
		"iss": issuer, "sub": fmt.Sprintf("user-%d-%s", i, alg), "aud": audience, "iat": now, "exp": now + 300,
		"scope": "orders:read", "n": i, "name": "ünïcødé ✓ \"quoted\" \\ /  ",
		"nested": map[string]any{"list": []any{1, 2.5, true, nil, map[string]any{"deep": "x"}}},
	}
}

// raw signs any header and payload text with hedged ML-DSA and the empty
// context (RFC 9964, Section 5), for the tokens Sign would never make, with
// crypto/mldsa's view of the same seed.
func raw(signer *mldsa.PrivateKey, header, payload string) (string, error) {
	input := b64([]byte(header)) + "." + b64([]byte(payload))
	signature, err := signer.Sign(nil, []byte(input), nil)
	if err != nil {
		return "", err
	}
	return input + "." + b64(signature), nil
}

func emit(path string, n int) error {
	file := caseFile{Format: casesFormat, Producer: implementation, Issuer: issuer, Audience: audience, Now: now}
	var public []*latticegate.PublicKey
	algorithms := latticegate.Algorithms()
	for ai, alg := range algorithms {
		other := algorithms[(ai+1)%len(algorithms)]
		for i := 0; i < n; i++ {
			seed := make([]byte, latticegate.SeedSize)
			if _, err := rand.Read(seed); err != nil {
				return err
			}
			key, err := latticegate.NewPrivateKeyFromSeed(alg, seed)
			if err != nil {
				return err
			}
			params := map[latticegate.Algorithm]mldsa.Parameters{latticegate.MLDSA44: mldsa.MLDSA44(),
				latticegate.MLDSA65: mldsa.MLDSA65(), latticegate.MLDSA87: mldsa.MLDSA87()}[alg]
			signer, err := mldsa.NewPrivateKey(params, seed)
			if err != nil {
				return err
			}
			private, err := key.MarshalPrivateJWK()
			if err != nil {
				return err
			}
			publicJWK, err := json.Marshal(key.PublicKey())
			if err != nil {
				return err
			}
			file.Keys = append(file.Keys, keyCase{Algorithm: string(alg), PrivateJWK: private, PublicJWK: publicJWK,
				Thumbprint: key.PublicKey().Thumbprint()})
			public = append(public, key.PublicKey())

			claims := validClaims(alg, i)
			valid, err := latticegate.Sign(key, claims, &latticegate.SignOptions{Type: "at+jwt"})
			if err != nil {
				return err
			}
			add := func(mutation, token, expect string) {
				file.Tokens = append(file.Tokens, tokenCase{Algorithm: string(alg), Case: i, Mutation: mutation,
					Token: token, Expect: expect})
			}
			file.Tokens = append(file.Tokens, tokenCase{Algorithm: string(alg), Case: i, Mutation: "none",
				Token: valid, Expect: "accept", Sub: claims["sub"].(string)})
			parts := strings.Split(valid, ".")
			signature, _ := latticegate.DecodeBase64URL(parts[2])
			signature[len(signature)-1] ^= 1
			add("signature: last byte flipped", parts[0]+"."+parts[1]+"."+b64(signature), "ERR_JWT_SIGNATURE_INVALID")
			changed := validClaims(alg, i)
			changed["sub"] = claims["sub"].(string) + "-x"
			changedJSON, _ := json.Marshal(changed)
			add("payload: sub changed, signature kept", parts[0]+"."+b64(changedJSON)+"."+parts[2], "ERR_JWT_SIGNATURE_INVALID")
			kid := key.KeyID()
			header := func(alg string, members string) string {
				text := fmt.Sprintf(`{"alg":%q,"kid":%q,"typ":"at+jwt"`, alg, kid)
				if members != "" {
					text += "," + members
				}
				return b64([]byte(text + "}"))
			}
			add("header: alg switched to "+string(other)+", signature kept", header(string(other), "")+"."+parts[1]+"."+parts[2],
				"ERR_JWT_KEY_NOT_FOUND")
			add("header: alg none, signature removed", b64([]byte(`{"alg":"none","typ":"at+jwt"}`))+"."+parts[1]+".",
				"ERR_JWT_ALGORITHM_NOT_ALLOWED")
			add("header: kid unknown, signature kept", b64([]byte(fmt.Sprintf(`{"alg":%q,"kid":"unknown","typ":"at+jwt"}`,
				alg)))+"."+parts[1]+"."+parts[2], "ERR_JWT_KEY_NOT_FOUND")
			add("five parts (the shape of a JWE)", valid+".a.b", "ERR_JWT_MALFORMED")
			add("signature: padding appended", valid+"=", "ERR_JWT_MALFORMED")
			add("longer than 16384 bytes", valid+strings.Repeat("A", 16384), "ERR_JWT_TOO_LARGE")

			signed := func(mutation, headerJSON, payload, expect string) error {
				token, err := raw(signer, headerJSON, payload)
				if err != nil {
					return err
				}
				add(mutation, token, expect)
				return nil
			}
			plainHeader := fmt.Sprintf(`{"alg":%q,"kid":%q,"typ":"at+jwt"}`, alg, kid)
			base := fmt.Sprintf(`"iss":%q,"sub":"user-%d","aud":%q`, issuer, i, audience)
			for _, s := range []struct{ mutation, header, payload, expect string }{
				{"signed: expired", plainHeader, fmt.Sprintf(`{%s,"iat":%d,"exp":%d}`, base, now-1000, now-700), "ERR_JWT_EXPIRED"},
				{"signed: another audience", plainHeader, fmt.Sprintf(`{"iss":%q,"sub":"u","aud":"other-api","exp":%d}`, issuer, now+300), "ERR_JWT_AUDIENCE_MISMATCH"},
				{"signed: another issuer", plainHeader, fmt.Sprintf(`{"iss":"https://other.example","sub":"u","aud":%q,"exp":%d}`, audience, now+300), "ERR_JWT_UNKNOWN_ISSUER"},
				{"signed: typ JWT", fmt.Sprintf(`{"alg":%q,"kid":%q,"typ":"JWT"}`, alg, kid), fmt.Sprintf(`{%s,"exp":%d}`, base, now+300), "ERR_JWT_TYPE_MISMATCH"},
				{"signed: a claim named twice", plainHeader, fmt.Sprintf(`{%s,"sub":"admin","exp":%d}`, base, now+300), "ERR_JWT_MALFORMED"},
				{"signed: exp a string", plainHeader, fmt.Sprintf(`{%s,"exp":"soon"}`, base), "ERR_JWT_INVALID_CLAIM"},
				{"signed: no exp", plainHeader, fmt.Sprintf(`{%s}`, base), "ERR_JWT_MISSING_CLAIM"},
				{"signed: nbf in the future", plainHeader, fmt.Sprintf(`{%s,"nbf":%d,"exp":%d}`, base, now+600, now+900), "ERR_JWT_NOT_YET_VALID"},
				{"signed: iat in the future", plainHeader, fmt.Sprintf(`{%s,"iat":%d,"exp":%d}`, base, now+600, now+900), "ERR_JWT_ISSUED_IN_FUTURE"},
				{"signed: crit names an unknown extension", fmt.Sprintf(`{"alg":%q,"kid":%q,"typ":"at+jwt","crit":["x-ext"],"x-ext":1}`, alg, kid), fmt.Sprintf(`{%s,"exp":%d}`, base, now+300), "ERR_JWT_CRITICAL_HEADER"},
				{"signed: b64 false", fmt.Sprintf(`{"alg":%q,"kid":%q,"typ":"at+jwt","crit":["b64"],"b64":false}`, alg, kid), fmt.Sprintf(`{%s,"exp":%d}`, base, now+300), "ERR_JWT_UNENCODED_PAYLOAD"},
			} {
				if err := signed(s.mutation, s.header, s.payload, s.expect); err != nil {
					return err
				}
			}
		}
	}
	jwks, err := latticegate.NewJWKSet(public...).MarshalJSON()
	if err != nil {
		return err
	}
	file.JWKS = jwks
	text, err := json.MarshalIndent(file, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, text, 0o644)
}

// ---------------------------------------------------------------- check

func check(path, out string) (bool, error) {
	text, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	var file caseFile
	if err := json.Unmarshal(text, &file); err != nil {
		return false, err
	}
	if file.Format != casesFormat {
		return false, fmt.Errorf("%s has format %q, not %q", path, file.Format, casesFormat)
	}
	res := results{Format: resultsFormat, Producer: file.Producer, Checker: implementation, Disagreements: []string{}}
	rows := map[string]*row{}
	var order []string
	record := func(operation string, ok bool, why string) {
		r := rows[operation]
		if r == nil {
			r = &row{Operation: operation}
			rows[operation] = r
			order = append(order, operation)
		}
		if ok {
			r.Agreed++
		} else {
			r.Disagreed++
			res.Disagreements = append(res.Disagreements, operation+": "+why)
		}
	}
	for i, k := range file.Keys {
		public, err := latticegate.ParsePublicJWK(k.PublicJWK)
		record("public JWK: imported, thumbprint is the producer's and the kid",
			err == nil && public.Thumbprint() == k.Thumbprint && public.KeyID() == k.Thumbprint,
			fmt.Sprintf("key %d: %v", i, err))
		private, err := latticegate.ParsePrivateJWK(k.PrivateJWK)
		record("private JWK: imported, the public key derived from its seed is pub",
			err == nil && public != nil && private.PublicKey().Equal(public) && private.KeyID() == k.Thumbprint,
			fmt.Sprintf("key %d: %v", i, err))
	}
	set, err := latticegate.ParseJWKSet(file.JWKS)
	record("JWK Set: every key imported", err == nil && set.Len() == len(file.Keys) && len(set.Skipped()) == 0,
		fmt.Sprint(err))
	if err != nil {
		set = latticegate.NewJWKSet()
	}
	verifier, err := latticegate.NewVerifier(latticegate.VerifierConfig{
		Algorithms: latticegate.Algorithms(), Issuer: file.Issuer, Audience: []string{file.Audience},
		Keys: set, Type: "at+jwt", Now: func() time.Time { return time.Unix(file.Now, 0) },
	})
	if err != nil {
		return false, err
	}
	for _, token := range file.Tokens {
		verified, err := verifier.Verify(context.Background(), token.Token)
		label := fmt.Sprintf("%s case %d, %s", token.Algorithm, token.Case, token.Mutation)
		if token.Expect == "accept" {
			ok := err == nil && verified.Claims.Subject() == token.Sub && verified.Algorithm == latticegate.Algorithm(token.Algorithm)
			if ok {
				var original map[string]any
				payload, _ := latticegate.DecodeBase64URL(strings.Split(token.Token, ".")[1])
				ok = json.Unmarshal(payload, &original) == nil && original["name"] == verified.Claims["name"]
			}
			record("valid tokens: verified, claims as signed", ok, fmt.Sprintf("%s: %v", label, err))
			continue
		}
		got := latticegate.CodeOf(err)
		record("mutated tokens: refused with the producer's code", string(got) == token.Expect,
			fmt.Sprintf("%s: got %s, expected %s", label, orAccepted(got), token.Expect))
	}
	agreed := true
	for _, operation := range order {
		res.Rows = append(res.Rows, *rows[operation])
		if rows[operation].Disagreed > 0 {
			agreed = false
		}
	}
	text, err = json.MarshalIndent(res, "", " ")
	if err != nil {
		return false, err
	}
	if err := os.WriteFile(out, text, 0o644); err != nil {
		return false, err
	}
	for _, r := range res.Rows {
		fmt.Printf("%-70s %d agreed, %d disagreed\n", r.Operation, r.Agreed, r.Disagreed)
	}
	for _, d := range res.Disagreements {
		fmt.Println("DISAGREED", d)
	}
	return agreed, nil
}

func orAccepted(code latticegate.Code) string {
	if code == "" {
		return "accepted"
	}
	return string(code)
}
