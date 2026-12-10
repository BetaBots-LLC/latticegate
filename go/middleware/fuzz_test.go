package middleware

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"

	latticegate "github.com/BetaBots-LLC/latticegate/go"
)

// b64token: RFC 6750, Section 2.1.
var b64token = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)

// expectedBearer is an independent reading of the grammar BearerToken
// implements, in the order of the checks every middleware of latticegate
// follows (latticegate-tower's bearer.rs): RFC 9110, Sections 5.3 and
// 11.6.2 (one field line, one credential), 5.4 (a limit), 5.5 (visible
// ASCII, SP and HTAB) and 11.1 (the scheme, any case); RFC 6750, Section
// 2.1 ("Bearer" 1*SP b64token). It returns the code, or the token.
func expectedBearer(values []string) (latticegate.Code, string) {
	switch {
	case len(values) == 0:
		return latticegate.CodeBearerMissing, ""
	case len(values) > 1:
		return latticegate.CodeBearerMultiple, ""
	}
	value := values[0]
	if len(value) > MaxAuthorizationLength {
		return latticegate.CodeJWTTooLarge, ""
	}
	for _, c := range []byte(value) {
		if c != ' ' && c != '\t' && (c < 0x21 || c > 0x7e) {
			return latticegate.CodeBearerMalformed, ""
		}
	}
	// One credential: no piece after a comma is the word Bearer, alone or
	// followed by whitespace (two field lines joined by a comma).
	for _, piece := range strings.Split(value, ",")[1:] {
		word := strings.TrimLeft(piece, " \t")
		if len(word) >= 6 && strings.EqualFold(word[:6], "bearer") &&
			(len(word) == 6 || word[6] == ' ' || word[6] == '\t') {
			return latticegate.CodeBearerMultiple, ""
		}
	}
	value = strings.Trim(value, " \t")
	scheme, rest, _ := strings.Cut(strings.ReplaceAll(value, "\t", " "), " ")
	if !strings.EqualFold(scheme, "bearer") {
		return latticegate.CodeBearerMissing, ""
	}
	// The separator: one or more spaces, never a tab.
	rest = value[len(scheme):]
	token := strings.TrimLeft(rest, " ")
	if len(token) == len(rest) || !b64token.MatchString(token) {
		return latticegate.CodeBearerMalformed, ""
	}
	return "", token
}

// FuzzBearerToken: the Authorization header parser never panics, and the
// oracle: expectedBearer, an independent reading of the grammar, predicts
// its code, or the token it returns. The input: a byte that picks how many
// lines the request has (lines % 3: none, first, or first and second, an
// empty second included), as the Rust bearer target does, and two values.
// Seeds: every Authorization value of the adapter kit's cases, with a token
// standing in for each token part, and the line counts' edges.
func FuzzBearerToken(f *testing.F) {
	text, err := os.ReadFile("../../vectors/adapter-cases/cases.json")
	if err != nil {
		f.Fatal(err)
	}
	var file struct {
		Cases []struct {
			Request struct {
				Headers [][2]json.RawMessage `json:"headers"`
			} `json:"request"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(text, &file); err != nil {
		f.Fatal(err)
	}
	const token = "eyJhbGciOiJNTC1EU0EtNjUifQ.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlLWJ5dGVzLXRoYXQtYXJlLWxvbmctZW5vdWdo"
	for _, c := range file.Cases {
		for _, header := range c.Request.Headers {
			var value string
			if json.Unmarshal(header[1], &value) != nil {
				var parts []json.RawMessage
				_ = json.Unmarshal(header[1], &parts)
				var b strings.Builder
				for _, part := range parts {
					var s string
					if json.Unmarshal(part, &s) == nil {
						b.WriteString(s)
						continue
					}
					var ref struct{ From, To *int }
					_ = json.Unmarshal(part, &ref)
					from, to := 0, len(token)
					if ref.From != nil {
						from = min(*ref.From, len(token))
					}
					if ref.To != nil {
						to = min(*ref.To, len(token))
					}
					b.WriteString(token[from:to])
				}
				value = b.String()
			}
			f.Add(uint8(1), value, "")
		}
	}
	f.Add(uint8(0), "", "")                 // no line: missing
	f.Add(uint8(2), "Bearer x", "")         // a second, empty line: two lines
	f.Add(uint8(2), "", "")                 // two empty lines
	f.Add(uint8(2), "Bearer a", "Bearer b") // two lines
	f.Add(uint8(1), "Basic x, Bearer y", "")
	f.Add(uint8(1), "Bearer a,Bearer b", "")
	f.Add(uint8(1), "Basic x, Bearer, Basic y", "")
	f.Add(uint8(1), "Bearer "+strings.Repeat("A", MaxAuthorizationLength), "")
	f.Fuzz(func(t *testing.T, lines uint8, first, second string) {
		values := []string{first, second}[:lines%3]
		got, err := BearerToken(values)
		code, token := expectedBearer(values)
		if latticegate.CodeOf(err) != code || got != token {
			t.Fatalf("%q: BearerToken gave %q %v; the grammar says %q %s", values, got, err, token, code)
		}
	})
}
