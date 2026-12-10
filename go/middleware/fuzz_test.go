package middleware

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	latticegate "github.com/BetaBots-LLC/latticegate/go"
)

// FuzzBearerToken: the Authorization header parser never panics, refuses
// with a request code (or ERR_JWT_TOO_LARGE), and a token it returns is a
// b64token found in the header after the scheme. Seeds: every Authorization
// value of the adapter kit's cases, with a token standing in for each
// token part.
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
			f.Add(value, "")
		}
	}
	f.Add("Bearer a", "Bearer b")
	f.Add("Basic x, Bearer y", "")
	f.Fuzz(func(t *testing.T, first, second string) {
		values := []string{first}
		if second != "" {
			values = append(values, second)
		}
		got, err := BearerToken(values)
		if err != nil {
			switch latticegate.CodeOf(err) {
			case latticegate.CodeBearerMissing, latticegate.CodeBearerMultiple, latticegate.CodeBearerMalformed,
				latticegate.CodeJWTTooLarge:
			default:
				t.Fatalf("%q: %v", values, err)
			}
			return
		}
		if len(values) != 1 || !isB64Token(got) || !strings.HasSuffix(strings.TrimRight(first, " \t"), got) {
			t.Fatalf("%q gave the token %q", values, got)
		}
		if !strings.EqualFold(strings.TrimLeft(first, " \t")[:6], "bearer") {
			t.Fatalf("%q: a token from another scheme", first)
		}
	})
}
