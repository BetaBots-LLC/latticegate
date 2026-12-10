package middleware

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	latticegate "github.com/BetaBots-LLC/latticegate/go"
)

// bearerValueCount is the number of sets of header lines in
// vectors/adapter-cases/bearer-values.json: a file with another number is
// stale or truncated.
const bearerValueCount = 2038

// decodeBearerValue turns a line or token of the file into its bytes: a
// string whose characters U+0000 to U+00FF are the bytes, or a list of such
// strings and {"repeat", "count"} runs.
func decodeBearerValue(t *testing.T, raw json.RawMessage) string {
	t.Helper()
	latin1 := func(text string) string {
		var b strings.Builder
		for _, r := range text {
			if r > 0xff {
				t.Fatalf("bearer-values.json: %q is not a Latin-1 character", r)
			}
			b.WriteByte(byte(r))
		}
		return b.String()
	}
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return latin1(text)
	}
	var parts []json.RawMessage
	if err := json.Unmarshal(raw, &parts); err != nil {
		t.Fatalf("bearer-values.json: %s is neither text nor parts", raw)
	}
	var b strings.Builder
	for _, part := range parts {
		if json.Unmarshal(part, &text) == nil {
			b.WriteString(latin1(text))
			continue
		}
		var run struct {
			Repeat string `json:"repeat"`
			Count  int    `json:"count"`
		}
		if err := json.Unmarshal(part, &run); err != nil || run.Count <= 0 {
			t.Fatalf("bearer-values.json: part %s", part)
		}
		b.WriteString(strings.Repeat(latin1(run.Repeat), run.Count))
	}
	return b.String()
}

// The reading of the header is the Rust core's: every set of header lines
// of vectors/adapter-cases/bearer-values.json (exported from
// latticegate-tower's reading, the reference) gets the token, or the code
// and status, the file holds.
func TestBearerValues(t *testing.T) {
	text, err := os.ReadFile("../../vectors/adapter-cases/bearer-values.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Format string `json:"format"`
		Count  int    `json:"count"`
		Values []struct {
			Lines  []json.RawMessage `json:"lines"`
			Token  json.RawMessage   `json:"token"`
			Code   string            `json:"code"`
			Status int               `json:"status"`
		} `json:"values"`
	}
	if err := json.Unmarshal(text, &file); err != nil {
		t.Fatal(err)
	}
	if file.Format != "latticegate-bearer-values/v1" || file.Count != bearerValueCount ||
		len(file.Values) != bearerValueCount {
		t.Fatalf("bearer-values.json: format %q, %d values; this test reads latticegate-bearer-values/v1 with %d",
			file.Format, len(file.Values), bearerValueCount)
	}
	_, set := testKeys(t, latticegate.MLDSA65)
	auth, err := New(Config{Issuer: "https://id.example.com", Audience: []string{"orders-api"}, Keys: set})
	if err != nil {
		t.Fatal(err)
	}
	ran := 0
	for i, value := range file.Values {
		lines := make([]string, len(value.Lines))
		for j, line := range value.Lines {
			lines[j] = decodeBearerValue(t, line)
		}
		token, err := BearerToken(lines)
		ran++
		if value.Token != nil {
			if want := decodeBearerValue(t, value.Token); err != nil || token != want {
				t.Errorf("value %d %q: %q %v, want the token %q", i, lines, token, err, want)
			}
			continue
		}
		var e *latticegate.Error
		if !errors.As(err, &e) || string(e.Code) != value.Code || auth.Failure(err).Status != value.Status {
			t.Errorf("value %d %q: %q %v, want %s (%d)", i, lines, token, err, value.Code, value.Status)
		}
	}
	if ran != bearerValueCount {
		t.Fatalf("ran %d values; the file has %d", ran, bearerValueCount)
	}
}
