package strictjson

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// FuzzParse: the reader never panics; what it accepts is JSON that
// encoding/json accepts too (it is stricter, never looser); and what it
// returns, written again, reads back the same.
func FuzzParse(f *testing.F) {
	for _, seed := range []string{
		`{"a":1,"a":2}`, `{"a":{"b":1,"b":1}}`, `{"a":1,"a":2}`, `{"a":"\ud800"}`, `{"a":"😀"}`,
		"{\"a\":\"\xff\"}", `{} x`, `[1,2,{"x":null}]`, `{"n":-0,"m":1e400,"k":1.5e-3,"i":9223372036854775808}`,
		`{"$serde_json::private::RawValue":"1,\"role\":\"admin\""}`, strings.Repeat("[", 130) + strings.Repeat("]", 130),
		`{"alg":"ML-DSA-65","kid":"k","typ":"at+jwt","crit":["b64"],"b64":true}`,
		`{"keys":[{"kty":"AKP","alg":"ML-DSA-44","pub":"AA"}]}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		value, err := Parse(data)
		if err != nil {
			if _, ok := err.(*Error); !ok {
				t.Fatalf("an error of type %T", err)
			}
			return
		}
		if !json.Valid(data) {
			t.Fatalf("accepted what encoding/json refuses: %q", data)
		}
		again, err := json.Marshal(value)
		if err != nil {
			t.Fatalf("cannot write back %#v: %v", value, err)
		}
		reread, err := Parse(again)
		if err != nil || !reflect.DeepEqual(normalize(value), normalize(reread)) {
			t.Fatalf("%q read back as %#v (%v), not %#v", again, reread, err, value)
		}
	})
}

// normalize compares numbers by their text after encoding/json's writing,
// which keeps a json.Number's text.
func normalize(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, x := range v {
			out[k] = normalize(x)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, x := range v {
			out[i] = normalize(x)
		}
		return out
	case json.Number:
		return string(v)
	}
	return value
}
