package strictjson

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzParse: the reader never panics; what it accepts is JSON that
// encoding/json accepts too (it is stricter, never looser), is UTF-8, names
// no member twice in any object and nests at most MaxDepth levels (each
// checked here independently, with encoding/json's tokenizer); and what it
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
		if !utf8.Valid(data) {
			t.Fatalf("accepted text that is not UTF-8: %q", data)
		}
		if duplicate, depth := scan(t, data); duplicate != "" || depth > MaxDepth {
			t.Fatalf("accepted a member named twice (%q) or %d levels: %q", duplicate, depth, data)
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

// scan walks data with encoding/json's tokenizer and returns a member name
// that appears twice in one object, if any, and the deepest nesting.
func scan(t *testing.T, data []byte) (duplicate string, depth int) {
	type frame struct {
		object, key bool
		seen        map[string]bool
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var stack []*frame
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return duplicate, depth
		}
		if err != nil {
			t.Fatalf("encoding/json cannot tokenize what was accepted: %v", err)
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		switch v := token.(type) {
		case json.Delim:
			switch v {
			case '{', '[':
				if top != nil && top.object {
					top.key = true // after this value comes a name
				}
				stack = append(stack, &frame{object: v == '{', key: true, seen: map[string]bool{}})
				depth = max(depth, len(stack))
			default:
				stack = stack[:len(stack)-1]
			}
		default:
			if top != nil && top.object && top.key {
				name := v.(string)
				if top.seen[name] && duplicate == "" {
					duplicate = name
				}
				top.seen[name] = true
				top.key = false
			} else if top != nil && top.object {
				top.key = true
			}
		}
	}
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
