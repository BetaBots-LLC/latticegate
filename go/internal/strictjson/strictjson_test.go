package strictjson

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func kindOf(t *testing.T, input string) Kind {
	t.Helper()
	_, err := ParseObject([]byte(input))
	if err == nil {
		return 0
	}
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("%q: error of type %T", input, err)
	}
	return e.Kind
}

// The inputs of duplicates_are_rejected_at_every_depth in
// crates/jose/src/json.rs.
func TestDuplicatesAreRejectedAtEveryDepth(t *testing.T) {
	for _, input := range []string{
		`{"a":1,"a":2}`,
		`{"a":{"b":1,"b":1}}`,
		`{"a":[{"b":1,"b":1}]}`,
		// Escapes are resolved before comparing: "a" is "a".
		`{"a":1,"a":2}`,
		// The name is checked before the value is read, as serde_json does.
		`{"a":1,"a":}`,
	} {
		if got := kindOf(t, input); got != Duplicate {
			t.Errorf("%s: kind %d, want Duplicate", input, got)
		}
	}
	if got := kindOf(t, `{"a":1,"b":{"a":2}}`); got != 0 {
		t.Errorf("same name in different objects refused: %d", got)
	}
	// Names are compared exactly: these are different names.
	if got := kindOf(t, `{"sub":1,"SUB":2,"Sub":3}`); got != 0 {
		t.Errorf("names differing in case refused: %d", got)
	}
}

// The inputs of non_objects_and_bad_text_are_rejected in
// crates/jose/src/json.rs, and more of serde_json's refusals.
func TestNonObjectsAndBadTextAreRejected(t *testing.T) {
	for input, want := range map[string]Kind{
		`[]`:               NotObject,
		`1`:                NotObject,
		`"a"`:              NotObject,
		`{`:                Syntax,
		`{} x`:             Syntax,
		"{\"a\":\"\xff\"}": Syntax,
		`{"a":"\ud800"}`:   Syntax,
		`{"a":"\udc00"}`:   Syntax,
		`{"a":"\ud800A"}`:  Syntax,
		`{"a":"\ud800x"}`:  Syntax,
		"\xef\xbb\xbf{}":   Syntax, // a byte order mark is not whitespace
		`{"a":1e400}`:      Syntax,
		`{"a":-1e400}`:     Syntax,
		`{"a":01}`:         Syntax,
		`{"a":1.}`:         Syntax,
		`{"a":.5}`:         Syntax,
		`{"a":+1}`:         Syntax,
		`{"a":NaN}`:        Syntax,
		`{"a":tru}`:        Syntax,
		`{"a":1,}`:         Syntax,
		`{"a":[1,]}`:       Syntax,
		"{\"a\":\"\t\"}":   Syntax, // control characters must be escaped
		`{"a":"\x"}`:       Syntax,
		`{'a':1}`:          Syntax,
		``:                 Syntax,
		"{\"a\":1}\x00":    Syntax,
		"{\"\xff\":1}":     Syntax,
	} {
		if got := kindOf(t, input); got != want {
			t.Errorf("%q: kind %d, want %d", input, got, want)
		}
	}
	deep := strings.Repeat(`{"a":`, 10_000) + strings.Repeat("}", 10_000)
	if got := kindOf(t, deep); got != TooDeep {
		t.Errorf("10 000 levels: kind %d, want TooDeep", got)
	}
	deepArrays := strings.Repeat("[", 10_000)
	if _, err := Parse([]byte(deepArrays)); err == nil || err.(*Error).Kind != TooDeep {
		t.Errorf("10 000 unclosed arrays: %v, want TooDeep", err)
	}
}

func TestAcceptedText(t *testing.T) {
	object, err := ParseObject([]byte(" \t\r\n{\"a\":\"\\u00e9\\ud83d\\ude00\\n\",\"b\":[true,false,null,-0,1.5e-3,1e-400],\"c\":{}} \n"))
	if err != nil {
		t.Fatal(err)
	}
	if object["a"] != "é😀\n" {
		t.Errorf("a = %q", object["a"])
	}
	list := object["b"].([]any)
	if list[0] != true || list[1] != false || list[2] != nil || list[3] != json.Number("-0") {
		t.Errorf("b = %v", list)
	}
	if escaped, err := ParseObject([]byte(`{"a\u0000b":"\u0000"}`)); err != nil || escaped["a\x00b"] != "\x00" {
		t.Errorf("an escaped NUL: %v %v", escaped, err)
	}
}

// the_raw_value_member_name_is_an_ordinary_name in crates/jose/src/json.rs:
// serde_json's magic member name means nothing here.
func TestTheRawValueMemberNameIsAnOrdinaryName(t *testing.T) {
	const magic = "$serde_json::private::RawValue"
	parsed, err := ParseObject([]byte(`{"` + magic + `":"1,\"role\":\"admin\""}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed) != 1 || parsed[magic] != `1,"role":"admin"` {
		t.Errorf("parsed %v", parsed)
	}
}

// the_depth_limit_is_max_depth in crates/jose/src/json.rs.
func TestTheDepthLimitIsMaxDepth(t *testing.T) {
	nested := func(depth int) string {
		return strings.Repeat(`{"a":`, depth) + "1" + strings.Repeat("}", depth)
	}
	if _, err := ParseObject([]byte(nested(MaxDepth))); err != nil {
		t.Errorf("%d levels refused: %v", MaxDepth, err)
	}
	if got := kindOf(t, nested(MaxDepth+1)); got != TooDeep {
		t.Errorf("%d levels: kind %d, want TooDeep", MaxDepth+1, got)
	}
}

func TestAsInt64FollowsSerdeJSON(t *testing.T) {
	for text, want := range map[string]bool{
		"0":                    true,
		"1767225600":           true,
		"-5":                   true,
		"9223372036854775807":  true,
		"-9223372036854775808": true,
		"9223372036854775808":  false, // a u64 in serde_json: as_i64 is None
		"-9223372036854775809": false, // a float in serde_json
		"-0":                   false, // a float in serde_json
		"1.0":                  false,
		"1e3":                  false,
		"1767225600.5":         false,
	} {
		if _, ok := AsInt64(json.Number(text)); ok != want {
			t.Errorf("AsInt64(%s) = %v, want %v", text, ok, want)
		}
	}
}
