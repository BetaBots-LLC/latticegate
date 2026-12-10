// Package strictjson is the one JSON reader of the module for everything
// that comes from a token or a key: JOSE headers, JWT claims, JWKs and JWK
// Sets. It accepts exactly what latticegate-jose's reader accepts
// (crates/jose/src/json.rs, serde_json underneath), so that the Go module and
// the Rust core never disagree about what a token says:
//
//   - a member name that appears twice in one object is refused, at every
//     depth (RFC 7515, Section 4; RFC 7517, Sections 4 and 5; RFC 7519,
//     Section 4 allow a parser to refuse them, and keeping one silently lets
//     two parsers read different claims from one token);
//   - the text is UTF-8: invalid bytes are refused, never replaced, and a
//     \u escape of a lone surrogate (\ud800) is refused, as a Rust string
//     cannot hold one;
//   - nothing but whitespace may follow the value;
//   - arrays and objects nest at most MaxDepth (127) levels, the most
//     serde_json's recursion limit of 128 lets through;
//   - numbers follow RFC 8259's grammar, and one too large for a float64
//     (1e400) is refused, as serde_json refuses it;
//   - names are compared exactly, byte for byte, after escapes are resolved
//     ("a" is "a"): there is no case-insensitive matching, unlike
//     encoding/json's decoding into structs.
//
// encoding/json accepts duplicate names (the last wins), replaces invalid
// UTF-8 and lone surrogates with U+FFFD, and matches struct fields without
// regard to case; none of that is acceptable for a token, hence this reader.
// It is written by hand, without encoding/json's tokenizer, so that every
// rule above is in one place and fails closed.
package strictjson

import (
	"encoding/json"
	"math"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

// MaxDepth is how deeply arrays and objects may nest: 127 levels, as
// MAX_DEPTH in crates/jose/src/json.rs.
const MaxDepth = 127

// Kind says why a JSON text was refused, as JsonError does in
// crates/jose/src/json.rs.
type Kind int

const (
	// Syntax: not valid JSON, not UTF-8, or trailing data after the value.
	Syntax Kind = iota + 1
	// TooDeep: arrays and objects nested more than MaxDepth levels deep.
	TooDeep
	// Duplicate: an object has two members with the same name.
	Duplicate
	// NotObject: valid JSON, but not an object.
	NotObject
)

// Error is a refusal, with the byte offset at which it was found.
type Error struct {
	Kind   Kind
	Offset int
}

func (e *Error) Error() string {
	var what string
	switch e.Kind {
	case TooDeep:
		what = "arrays and objects nested more than 127 levels deep"
	case Duplicate:
		what = "an object has a duplicate member name"
	case NotObject:
		what = "the value is not a JSON object"
	default:
		what = "not valid UTF-8 JSON"
	}
	return "strictjson: " + what + " (at byte " + strconv.Itoa(e.Offset) + ")"
}

// ParseObject parses data as one JSON object. Values are map[string]any,
// []any, string, json.Number, bool and nil.
func ParseObject(data []byte) (map[string]any, error) {
	value, err := Parse(data)
	if err != nil {
		return nil, err
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, &Error{Kind: NotObject, Offset: 0}
	}
	return object, nil
}

// Parse parses data as one JSON value of any type, with the rules of the
// package.
func Parse(data []byte) (any, error) {
	p := parser{data: data}
	p.skipSpace()
	value, err := p.value(0)
	if err != nil {
		return nil, err
	}
	p.skipSpace()
	if p.pos != len(p.data) {
		return nil, p.fail(Syntax)
	}
	return value, nil
}

// AsInt64 reads a number as serde_json's Value::as_i64 does: only an integer
// literal (no fraction, no exponent) within the range of an int64. serde_json
// reads "-0" and negative integers below -2^63 as floats, so they are not
// integers here either.
func AsInt64(n json.Number) (int64, bool) {
	text := string(n)
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '.', 'e', 'E':
			return 0, false
		}
	}
	if text == "-0" {
		return 0, false
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return 0, false
	}
	return value, true
}

type parser struct {
	data []byte
	pos  int
}

func (p *parser) fail(kind Kind) error {
	return &Error{Kind: kind, Offset: p.pos}
}

func (p *parser) skipSpace() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *parser) value(depth int) (any, error) {
	if p.pos >= len(p.data) {
		return nil, p.fail(Syntax)
	}
	switch c := p.data[p.pos]; {
	case c == '{':
		return p.object(depth + 1)
	case c == '[':
		return p.array(depth + 1)
	case c == '"':
		return p.string()
	case c == 't':
		return true, p.literal("true")
	case c == 'f':
		return false, p.literal("false")
	case c == 'n':
		return nil, p.literal("null")
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	default:
		return nil, p.fail(Syntax)
	}
}

func (p *parser) literal(word string) error {
	if len(p.data)-p.pos < len(word) || string(p.data[p.pos:p.pos+len(word)]) != word {
		return p.fail(Syntax)
	}
	p.pos += len(word)
	return nil
}

func (p *parser) object(depth int) (any, error) {
	if depth > MaxDepth {
		return nil, p.fail(TooDeep)
	}
	p.pos++ // '{'
	members := map[string]any{}
	p.skipSpace()
	if p.pos < len(p.data) && p.data[p.pos] == '}' {
		p.pos++
		return members, nil
	}
	for {
		p.skipSpace()
		if p.pos >= len(p.data) || p.data[p.pos] != '"' {
			return nil, p.fail(Syntax)
		}
		start := p.pos
		name, err := p.string()
		if err != nil {
			return nil, err
		}
		// As serde_json's visit_map in json.rs: the name is checked before
		// its value is read.
		if _, seen := members[name]; seen {
			return nil, &Error{Kind: Duplicate, Offset: start}
		}
		p.skipSpace()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return nil, p.fail(Syntax)
		}
		p.pos++
		p.skipSpace()
		value, err := p.value(depth)
		if err != nil {
			return nil, err
		}
		members[name] = value
		p.skipSpace()
		if p.pos >= len(p.data) {
			return nil, p.fail(Syntax)
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return members, nil
		default:
			return nil, p.fail(Syntax)
		}
	}
}

func (p *parser) array(depth int) (any, error) {
	if depth > MaxDepth {
		return nil, p.fail(TooDeep)
	}
	p.pos++ // '['
	items := []any{}
	p.skipSpace()
	if p.pos < len(p.data) && p.data[p.pos] == ']' {
		p.pos++
		return items, nil
	}
	for {
		p.skipSpace()
		value, err := p.value(depth)
		if err != nil {
			return nil, err
		}
		items = append(items, value)
		p.skipSpace()
		if p.pos >= len(p.data) {
			return nil, p.fail(Syntax)
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return items, nil
		default:
			return nil, p.fail(Syntax)
		}
	}
}

// string reads a string at p.pos (its opening quote), resolving escapes.
func (p *parser) string() (string, error) {
	p.pos++ // '"'
	start := p.pos
	// The common case: no escape, ASCII or valid UTF-8, no control character.
	for p.pos < len(p.data) {
		c := p.data[p.pos]
		if c == '"' {
			text := p.data[start:p.pos]
			if !utf8.Valid(text) {
				return "", &Error{Kind: Syntax, Offset: start}
			}
			p.pos++
			return string(text), nil
		}
		if c == '\\' || c < 0x20 {
			break
		}
		p.pos++
	}
	out := make([]byte, 0, p.pos-start+16)
	out = append(out, p.data[start:p.pos]...)
	for {
		if p.pos >= len(p.data) {
			return "", p.fail(Syntax)
		}
		c := p.data[p.pos]
		switch {
		case c == '"':
			if !utf8.Valid(out) {
				return "", &Error{Kind: Syntax, Offset: start}
			}
			p.pos++
			return string(out), nil
		case c < 0x20:
			// RFC 8259, Section 7: control characters must be escaped.
			return "", p.fail(Syntax)
		case c == '\\':
			p.pos++
			if p.pos >= len(p.data) {
				return "", p.fail(Syntax)
			}
			escape := p.data[p.pos]
			p.pos++
			switch escape {
			case '"', '\\', '/':
				out = append(out, escape)
			case 'b':
				out = append(out, '\b')
			case 'f':
				out = append(out, '\f')
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'u':
				r, err := p.unicodeEscape()
				if err != nil {
					return "", err
				}
				out = utf8.AppendRune(out, r)
			default:
				return "", &Error{Kind: Syntax, Offset: p.pos - 1}
			}
		default:
			out = append(out, c)
			p.pos++
		}
	}
}

// unicodeEscape reads the four hexadecimal digits after \u, and for a high
// surrogate the \uXXXX low surrogate that must follow it. A lone surrogate,
// high or low, is refused.
func (p *parser) unicodeEscape() (rune, error) {
	first, ok := p.hex4()
	if !ok {
		return 0, p.fail(Syntax)
	}
	if !utf16.IsSurrogate(first) {
		return first, nil
	}
	if first >= 0xdc00 {
		return 0, p.fail(Syntax) // a low surrogate first
	}
	if len(p.data)-p.pos < 2 || p.data[p.pos] != '\\' || p.data[p.pos+1] != 'u' {
		return 0, p.fail(Syntax)
	}
	p.pos += 2
	second, ok := p.hex4()
	if !ok || second < 0xdc00 || second > 0xdfff {
		return 0, p.fail(Syntax)
	}
	return utf16.DecodeRune(first, second), nil
}

func (p *parser) hex4() (rune, bool) {
	if len(p.data)-p.pos < 4 {
		return 0, false
	}
	var r rune
	for _, c := range p.data[p.pos : p.pos+4] {
		r <<= 4
		switch {
		case c >= '0' && c <= '9':
			r |= rune(c - '0')
		case c >= 'a' && c <= 'f':
			r |= rune(c-'a') + 10
		case c >= 'A' && c <= 'F':
			r |= rune(c-'A') + 10
		default:
			return 0, false
		}
	}
	p.pos += 4
	return r, true
}

// number reads a number with RFC 8259's grammar and returns its text. An
// integer within int64 or uint64 is kept as it is; anything else must be a
// finite float64, as serde_json requires (it refuses 1e400 with "number out
// of range").
func (p *parser) number() (any, error) {
	start := p.pos
	integer := true
	if p.data[p.pos] == '-' {
		p.pos++
	}
	if p.pos >= len(p.data) {
		return nil, p.fail(Syntax)
	}
	switch c := p.data[p.pos]; {
	case c == '0':
		p.pos++
	case c >= '1' && c <= '9':
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	default:
		return nil, p.fail(Syntax)
	}
	if p.pos < len(p.data) && p.data[p.pos] == '.' {
		integer = false
		p.pos++
		if !p.digits() {
			return nil, p.fail(Syntax)
		}
	}
	if p.pos < len(p.data) && (p.data[p.pos] == 'e' || p.data[p.pos] == 'E') {
		integer = false
		p.pos++
		if p.pos < len(p.data) && (p.data[p.pos] == '+' || p.data[p.pos] == '-') {
			p.pos++
		}
		if !p.digits() {
			return nil, p.fail(Syntax)
		}
	}
	text := string(p.data[start:p.pos])
	if integer {
		if _, err := strconv.ParseInt(text, 10, 64); err == nil {
			return json.Number(text), nil
		}
		if _, err := strconv.ParseUint(text, 10, 64); err == nil {
			return json.Number(text), nil
		}
	}
	if f, err := strconv.ParseFloat(text, 64); err != nil && (math.IsInf(f, 0) || !isRange(err)) {
		// Overflow to ±Inf. Underflow rounds towards zero, which serde_json
		// accepts too.
		return nil, &Error{Kind: Syntax, Offset: start}
	}
	return json.Number(text), nil
}

func isRange(err error) bool {
	numErr, ok := err.(*strconv.NumError)
	return ok && numErr.Err == strconv.ErrRange
}

func (p *parser) digits() bool {
	start := p.pos
	for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
		p.pos++
	}
	return p.pos > start
}
