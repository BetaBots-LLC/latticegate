package middleware

import (
	latticegate "github.com/BetaBots-LLC/latticegate/go"
)

// MaxAuthorizationLength is the longest Authorization value read: 16,448
// characters, a token of at most 16 KiB and its scheme with room to spare.
// A longer one is refused (ERR_JWT_TOO_LARGE) before it is parsed, as the
// npm package does.
const MaxAuthorizationLength = 16*1024 + 64

func isWSP(c byte) bool { return c == ' ' || c == '\t' }

// isFieldChar: visible ASCII, SP and HTAB (RFC 9110, Section 5.5, without
// obs-text).
func isFieldChar(c byte) bool { return c == '\t' || (c >= 0x20 && c <= 0x7e) }

// isB64TokenChar: the characters of a b64token before its padding
// (RFC 6750, Section 2.1).
func isB64TokenChar(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' ||
		c == '-' || c == '.' || c == '_' || c == '~' || c == '+' || c == '/'
}

// isB64Token: b64token = 1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"=".
func isB64Token(text string) bool {
	i := 0
	for i < len(text) && isB64TokenChar(text[i]) {
		i++
	}
	if i == 0 {
		return false
	}
	for i < len(text) && text[i] == '=' {
		i++
	}
	return i == len(text)
}

// hasSecondBearer reports whether a second Bearer credential follows a
// comma in value: the word Bearer, after spaces and tabs, then whitespace, a
// comma or the end (not Bearer=, an auth-param of another scheme's
// credential). What a client or proxy makes of two Authorization fields
// when it joins them.
func hasSecondBearer(value string) bool {
	for comma := 0; comma < len(value); comma++ {
		if value[comma] != ',' {
			continue
		}
		k := comma + 1
		for k < len(value) && isWSP(value[k]) {
			k++
		}
		if k+6 <= len(value) && equalFoldASCII(value[k:k+6], "bearer") &&
			(k+6 == len(value) || isWSP(value[k+6]) || value[k+6] == ',') {
			return true
		}
		if k-1 > comma {
			comma = k - 1
		}
	}
	return false
}

func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

func malformedHeader(why string) error {
	return latticegate.NewError(latticegate.CodeBearerMalformed, why+"; the client must send exactly one "+
		"Authorization: Bearer <token> header (RFC 6750, Section 2.1)")
}

func multipleHeaders(why string) error {
	return latticegate.NewError(latticegate.CodeBearerMultiple, why+"; the client must send exactly one "+
		"Authorization: Bearer <token> header (RFC 6750, Section 3.1, invalid_request)")
}

// BearerToken reads the bearer token from the values of the Authorization
// header fields of a request (r.Header.Values("Authorization")), with the
// rules of the npm package's bearerToken and latticegate-tower, checked in
// the same order (RFC 6750, Section 2.1; RFC 9110, Sections 5.3, 5.4, 5.5
// and 11.6.2):
//
//  1. no field: ERR_BEARER_MISSING; more than one: ERR_BEARER_MULTIPLE;
//  2. a value longer than MaxAuthorizationLength: ERR_JWT_TOO_LARGE, before
//     any other work;
//  3. bytes other than visible ASCII, space and tab: ERR_BEARER_MALFORMED;
//  4. a comma followed, after spaces and tabs, by the word Bearer and then
//     whitespace, a comma or the end (two credentials, as two fields joined
//     by a comma make): ERR_BEARER_MULTIPLE;
//  5. another scheme: ERR_BEARER_MISSING;
//  6. a tab before the token, Bearer without a token, whitespace inside the
//     token, a character outside b64token: ERR_BEARER_MALFORMED.
//
// The scheme is matched case-insensitively and followed by one or more
// spaces. A token in the URL or the body is never read.
func BearerToken(values []string) (string, error) {
	if len(values) == 0 {
		return "", latticegate.NewError(latticegate.CodeBearerMissing, "the request has no Authorization header; the "+
			"client must send Authorization: Bearer <token>")
	}
	if len(values) > 1 {
		return "", multipleHeaders("the request has more than one Authorization header")
	}
	raw := values[0]
	if len(raw) > MaxAuthorizationLength {
		return "", latticegate.NewError(latticegate.CodeJWTTooLarge, "the Authorization header is longer than a token "+
			"of at most 16384 bytes needs; the client must send the compact token as issued")
	}
	for i := 0; i < len(raw); i++ {
		if !isFieldChar(raw[i]) {
			return "", malformedHeader("the Authorization header contains bytes that are not visible ASCII")
		}
	}
	start, end := 0, len(raw)
	for start < end && isWSP(raw[start]) {
		start++
	}
	for end > start && isWSP(raw[end-1]) {
		end--
	}
	value := raw[start:end]
	if hasSecondBearer(value) {
		return "", multipleHeaders("the Authorization header carries more than one credential")
	}
	schemeEnd := 0
	for schemeEnd < len(value) && !isWSP(value[schemeEnd]) {
		schemeEnd++
	}
	if !equalFoldASCII(value[:schemeEnd], "bearer") {
		return "", latticegate.NewError(latticegate.CodeBearerMissing, "the Authorization header uses another "+
			"scheme than Bearer; the client must send Authorization: Bearer <token>, the only scheme this API accepts")
	}
	tokenStart := schemeEnd
	for tokenStart < len(value) && value[tokenStart] == ' ' {
		tokenStart++
	}
	if tokenStart < len(value) && value[tokenStart] == '\t' {
		return "", malformedHeader("a tab separates Bearer from the token")
	}
	token := value[tokenStart:]
	if token == "" {
		return "", malformedHeader("the Authorization header says Bearer but carries no token")
	}
	for i := 0; i < len(token); i++ {
		if isWSP(token[i]) {
			return "", malformedHeader("the bearer token contains whitespace")
		}
	}
	if !isB64Token(token) {
		return "", malformedHeader("the bearer token contains a character outside the b64token syntax")
	}
	return token, nil
}
