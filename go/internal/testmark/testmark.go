// Package testmark remembers which issuers and key sources belong to a test
// issuer of package latticegatetest, the only ones allowed to sign, and to
// accept, tokens that carry the claim latticegate_test_token. Every other
// issuer refuses to sign such a token and every other verifier refuses to
// accept one (ERR_JWT_TEST_TOKEN), as in the npm package and
// latticegate-tower.
//
// The marks are kept by pointer identity for the life of the process; only
// test code makes them.
package testmark

import (
	"reflect"
	"sync"
)

// Claim is the claim that marks a test token.
const Claim = "latticegate_test_token"

var (
	issuers sync.Map
	keys    sync.Map
)

// NewAuth makes a *middleware.Auth that middleware.FromContext accepts from
// a *latticegate.VerifiedToken (typed any: this package cannot import the
// module's root). The middleware package sets it in its init; package
// latticegatetest uses it for unit tests of handlers.
var NewAuth func(token any, scopes []string) any

// pointer returns v when it holds a non-nil pointer, the only values the
// registries key: identity is all a mark means, and hashing any other kind
// of value can panic (a struct whose interface field holds a map).
func pointer(v any) (any, bool) {
	if v == nil {
		return nil, false
	}
	value := reflect.ValueOf(v)
	if value.Kind() != reflect.Pointer || value.IsNil() {
		return nil, false
	}
	return v, true
}

// MarkIssuer lets issuer (a *issuer.Issuer) sign test tokens.
func MarkIssuer(issuer any) {
	if key, ok := pointer(issuer); ok {
		issuers.Store(key, true)
	}
}

// IsIssuer reports whether issuer was marked.
func IsIssuer(issuer any) bool {
	key, ok := pointer(issuer)
	if !ok {
		return false
	}
	_, ok = issuers.Load(key)
	return ok
}

// MarkKeys lets verifiers that use source (a pointer: *jwks.RemoteSet,
// *latticegate.JWKSet) accept test tokens.
func MarkKeys(source any) {
	if key, ok := pointer(source); ok {
		keys.Store(key, true)
	}
}

// AcceptsTestTokens reports whether source was marked. A source that is
// not a pointer never was.
func AcceptsTestTokens(source any) bool {
	key, ok := pointer(source)
	if !ok {
		return false
	}
	_, ok = keys.Load(key)
	return ok
}
