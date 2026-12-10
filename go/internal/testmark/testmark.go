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

// MarkIssuer lets issuer (a *issuer.Issuer) sign test tokens.
func MarkIssuer(issuer any) { issuers.Store(issuer, true) }

// IsIssuer reports whether issuer was marked.
func IsIssuer(issuer any) bool {
	_, ok := issuers.Load(issuer)
	return ok
}

// MarkKeys lets verifiers that use source (a latticegate.KeySource) accept
// test tokens.
func MarkKeys(source any) { keys.Store(source, true) }

// AcceptsTestTokens reports whether source was marked.
func AcceptsTestTokens(source any) bool {
	// A key source of a type that cannot be a map key (a struct holding a
	// map, say) cannot have been marked.
	if source == nil || !reflect.TypeOf(source).Comparable() {
		return false
	}
	_, ok := keys.Load(source)
	return ok
}
