// Package latticegate is the Go module of latticegate: post-quantum
// signed tokens (ML-DSA, FIPS 204, as RFC 9964 puts it in JOSE) on the Go
// standard library alone, with the same rules, checks and error codes as
// the Rust crates and the npm package.
//
// This package has the keys (AKP JWKs, their RFC 9964 thumbprints, JWK
// Sets), JWS and JWT signing, and the Verifier. The optional pieces are
// sub-packages:
//
//   - issuer: an access-token issuer with its JWK Set and key rotation;
//   - jwks: the issuer's JWK Set fetched over https and cached;
//   - middleware: net/http middleware that refuses requests without a
//     valid bearer token and puts the verified token in the request context;
//   - policy: the policy profiles (pq-web, nist-default, cnsa2-strict, ...)
//     and their dated decisions;
//   - latticegatetest: a test issuer whose tokens only a verifier built
//     from it accepts.
//
// ML-DSA comes from crypto/mldsa (Go 1.27 or later). Private keys are the
// 32-byte seed (ADR 0004). Nothing here signs or verifies a classical
// algorithm, "none" or HMAC.
//
// Every error is an *Error with a stable Code (the `ERR_*` codes of the
// error reference, https://latticegate.dev/docs/reference/errors) and a
// message that says what to change.
//
// latticegate is experimental and unaudited; see
// https://latticegate.dev/docs/concepts/compliance for what it claims.
package latticegate
