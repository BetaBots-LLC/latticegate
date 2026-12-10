package latticegate

import (
	"errors"
	"strings"
)

// Code is a stable error code: the same `ERR_*` codes as the npm package's
// LatticegateError, the Rust crates' `Rejection::code` and the error
// reference (https://latticegate.dev/docs/reference/errors). Match on the
// code, never on the message: messages say what to do next and may improve
// between releases. New codes may be added in minor releases, so keep a
// default branch.
type Code string

// The codes this module returns. Each is documented in the error reference
// under its own heading; see Error.Docs.
const (
	// CodeInvalidArgument: a value passed in has the wrong form (claims
	// that are not a JSON object, a lifetime outside its range).
	CodeInvalidArgument Code = "ERR_INVALID_ARGUMENT"
	// CodeInvalidLength: raw key bytes have the wrong length for the algorithm.
	CodeInvalidLength Code = "ERR_INVALID_LENGTH"
	// CodeUnknownAlgorithm: an algorithm name latticegate does not know,
	// or "none" or an HMAC name, which are never accepted.
	CodeUnknownAlgorithm Code = "ERR_UNKNOWN_ALGORITHM"
	// CodeAlgorithmNotEnabled: a classical algorithm where only ML-DSA is
	// offered. The Go module signs and verifies ML-DSA only.
	CodeAlgorithmNotEnabled Code = "ERR_ALGORITHM_NOT_ENABLED"
	// CodeConfiguration: options are missing, unknown or contradictory.
	CodeConfiguration Code = "ERR_CONFIGURATION"
	// CodeUnknownProfile: a policy profile name that is not built in.
	CodeUnknownProfile Code = "ERR_UNKNOWN_PROFILE"
	// CodeJWKInvalid: a JWK could not be imported.
	CodeJWKInvalid Code = "ERR_JWK_INVALID"
	// CodeJWTTooLarge: the token (or Authorization header) is longer than
	// the limit; checked before anything is decoded.
	CodeJWTTooLarge Code = "ERR_JWT_TOO_LARGE"
	// CodeJWTMalformed: not a well-formed compact JWS or JWT.
	CodeJWTMalformed Code = "ERR_JWT_MALFORMED"
	// CodeJWTAlgorithmNotAllowed: alg is none, unknown or not allowed.
	CodeJWTAlgorithmNotAllowed Code = "ERR_JWT_ALGORITHM_NOT_ALLOWED"
	// CodeJWTCriticalHeader: crit names an extension this verifier does not process.
	CodeJWTCriticalHeader Code = "ERR_JWT_CRITICAL_HEADER"
	// CodeJWTUnencodedPayload: "b64": false (RFC 7797), which is not supported.
	CodeJWTUnencodedPayload Code = "ERR_JWT_UNENCODED_PAYLOAD"
	// CodeJWTTypeMismatch: the typ header is not the required one.
	CodeJWTTypeMismatch Code = "ERR_JWT_TYPE_MISMATCH"
	// CodeJWTInvalidClaim: a claim has the wrong JSON type.
	CodeJWTInvalidClaim Code = "ERR_JWT_INVALID_CLAIM"
	// CodeJWTMissingClaim: iss, exp or aud is missing.
	CodeJWTMissingClaim Code = "ERR_JWT_MISSING_CLAIM"
	// CodeJWTUnknownIssuer: iss is not the configured issuer.
	CodeJWTUnknownIssuer Code = "ERR_JWT_UNKNOWN_ISSUER"
	// CodeJWTKeyNotFound: no trusted key matches the token's kid and alg.
	CodeJWTKeyNotFound Code = "ERR_JWT_KEY_NOT_FOUND"
	// CodeJWTAmbiguousKey: no kid, and several keys for the algorithm.
	CodeJWTAmbiguousKey Code = "ERR_JWT_AMBIGUOUS_KEY"
	// CodeJWTSignatureInvalid: the signature does not verify. One of the
	// two codes that mean possible forgery or tampering.
	CodeJWTSignatureInvalid Code = "ERR_JWT_SIGNATURE_INVALID"
	// CodeJWTExpired: exp (plus the clock tolerance) has passed.
	CodeJWTExpired Code = "ERR_JWT_EXPIRED"
	// CodeJWTNotYetValid: nbf (minus the clock tolerance) is in the future.
	CodeJWTNotYetValid Code = "ERR_JWT_NOT_YET_VALID"
	// CodeJWTIssuedInFuture: iat is in the future by more than the tolerance.
	CodeJWTIssuedInFuture Code = "ERR_JWT_ISSUED_IN_FUTURE"
	// CodeJWTAudienceMismatch: none of the token's audiences is accepted.
	CodeJWTAudienceMismatch Code = "ERR_JWT_AUDIENCE_MISMATCH"
	// CodeJWTTestToken: a token of a test issuer (package latticegatetest)
	// reached a verifier that was not built from that test issuer.
	CodeJWTTestToken Code = "ERR_JWT_TEST_TOKEN"
	// CodeInsufficientScope: a valid token lacks a required scope.
	CodeInsufficientScope Code = "ERR_INSUFFICIENT_SCOPE"
	// CodeBearerMissing: no Authorization header, or another scheme.
	CodeBearerMissing Code = "ERR_BEARER_MISSING"
	// CodeBearerMultiple: more than one Authorization header or credential.
	CodeBearerMultiple Code = "ERR_BEARER_MULTIPLE"
	// CodeBearerMalformed: the Authorization header is not
	// `Bearer <b64token>` (RFC 6750, Section 2.1).
	CodeBearerMalformed Code = "ERR_BEARER_MALFORMED"
	// CodeJWKSUnavailable: the issuer's JWK Set could not be fetched.
	CodeJWKSUnavailable Code = "ERR_JWKS_UNAVAILABLE"
	// CodeJWKSInvalid: the fetched JWK Set cannot be used.
	CodeJWKSInvalid Code = "ERR_JWKS_INVALID"
	// CodeRandomSource: the system's random source failed.
	CodeRandomSource Code = "ERR_RANDOM_SOURCE"
	// CodeInternal: a bug in latticegate; please report it.
	CodeInternal Code = "ERR_INTERNAL"
)

// Kind is a coarse group of codes, for logs, metrics and the HTTP answer:
// the same kinds as the npm package.
type Kind string

// The kinds this module returns.
const (
	// KindArgument: a value passed in has the wrong type, length or name.
	KindArgument Kind = "argument"
	// KindConfiguration: options are missing, unknown or contradictory.
	KindConfiguration Kind = "configuration"
	// KindKey: a key could not be imported.
	KindKey Kind = "key"
	// KindMalformed: a token is not well formed. Nothing was verified.
	KindMalformed Kind = "malformed"
	// KindPolicy: a well-formed token was refused by the configuration.
	KindPolicy Kind = "policy"
	// KindSignature: the signature does not verify; possible forgery.
	KindSignature Kind = "signature"
	// KindRequest: a request does not carry exactly one well-formed bearer token.
	KindRequest Kind = "request"
	// KindUnavailable: the issuer's keys could not be fetched or used.
	KindUnavailable Kind = "unavailable"
	// KindRandom: the random source failed.
	KindRandom Kind = "random"
	// KindInternal: a bug.
	KindInternal Kind = "internal"
)

// KindOf returns the kind of a code, as the error reference groups them.
func KindOf(code Code) Kind {
	switch code {
	case CodeInvalidArgument, CodeInvalidLength, CodeUnknownAlgorithm, CodeAlgorithmNotEnabled, CodeUnknownProfile:
		return KindArgument
	case CodeConfiguration:
		return KindConfiguration
	case CodeJWKInvalid:
		return KindKey
	case CodeJWTTooLarge, CodeJWTMalformed, CodeJWTInvalidClaim:
		return KindMalformed
	case CodeJWTSignatureInvalid:
		return KindSignature
	case CodeJWTAlgorithmNotAllowed, CodeJWTCriticalHeader, CodeJWTUnencodedPayload, CodeJWTTypeMismatch,
		CodeJWTMissingClaim, CodeJWTUnknownIssuer, CodeJWTKeyNotFound, CodeJWTAmbiguousKey, CodeJWTExpired,
		CodeJWTNotYetValid, CodeJWTIssuedInFuture, CodeJWTAudienceMismatch, CodeJWTTestToken, CodeInsufficientScope:
		return KindPolicy
	case CodeBearerMissing, CodeBearerMultiple, CodeBearerMalformed:
		return KindRequest
	case CodeJWKSUnavailable, CodeJWKSInvalid:
		return KindUnavailable
	case CodeRandomSource:
		return KindRandom
	default:
		return KindInternal
	}
}

// errorsPage is the error reference; each code has a section whose anchor
// is the code in lower case.
const errorsPage = "https://latticegate.dev/docs/reference/errors"

// Error is the error type of this module. Every function that fails returns
// an *Error (possibly wrapped): use errors.As, or CodeOf.
//
// Messages are safe to log: strings copied from a token are cut to 64
// characters with control and non-ASCII characters replaced, and no message
// contains key material.
type Error struct {
	// Code is the stable code.
	Code Code
	// Kind is the coarse group of the code.
	Kind Kind
	// Message says what went wrong and what to change.
	Message string
	// Err is the underlying cause, if any (a network error, for example).
	Err error
}

// Error returns the code and the message.
func (e *Error) Error() string {
	return string(e.Code) + ": " + e.Message
}

// Unwrap returns the underlying cause.
func (e *Error) Unwrap() error { return e.Err }

// Is reports whether target is an *Error with the same code, so that
// errors.Is(err, &latticegate.Error{Code: latticegate.CodeJWTExpired})
// works.
func (e *Error) Is(target error) bool {
	var other *Error
	if !errors.As(target, &other) {
		return false
	}
	return other.Code == e.Code && other.Message == "" && other.Err == nil
}

// Docs is the URL of the error reference's section for this code: what it
// means, its most likely cause and what to change.
func (e *Error) Docs() string {
	return errorsPage + "#" + strings.ToLower(string(e.Code))
}

// CodeOf returns the code of err if it is (or wraps) an *Error, and "" if
// it is not.
func CodeOf(err error) Code {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// NewError builds an *Error with the kind of its code. For packages that
// extend this module (latticegate's jwks, issuer and middleware); the
// message must say what to change.
func NewError(code Code, message string) *Error {
	return &Error{Code: code, Kind: KindOf(code), Message: message}
}

func newError(code Code, message string) *Error {
	return NewError(code, message)
}

func configError(message string) *Error {
	return newError(CodeConfiguration, message)
}

// Sanitize copies an untrusted string for use in an error message: at most
// 64 characters, with control and non-ASCII characters replaced by '?', as
// latticegate-jose's sanitize does.
func Sanitize(value string) string {
	var b strings.Builder
	n := 0
	for _, r := range value {
		if n == 64 {
			break
		}
		if r == ' ' || (r > ' ' && r < 0x7f) {
			b.WriteRune(r)
		} else {
			b.WriteByte('?')
		}
		n++
	}
	return b.String()
}
