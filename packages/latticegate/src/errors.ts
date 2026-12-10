/**
 * Every error this package throws is a {@link LatticegateError} with a
 * stable {@link ErrorCode}. Match on `code`, not on the message: messages
 * say what to do next and may be improved between releases.
 *
 * @module
 */

/** Stable error codes. New codes may be added in minor releases. */
export type ErrorCode =
  // Arguments and configuration
  | "ERR_INVALID_ARGUMENT"
  | "ERR_INVALID_LENGTH"
  | "ERR_UNKNOWN_ALGORITHM"
  | "ERR_WRONG_ALGORITHM_KIND"
  | "ERR_ALGORITHM_NOT_ENABLED"
  | "ERR_CONTEXT_TOO_LONG"
  | "ERR_CONFIGURATION"
  // Keys
  | "ERR_INVALID_PUBLIC_KEY"
  | "ERR_INVALID_PRIVATE_KEY"
  | "ERR_UNEXPECTED_ALGORITHM"
  | "ERR_JWK_INVALID"
  // Signatures (mldsa.verify)
  | "ERR_SIGNATURE_INVALID"
  // Tokens (JWT verification), in the order the checks run
  | "ERR_JWT_TOO_LARGE"
  | "ERR_JWT_MALFORMED"
  | "ERR_JWT_ALGORITHM_NOT_ALLOWED"
  | "ERR_JWT_CRITICAL_HEADER"
  | "ERR_JWT_UNENCODED_PAYLOAD"
  | "ERR_JWT_TYPE_MISMATCH"
  | "ERR_JWT_INVALID_CLAIM"
  | "ERR_JWT_MISSING_CLAIM"
  | "ERR_JWT_UNKNOWN_ISSUER"
  | "ERR_JWT_KEY_NOT_FOUND"
  | "ERR_JWT_AMBIGUOUS_KEY"
  | "ERR_JWT_SIGNATURE_INVALID"
  | "ERR_JWT_EXPIRED"
  | "ERR_JWT_NOT_YET_VALID"
  | "ERR_JWT_ISSUED_IN_FUTURE"
  | "ERR_JWT_AUDIENCE_MISMATCH"
  // A claims schema (the `claims` option of jwt.verify and latticegate/auth)
  | "ERR_JWT_CLAIMS_REJECTED"
  // A token of latticegate/testing at a real verifier
  | "ERR_JWT_TEST_TOKEN"
  // Policy
  | "ERR_UNKNOWN_PROFILE"
  | "ERR_PROFILE_INVALID"
  | "ERR_TOKEN_BUDGET"
  // Remote JWK Sets (latticegate/jwks)
  | "ERR_JWKS_UNAVAILABLE"
  | "ERR_JWKS_INVALID"
  // HTTP requests (latticegate/auth and the framework adapters)
  | "ERR_BEARER_MISSING"
  | "ERR_BEARER_MULTIPLE"
  | "ERR_BEARER_MALFORMED"
  | "ERR_INSUFFICIENT_SCOPE"
  // Sessions (latticegate/session)
  | "ERR_COOKIE_TOO_LARGE"
  | "ERR_SESSION_GONE"
  // Token exchange (latticegate/exchange)
  | "ERR_EXCHANGE_REQUEST"
  | "ERR_EXCHANGE_GRANT_TYPE"
  | "ERR_EXCHANGE_TARGET"
  | "ERR_EXCHANGE_SCOPE"
  | "ERR_EXCHANGE_TOKEN_KIND"
  | "ERR_EXCHANGE_DENIED"
  // Calling an API (latticegate/client)
  | "ERR_CLIENT_TOKEN_FAILED"
  | "ERR_CLIENT_REFRESH_FAILED"
  | "ERR_CLIENT_BODY_NOT_REPLAYABLE"
  | "ERR_CLIENT_REDIRECT_REFUSED"
  // A key in a key-management service (createIssuer with a signer)
  | "ERR_SIGNER_UNAVAILABLE"
  | "ERR_SIGNER_REFUSED"
  | "ERR_SIGNER_SIGNATURE_INVALID"
  // Runtime
  | "ERR_RANDOM_SOURCE"
  | "ERR_WASM_LOAD"
  | "ERR_PAIRWISE_CONSISTENCY"
  | "ERR_INTERNAL";

/**
 * A coarse grouping of codes, for logs and metrics.
 *
 * - `argument`: a value passed in has the wrong type, length or name.
 * - `configuration`: options contradict each other or are missing, or a
 *   signer's answer contradicts what it stated (`ERR_SIGNER_REFUSED`,
 *   `ERR_SIGNER_SIGNATURE_INVALID`).
 * - `key`: a key could not be imported.
 * - `malformed`: a token is not well formed. Nothing was verified.
 * - `policy`: a well-formed token was rejected by your options (algorithm,
 *   issuer, audience, time, claims schema), or a session ended before an
 *   operation on it.
 * - `signature`: the signature does not verify. The only kind that says a
 *   token or message may have been forged or tampered with.
 * - `request`: an HTTP request does not carry exactly one bearer token
 *   (none, or more than one), or a token-exchange request is not a valid
 *   RFC 8693 request. Nothing was verified.
 * - `unavailable`: the issuer's JWK Set could not be fetched or used
 *   (nothing about the token was decided), or a signer in a key-management
 *   service did not sign (`ERR_SIGNER_UNAVAILABLE`; no token was issued);
 *   answer 503 and retry later.
 * - `client`: `latticegate/client` could not complete a call to an API:
 *   `getToken` or `refresh` failed, a body could not be sent again, or a
 *   redirect was refused.
 * - `random`: the runtime's random source failed.
 * - `runtime`: the WebAssembly module could not be loaded.
 * - `internal`: a bug; please report it.
 */
export type ErrorKind =
  | "argument"
  | "configuration"
  | "key"
  | "malformed"
  | "policy"
  | "signature"
  | "request"
  | "unavailable"
  | "client"
  | "random"
  | "runtime"
  | "internal";

/** Where the error reference lives; each code has a section whose anchor is the code in lower case. */
const ERRORS_PAGE = "https://latticegate.dev/docs/reference/errors";

/** The URL of the error reference's section for `code`: what it means, its likely cause, what to change. */
export function errorDocs(code: ErrorCode): string {
  return `${ERRORS_PAGE}#${code.toLowerCase()}`;
}

/** The error class of this package. */
export class LatticegateError extends Error {
  /** Stable machine-readable code. */
  readonly code: ErrorCode;
  /** Coarse group of the code. */
  readonly kind: ErrorKind;
  /**
   * The URL of this code's entry in the error reference (docs/errors.md):
   * what it means, the most likely cause and what to change. Built from
   * `code`.
   */
  readonly docs: string;

  constructor(code: ErrorCode, message: string, kind: ErrorKind, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "LatticegateError";
    this.code = code;
    this.kind = kind;
    this.docs = errorDocs(code);
  }
}

/** Throws an `ERR_INVALID_ARGUMENT` error. */
export function invalidArgument(message: string): never {
  throw new LatticegateError("ERR_INVALID_ARGUMENT", message, "argument");
}

/** Throws an `ERR_CONFIGURATION` error. */
export function configurationError(message: string): never {
  throw new LatticegateError("ERR_CONFIGURATION", message, "configuration");
}

/**
 * Converts whatever the WebAssembly module threw into a
 * {@link LatticegateError}.
 */
export function fromWasm(error: unknown): LatticegateError {
  if (error instanceof LatticegateError) {
    return error;
  }
  if (error instanceof Error && error.name === "LatticegateError") {
    const { code, kind } = error as Error & { code?: string; kind?: string };
    return new LatticegateError(
      (code ?? "ERR_INTERNAL") as ErrorCode,
      error.message,
      (kind ?? "internal") as ErrorKind,
    );
  }
  if (error instanceof WebAssembly.RuntimeError) {
    return new LatticegateError(
      "ERR_INTERNAL",
      `the WebAssembly module trapped (${error.message}); this is a bug in latticegate, please report it`,
      "internal",
      { cause: error },
    );
  }
  return new LatticegateError(
    "ERR_INTERNAL",
    `unexpected error: ${error instanceof Error ? error.message : String(error)}`,
    "internal",
    { cause: error },
  );
}
