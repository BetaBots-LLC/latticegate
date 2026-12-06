/**
 * latticegate: post-quantum authentication for JavaScript.
 *
 * ```ts
 * import { mldsa, mlkem, jwt, jwk, policy, info } from "latticegate";
 * ```
 *
 * Every function returns a Promise: the WebAssembly module loads on first
 * use, and a native WebCrypto backend can later sit behind the same
 * functions. Errors are {@link LatticegateError}s with a stable `code`.
 *
 * Experimental and unaudited; WebAssembly gives no timing guarantee. See
 * {@link info} and the README.
 *
 * @module
 */

export type { ClaimsOf, ClaimsSchema, StandardSchemaV1, TypedClaims, VerifiedClaims } from "./claims.js";
export { type ErrorCode, type ErrorKind, LatticegateError } from "./errors.js";
export { type Info, info, version, warnings } from "./info.js";
export type { JwkSet, JwsAlgorithm, KeyPairWithId, PrivateJwk, PublicJwk, PublicKeyWithId } from "./jwk.js";
export * as jwk from "./jwk.js";
export type { JwtClaims, JwtHeader, SignOptions, VerificationKeys, VerifiedJwt, VerifyOptions } from "./jwt.js";
export * as jwt from "./jwt.js";
export { init, type WasmSource } from "./loader.js";
export type { MlDsaAlgorithm, MlDsaKeyPair, SignatureOptions } from "./mldsa.js";
export * as mldsa from "./mldsa.js";
export type { Encapsulation, MlKemAlgorithm, MlKemKeyPair } from "./mlkem.js";
export * as mlkem from "./mlkem.js";
export type {
  PolicyDecision,
  PolicyOptions,
  PolicyReason,
  PolicyUse,
  Profile,
  ProfileName,
  ProfileSummary,
  SizeCheck,
  TokenBudget,
  TokenDescription,
} from "./policy.js";
export * as policy from "./policy.js";
export type { BytesLike } from "./util.js";
