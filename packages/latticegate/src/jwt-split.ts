/**
 * `jwt.sign` and `jwt.verify` split around the ML-DSA operation (decision
 * record 0014): the core makes every check and builds every byte, the
 * primitive runs on the path chosen for the algorithm, and the core's
 * outcome for the primitive's answer is the result. Not exported by the
 * package.
 *
 * @module
 */

import { fromWasm, LatticegateError } from "./errors.js";
import type { VerifiedJwt } from "./jwt.js";
import { sizes } from "./mldsa.js";
import { coreVerify, isPrimitive, onPath, pathFor, runtimeCrypto } from "./primitives.js";
import { type Prepared, type SeedKey, withPrivateJwk } from "./private-key.js";
import { run, runWithSecretText } from "./util.js";
import { jwsFinish, jwtSign, jwtSignPrepare, jwtVerify, jwtVerifyPrepare } from "./wasm/latticegate.js";

const EMPTY = new Uint8Array(0);

function internal(what: string): LatticegateError {
  return new LatticegateError("ERR_INTERNAL", `${what}; this is a bug in latticegate, please report it`, "internal");
}

/** The expected signature length of an ML-DSA parameter set, or `undefined`. */
function signatureLength(algorithm: string): number | undefined {
  return Object.hasOwn(sizes, algorithm) ? sizes[algorithm as keyof typeof sizes].signature : undefined;
}

// ------------------------------------------------------------- verification

/** What `jwtVerifyPrepare` returns: the check left to the primitive, and the outcome for each verdict. */
export interface PreparedVerification {
  /** `true` only when the core checked the signature itself and no check is left; `false` otherwise. */
  readonly signatureChecked?: unknown;
  readonly algorithm?: unknown;
  readonly publicKey?: unknown;
  readonly message?: unknown;
  readonly signature?: unknown;
  /** The verified token's JSON if the signature verifies and every later check passes. */
  readonly result?: unknown;
  /** The first check after the signature that failed, if the signature verifies. */
  readonly refusal?: unknown;
  /** The error if the signature does not verify. */
  readonly invalid?: unknown;
}

/** The primitive verification, given the exact inputs of the core's check. */
export type Verify = (
  algorithm: string,
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
) => Promise<boolean>;

/**
 * The verdict on the signature, failing closed: `true` only from `verify`
 * answering exactly `true` for a complete check, or from the core saying
 * explicitly that it checked the signature itself and left no check. A
 * signature of the wrong length is `false` without asking anyone (the core
 * gives the same answer). Anything else the core returned is `ERR_INTERNAL`.
 */
export async function verdictOf(prepared: PreparedVerification, verify: Verify): Promise<boolean> {
  const { algorithm, publicKey, message, signature, signatureChecked } = prepared;
  const present = [algorithm, publicKey, message, signature].filter((field) => field !== undefined).length;
  if (present === 0) {
    if (signatureChecked === true) return true;
    throw internal("latticegate's core left no signature to check and did not say that it checked one");
  }
  if (
    present !== 4 ||
    signatureChecked !== false ||
    typeof algorithm !== "string" ||
    !(publicKey instanceof Uint8Array) ||
    !(message instanceof Uint8Array) ||
    !(signature instanceof Uint8Array)
  ) {
    throw internal("latticegate's core returned an incomplete signature check");
  }
  const expected = signatureLength(algorithm);
  if (expected === undefined) throw internal(`latticegate's core asked to check a signature of ${algorithm}`);
  if (signature.length !== expected) return false;
  return (await verify(algorithm, publicKey, message, signature)) === true;
}

/** The core's outcome for the verdict: the result, or the error the core gives that token. */
export function outcomeOf(prepared: PreparedVerification, valid: boolean): VerifiedJwt {
  if (valid !== true) throw fromWasm(prepared.invalid);
  if (prepared.refusal !== undefined) throw fromWasm(prepared.refusal);
  if (typeof prepared.result !== "string") throw internal("latticegate's core returned no result");
  return JSON.parse(prepared.result) as VerifiedJwt;
}

/**
 * Whether any algorithm the verifier accepts runs on the runtime path; if
 * none does, or the list is not one the core accepts (it then refuses the
 * options before any signature is checked), the core verifies in one call.
 */
export async function onRuntimePath(algorithms: readonly unknown[] | undefined): Promise<boolean> {
  if (algorithms === undefined || algorithms.length === 0) return false;
  if (!algorithms.every((name) => typeof name === "string" && isPrimitive(name) && name.startsWith("ML-DSA"))) {
    return false;
  }
  const paths = await Promise.all(algorithms.map((name) => pathFor(name as "ML-DSA-65")));
  return paths.some((state) => state.path !== "wasm");
}

/** Verification with the ML-DSA operation on the path chosen for the token's algorithm. */
export async function verifySplit(token: string, keyText: string, optionsJson: string): Promise<VerifiedJwt> {
  const prepared = (await runWithSecretText(keyText, (keyBytes) =>
    jwtVerifyPrepare(token, keyBytes, optionsJson),
  )) as PreparedVerification;
  const valid = await verdictOf(prepared, (algorithm, publicKey, message, signature) =>
    onPath(
      algorithm,
      (api) => runtimeCrypto.mldsaVerify(api, algorithm, publicKey, message, signature, EMPTY),
      () => coreVerify(algorithm, publicKey, message, signature),
    ),
  );
  return outcomeOf(prepared, valid);
}

/** Verification in the core alone, in one call (the WebAssembly path). */
export function verifyInCore(token: string, keyText: string, optionsJson: string): Promise<VerifiedJwt> {
  return runWithSecretText(keyText, (keyBytes) => JSON.parse(jwtVerify(token, keyBytes, optionsJson)) as VerifiedJwt);
}

// ------------------------------------------------------------- signing

interface PreparedSignature extends Prepared {
  /** The bytes to sign, unless a check of the claims failed. */
  readonly message?: Uint8Array;
  /** The first check of the claims or options that failed, reported after the seed's checks. */
  readonly refusal?: unknown;
}

/**
 * `jwt.sign` with the private JWK `key` (JSON text): on the runtime path the
 * seed stays out of WebAssembly memory, and every refusal is the core's, in
 * its order (the key without the seed, the seed's encoding, its public key,
 * then the claims).
 */
export function signSplit(
  key: string,
  claimsJson: string,
  now: bigint,
  expiresIn: bigint | undefined,
  type: string | undefined,
): Promise<string> {
  return withPrivateJwk<PreparedSignature, string>(
    key,
    (redacted) => run(() => jwtSignPrepare(redacted, claimsJson, now, expiresIn, type) as PreparedSignature),
    async (prepared, _seed, key: SeedKey) => {
      if (prepared.refusal !== undefined) throw fromWasm(prepared.refusal);
      if (prepared.message === undefined) throw internal("latticegate's core returned nothing to sign");
      const message = prepared.message;
      const signature = await key.sign(message);
      if (signature.length !== signatureLength(prepared.algorithm)) {
        throw new Error(`the signer returned ${signature.length} bytes for an ${prepared.algorithm} signature`);
      }
      return run(() => jwsFinish(prepared.algorithm, message, signature));
    },
    () => runWithSecretText(key, (keyBytes) => jwtSign(keyBytes, claimsJson, now, expiresIn, type)),
  );
}

// ------------------------------------------------------------- remote signers

/** What a remote signer signs (decision record 0019): the parameter set and the JWS signing input. */
export interface SignerInput {
  readonly algorithm: string;
  readonly message: Uint8Array;
}

/**
 * The signing input `jwt.sign` would sign for these claims, with the key
 * `publicJwk` held by a remote signer (decision record 0019): the core
 * builds it as for a private JWK whose seed is held elsewhere (the same
 * function the runtime path uses, with `priv` empty), so that the header,
 * the claims and every refusal are `jwt.sign`'s.
 */
export async function prepareForSigner(
  publicJwk: object,
  claimsJson: string,
  now: bigint,
  expiresIn: bigint | undefined,
  type: string | undefined,
): Promise<SignerInput> {
  const held = JSON.stringify({ ...publicJwk, priv: "" });
  const prepared = (await runWithSecretText(held, (bytes) =>
    jwtSignPrepare(bytes, claimsJson, now, expiresIn, type),
  )) as PreparedSignature;
  if (prepared.refusal !== undefined) throw fromWasm(prepared.refusal);
  if (!(prepared.message instanceof Uint8Array) || typeof prepared.algorithm !== "string") {
    throw internal("latticegate's core returned nothing to sign");
  }
  return { algorithm: prepared.algorithm, message: prepared.message };
}

/** The compact JWS for a signing input and a signature of the right length (the core checks it). */
export function finishSigned(algorithm: string, message: Uint8Array, signature: Uint8Array): Promise<string> {
  return run(() => jwsFinish(algorithm, message, signature));
}

/** The length in bytes of a signature of `algorithm`, or `undefined` for a name that is not ML-DSA. */
export function signatureLengthOf(algorithm: string): number | undefined {
  return signatureLength(algorithm);
}
