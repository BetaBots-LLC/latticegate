/**
 * ML-DSA digital signatures (FIPS 204): key generation, signing with an
 * optional context string, verification.
 *
 * The private key is the 32-byte seed (ξ), the format of RFC 9964 JWKs and
 * of WebCrypto's `raw-seed`. Signing is hedged: every signature mixes in
 * fresh randomness from `crypto.getRandomValues`.
 *
 * Each call runs in the JavaScript runtime's own ML-DSA where it has the
 * parameter set and passed latticegate's known-answer self-test, and in
 * latticegate's WebAssembly build otherwise, with the same results and the
 * same errors; `info().primitives` says which (decision record 0014).
 *
 * Byte arguments are read when a function is called. It works on copies of
 * its own, which it zeroes when its promise settles: an array you change or
 * wipe after the call changes nothing.
 *
 * For tokens, use {@link jwt} and {@link jwk} instead: they choose the
 * encodings and checks for you.
 *
 * @module
 */

import { LatticegateError } from "./errors.js";
import { onPath, type RuntimeApi, runtimeCrypto } from "./primitives.js";
import { type BytesLike, bytes, bytesLike, knownOptions, run, text, wipe } from "./util.js";
import { mldsaGenerate, mldsaPublicKey, mldsaSign, mldsaVerify } from "./wasm/latticegate.js";

/** The ML-DSA parameter sets, by their FIPS 204 / RFC 9964 names. */
export type MlDsaAlgorithm = "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87";

/** Every ML-DSA parameter set this package supports. */
export const algorithms: readonly MlDsaAlgorithm[] = Object.freeze(["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]);

/**
 * The parameter set {@link generateKeyPair} uses when you do not name one:
 * ML-DSA-65 (NIST security category 3), the default of the `pq-web` and
 * `nist-default` profiles. Use ML-DSA-87 for CNSA 2.0.
 */
export const defaultAlgorithm: MlDsaAlgorithm = "ML-DSA-65";

/** Sizes in bytes (FIPS 204, Table 2). */
export const sizes: Readonly<
  Record<MlDsaAlgorithm, { readonly publicKey: number; readonly privateKey: number; readonly signature: number }>
> = Object.freeze({
  "ML-DSA-44": Object.freeze({ publicKey: 1312, privateKey: 32, signature: 2420 }),
  "ML-DSA-65": Object.freeze({ publicKey: 1952, privateKey: 32, signature: 3309 }),
  "ML-DSA-87": Object.freeze({ publicKey: 2592, privateKey: 32, signature: 4627 }),
});

/** An ML-DSA key pair. `privateKey` is the 32-byte seed: keep it secret. */
export interface MlDsaKeyPair {
  readonly algorithm: MlDsaAlgorithm;
  /** The encoded public key (FIPS 204 `pk`). */
  readonly publicKey: Uint8Array;
  /** The 32-byte seed ξ. Everything else is derived from it. */
  readonly privateKey: Uint8Array;
}

/** Options for {@link sign} and {@link verify}. */
export interface SignatureOptions {
  /**
   * FIPS 204 context string, at most 255 bytes (a string is UTF-8
   * encoded). A signature made with one context verifies under no other,
   * which separates the uses of one key. Default: empty, as JOSE, X.509
   * and TLS use.
   */
  readonly context?: BytesLike;
}

const EMPTY = new Uint8Array(0);

/**
 * Whether the runtime path takes these inputs: a parameter set by its exact
 * name, and keys, signatures and contexts of the lengths FIPS 204 allows.
 * Anything else goes to the core, which refuses it with its own error.
 */
function sized(name: string, field: "publicKey" | "signature" | "privateKey", value: Uint8Array): boolean {
  return Object.hasOwn(sizes, name) && sizes[name as MlDsaAlgorithm][field] === value.length;
}

function contextOf(options: SignatureOptions | undefined, own: Uint8Array[]): Uint8Array {
  // A misspelt `context` must not silently mean "no context": that would
  // undo the separation the context is for.
  knownOptions(options, ["context"], "options", "ERR_INVALID_ARGUMENT", {
    ctx: "did you mean context?",
    contextString: "did you mean context?",
  });
  return options?.context === undefined ? EMPTY : bytesLike(options.context, "options.context", own);
}

/**
 * Generates a key pair with the runtime's cryptographically secure random
 * source.
 *
 * @example
 * ```ts
 * const { publicKey, privateKey } = await mldsa.generateKeyPair("ML-DSA-65");
 * ```
 */
export async function generateKeyPair(algorithm: MlDsaAlgorithm = defaultAlgorithm): Promise<MlDsaKeyPair> {
  const name = text(algorithm, "algorithm");
  return onPath(
    name,
    Object.hasOwn(sizes, name) ? (api) => runtimeCrypto.mldsaGenerate(api, name) as Promise<MlDsaKeyPair> : undefined,
    () => run(() => mldsaGenerate(name) as MlDsaKeyPair),
  );
}

/** Derives the public key from a 32-byte seed (FIPS 204, Algorithm 6). */
export async function getPublicKey(algorithm: MlDsaAlgorithm, privateKey: Uint8Array): Promise<Uint8Array> {
  const own: Uint8Array[] = [];
  try {
    const name = text(algorithm, "algorithm");
    const seed = bytes(privateKey, "privateKey", own);
    return await onPath(
      name,
      sized(name, "privateKey", seed) ? (api) => runtimeCrypto.mldsaPublicKey(api, name, seed) : undefined,
      () => run(() => mldsaPublicKey(name, seed)),
    );
  } finally {
    wipe(own);
  }
}

/**
 * Signs `message` (bytes, or a string encoded as UTF-8). Hedged: two
 * signatures of the same message differ, and both verify.
 */
export async function sign(
  algorithm: MlDsaAlgorithm,
  privateKey: Uint8Array,
  message: BytesLike,
  options?: SignatureOptions,
): Promise<Uint8Array> {
  const own: Uint8Array[] = [];
  try {
    const name = text(algorithm, "algorithm");
    const seed = bytes(privateKey, "privateKey", own);
    const data = bytesLike(message, "message", own);
    const context = contextOf(options, own);
    const onRuntime =
      sized(name, "privateKey", seed) && context.length <= 255
        ? (api: RuntimeApi) => runtimeCrypto.mldsaSign(api, name, seed, data, context)
        : undefined;
    return await onPath(name, onRuntime, () => run(() => mldsaSign(name, seed, data, context)), { context });
  } finally {
    wipe(own);
  }
}

/**
 * Verifies a signature. Resolves to `true` when it verifies; rejects with
 * `ERR_SIGNATURE_INVALID` (kind `"signature"`) when it does not, whatever
 * the reason (wrong bytes, wrong length, other context, other key), and
 * with another code for arguments that cannot be right (an unknown
 * algorithm, a public key of the wrong length, a context over 255 bytes).
 *
 * It rejects rather than resolving to `false` so that every way of using
 * it fails closed: `await mldsa.verify(...)` on its own is an assertion,
 * as `jwt.verify` is, and `if (await mldsa.verify(...))` still works.
 *
 * Remember the `await`. `if (mldsa.verify(...))` tests a Promise, which is
 * always truthy, so it accepts every signature. TypeScript reports this
 * mistake only with `strictNullChecks` (part of `strict`); in JavaScript
 * use a linter rule such as typescript-eslint's `no-misused-promises`.
 *
 * @example
 * ```ts
 * try {
 *   await mldsa.verify("ML-DSA-65", publicKey, message, signature);
 * } catch (error) {
 *   if (error instanceof LatticegateError && error.code === "ERR_SIGNATURE_INVALID") {
 *     // reject the message
 *   }
 *   throw error;
 * }
 * ```
 */
export async function verify(
  algorithm: MlDsaAlgorithm,
  publicKey: Uint8Array,
  message: BytesLike,
  signature: Uint8Array,
  options?: SignatureOptions,
): Promise<true> {
  const own: Uint8Array[] = [];
  try {
    const name = text(algorithm, "algorithm");
    const key = bytes(publicKey, "publicKey", own);
    const data = bytesLike(message, "message", own);
    const sig = bytes(signature, "signature", own);
    const context = contextOf(options, own);
    // The core's order: the name, the context's length, the key's length; then a signature of the
    // wrong length is simply invalid (FIPS 204, Algorithm 3), which needs neither implementation.
    const checked = Object.hasOwn(sizes, name) && context.length <= 255 && sized(name, "publicKey", key);
    const valid =
      checked && !sized(name, "signature", sig)
        ? false
        : await onPath(
            name,
            checked ? (api) => runtimeCrypto.mldsaVerify(api, name, key, data, sig, context) : undefined,
            () => run(() => mldsaVerify(name, key, data, sig, context)),
            { context },
          );
    if (valid !== true) {
      throw new LatticegateError(
        "ERR_SIGNATURE_INVALID",
        `the ${name} signature does not verify: it was not made with this public key over this ` +
          "message and context, or it was changed",
        "signature",
      );
    }
    return true;
  } finally {
    wipe(own);
  }
}
