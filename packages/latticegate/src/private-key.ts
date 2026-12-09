/**
 * Calls that take a private JWK (`jwt.sign`, `jwk.toPublic`, `jwk.toKeyPair`,
 * `jwk.thumbprint`) on the runtime path (decision record 0014, decision 4):
 * the core checks the JWK with the value of `priv` replaced, so that the
 * seed does not enter WebAssembly memory, and reports every refusal in its
 * own order and words; the runtime checks that the seed's public key is
 * `pub` and signs. Not exported by the package.
 *
 * @module
 */

import { cryptoSetting } from "./crypto-mode.js";
import { fromWasm, LatticegateError } from "./errors.js";
import { isPrimitive, onPath, pathFor, type RuntimeApi, runtimeCrypto } from "./primitives.js";
import { detachSeed } from "./seed.js";
import { run } from "./util.js";
import { mldsaPublicKey, mldsaSign } from "./wasm/latticegate.js";

const encoder = new TextEncoder();
const EMPTY = new Uint8Array(0);

/** A seed opened for one call: its public key, and signing with it. */
export interface SeedKey {
  readonly publicKey: Uint8Array;
  sign(message: Uint8Array): Promise<Uint8Array>;
}

/** Opens a seed on one implementation. */
export type SeedOperations = (algorithm: string, seed: Uint8Array) => Promise<SeedKey>;

/** On the runtime, through the functions its self-test checked: one imported key for the call. */
const onRuntime =
  (api: RuntimeApi): SeedOperations =>
  async (algorithm, seed) => {
    const key = await runtimeCrypto.mldsaOpen(api, algorithm, seed);
    return { publicKey: key.publicKey, sign: (message) => key.sign(message, EMPTY) };
  };

/** In the core: only for a call the runtime threw on (the seed then enters WebAssembly for that call). */
const inCore: SeedOperations = async (algorithm, seed) => ({
  publicKey: await run(() => mldsaPublicKey(algorithm, seed)),
  sign: (message) => run(() => mldsaSign(algorithm, seed, message, EMPTY)),
});

/** What the core's check of a JWK without its seed returns. */
export interface Prepared {
  readonly algorithm: string;
  readonly publicKey: Uint8Array;
  /** The core's error where `priv` is not canonical base64url of 32 bytes. */
  readonly seedError: unknown;
  /** The core's error where the seed's public key is not `pub`. */
  readonly mismatch: unknown;
}

/**
 * The seed's checks in the core's order, then `finish`: `priv` must be
 * canonical (else the core's `seedError`), and its public key `pub` (else
 * the core's `mismatch`), as the runtime derives it.
 */
async function checked<P extends Prepared, T>(
  prepared: P,
  seed: Uint8Array,
  open: SeedOperations,
  finish: (prepared: P, seed: Uint8Array, key: SeedKey) => Promise<T>,
): Promise<T> {
  const key = await open(prepared.algorithm, seed);
  const derived = key.publicKey;
  if (derived.length !== prepared.publicKey.length || !derived.every((b, i) => b === prepared.publicKey[i])) {
    throw fromWasm(prepared.mismatch);
  }
  return finish(prepared, seed, key);
}

/**
 * Runs a call that takes the private JWK `text`. `prepare` is the core's
 * check without the seed (it throws the core's refusals of everything the
 * seed is not needed for); `finish` completes the call once the seed has
 * passed; `whole` is the call in the core with the whole text, which the
 * WebAssembly path uses as it always has.
 */
export async function withPrivateJwk<P extends Prepared, T>(
  text: string,
  prepare: (redacted: Uint8Array) => Promise<P>,
  finish: (prepared: P, seed: Uint8Array, key: SeedKey) => Promise<T>,
  whole: () => Promise<T>,
): Promise<T> {
  if (cryptoSetting().path === "wasm") return whole();
  const forced = cryptoSetting().path === "runtime";
  const cannot = (why: string): LatticegateError =>
    new LatticegateError(
      "ERR_CONFIGURATION",
      `the private JWK cannot be used with the runtime's own ML-DSA: ${why}, so only latticegate's WebAssembly ` +
        `could check it, and ${cryptoSetting().source} forbids that. Pass the JWK object (or the JSON text) that ` +
        'jwk.generate() made, or set the switch to "auto"',
      "configuration",
    );
  const split = detachSeed(text);
  if (split.kind !== "split") {
    // No seed to keep out: not an object, priv missing or not a string, or text that is not JSON
    // (which the core's parser refuses as JSON.parse does). The core refuses it in its own words.
    if (split.kind === "none" || split.kind === "unparsed") return whole();
    if (forced) throw cannot("its priv is written with escapes, or its text occurs more than once");
    return whole();
  }
  const { algorithm, redacted, seed } = split;
  try {
    const name = typeof algorithm === "string" && algorithm.startsWith("ML-DSA-") ? algorithm : undefined;
    if (name !== undefined && isPrimitive(name) && !forced && (await pathFor(name)).path === "wasm") {
      return await whole();
    }
    // The core's checks that need no seed, in its order; it refuses an alg that is not ML-DSA here.
    const prepared = await prepare(encoder.encode(redacted));
    if (seed === undefined) throw fromWasm(prepared.seedError);
    return await onPath(
      prepared.algorithm,
      (api) => checked(prepared, seed, onRuntime(api), finish),
      () => checked(prepared, seed, inCore, finish),
    );
  } finally {
    seed?.fill(0);
  }
}
