/**
 * ML-DSA keys as JSON Web Keys: the `AKP` key type of RFC 9964.
 *
 * A private JWK is `{ kty: "AKP", alg, kid, pub, priv }`, where `priv` is
 * the base64url 32-byte seed. It is what you store in your secret manager
 * and pass to {@link jwt.sign}. The public JWK (without `priv`) is what
 * verifiers trust; publish it in a JWK Set ({@link keySet}).
 *
 * @module
 */

import { fromWasm, invalidArgument } from "./errors.js";
import { type MlDsaAlgorithm, type MlDsaKeyPair, sizes as mldsaSizes } from "./mldsa.js";
import { onPath, runtimeCrypto } from "./primitives.js";
import { type Prepared, withPrivateJwk } from "./private-key.js";
import { encodeBase64url } from "./seed.js";
import { bytes, jsonText, knownOptions, run, runWithSecretText, text, wipe } from "./util.js";
import {
  jwkFromKeyPair,
  jwkFromPublicKey,
  jwkGenerate,
  jwkPrivatePrepare,
  jwkSet,
  jwkThumbprint,
  jwkToKeyPair,
  jwkToPublic,
  jwkToPublicKey,
  keyPairMismatch,
} from "./wasm/latticegate.js";

/** A JWS algorithm this package signs and verifies with (RFC 9964). */
export type JwsAlgorithm = MlDsaAlgorithm;

/** A public `AKP` JWK (RFC 9964, Section 3). */
export interface PublicJwk {
  readonly kty: "AKP";
  readonly alg: JwsAlgorithm;
  /** Key ID. Defaults to the RFC 9964 thumbprint. */
  readonly kid?: string;
  /** The public key, base64url. */
  readonly pub: string;
  readonly use?: "sig";
  readonly key_ops?: readonly string[];
}

/** A private `AKP` JWK. `priv` is the base64url 32-byte seed: keep it secret. */
export interface PrivateJwk extends PublicJwk {
  readonly priv: string;
}

/** A JWK Set document (RFC 7517, Section 5), as served at a `jwks_uri`. */
export interface JwkSet {
  readonly keys: readonly PublicJwk[];
}

/** {@link toKeyPair}'s result: a raw key pair and its key ID. */
export interface KeyPairWithId extends MlDsaKeyPair {
  readonly kid: string;
}

/** {@link toPublicKey}'s result. */
export interface PublicKeyWithId {
  readonly algorithm: JwsAlgorithm;
  readonly publicKey: Uint8Array;
  readonly kid: string;
}

/** Options for {@link fromKeyPair} and {@link fromPublicKey}. */
export interface KeyIdOptions {
  /** Key ID. Default: the RFC 9964 thumbprint. */
  readonly kid?: string;
}

function parse<T>(json: string): T {
  return JSON.parse(json) as T;
}

/** The `kid` option, checked: a non-empty string or absent. */
function keyIdOption(options: KeyIdOptions | undefined): string | undefined {
  knownOptions(options, ["kid"], "options");
  return options?.kid === undefined ? undefined : text(options.kid, "options.kid");
}

/**
 * Generates a new ML-DSA key and returns its private JWK. The `kid` is the
 * key's RFC 9964 thumbprint.
 *
 * @example
 * ```ts
 * const privateKey = await jwk.generate(); // ML-DSA-65
 * // Store JSON.stringify(privateKey) in your secret manager.
 * ```
 */
export async function generate(algorithm: JwsAlgorithm = "ML-DSA-65"): Promise<PrivateJwk> {
  const name = text(algorithm, "algorithm");
  return onPath<PrivateJwk>(
    name,
    name.startsWith("ML-DSA-")
      ? async (api) => {
          // The runtime makes the key; the core writes its public JWK (kid: the thumbprint).
          const pair = await runtimeCrypto.mldsaGenerate(api, name);
          try {
            const { alg, kid, kty, pub } = await run(() =>
              parse<PublicJwk & { kid: string }>(jwkFromPublicKey(name, pair.publicKey, undefined)),
            );
            return { alg, kid, kty, priv: encodeBase64url(pair.privateKey), pub };
          } finally {
            pair.privateKey.fill(0);
          }
        }
      : undefined,
    () => run(() => parse<PrivateJwk>(jwkGenerate(name))),
  );
}

/**
 * The public JWK of a private JWK (object or JSON text). Checks that the
 * JWK's `pub` belongs to its seed (RFC 9964, Section 7.4).
 */
export async function toPublic(privateJwk: PrivateJwk | string): Promise<PublicJwk> {
  const jwkJson = jsonText(privateJwk, "privateJwk");
  return withPrivateJwk<DetachedKey, PublicJwk>(
    jwkJson,
    prepareDetached,
    async (prepared) => parse<PublicJwk>(prepared.publicJwk),
    () => runWithSecretText(jwkJson, (utf8) => parse<PublicJwk>(jwkToPublic(utf8))),
  );
}

/** The RFC 7638 thumbprint of a public or private JWK (RFC 9964, Section 6). */
export async function thumbprint(key: PublicJwk | PrivateJwk | string): Promise<string> {
  const jwkJson = jsonText(key, "jwk");
  return withPrivateJwk<DetachedKey, string>(
    jwkJson,
    prepareDetached,
    async (prepared) => prepared.thumbprint,
    () => runWithSecretText(jwkJson, (utf8) => jwkThumbprint(utf8)),
  );
}

/** What the core's check of a private JWK without its seed returns. */
interface DetachedKey extends Prepared {
  readonly kid: string;
  readonly publicJwk: string;
  readonly thumbprint: string;
}

/** The core's check of a private JWK whose `priv` value was replaced (decision record 0014). */
const prepareDetached = (redacted: Uint8Array): Promise<DetachedKey> =>
  run(() => jwkPrivatePrepare(redacted) as DetachedKey);

/** The private JWK of a raw ML-DSA key pair (for example from `mldsa.generateKeyPair`). */
export async function fromKeyPair(
  keyPair: { readonly algorithm: JwsAlgorithm; readonly privateKey: Uint8Array; readonly publicKey?: Uint8Array },
  options?: KeyIdOptions,
): Promise<PrivateJwk> {
  if (typeof keyPair !== "object" || keyPair === null) {
    invalidArgument("keyPair must be { algorithm, privateKey, publicKey? }");
  }
  const own: Uint8Array[] = [];
  try {
    const name = text(keyPair.algorithm, "keyPair.algorithm");
    // Copies made now: the seed the public key is derived from is the seed the JWK holds.
    const seed = bytes(keyPair.privateKey, "keyPair.privateKey", own);
    const publicKey = keyPair.publicKey === undefined ? undefined : bytes(keyPair.publicKey, "keyPair.publicKey", own);
    const kid = keyIdOption(options);
    // On the runtime path the runtime derives the public key and the core writes the JWK from it,
    // in the core's order of checks; the seed does not enter WebAssembly memory.
    return await onPath<PrivateJwk>(
      name,
      name.startsWith("ML-DSA-") && Object.hasOwn(mldsaSizes, name) && seed.length === 32
        ? async (api) => {
            const derived = await runtimeCrypto.mldsaPublicKey(api, name, seed);
            if (
              publicKey !== undefined &&
              !(publicKey.length === derived.length && derived.every((b, i) => b === publicKey[i]))
            ) {
              throw fromWasm(keyPairMismatch());
            }
            const {
              alg,
              kid: keyId,
              kty,
              pub,
            } = await run(() => parse<PublicJwk & { kid: string }>(jwkFromPublicKey(name, derived, kid)));
            return { alg, kid: keyId, kty, priv: encodeBase64url(seed), pub };
          }
        : undefined,
      () => run(() => parse<PrivateJwk>(jwkFromKeyPair(name, seed, publicKey, kid))),
    );
  } finally {
    wipe(own);
  }
}

/** The public JWK of a raw ML-DSA public key. */
export async function fromPublicKey(
  algorithm: JwsAlgorithm,
  publicKey: Uint8Array,
  options?: KeyIdOptions,
): Promise<PublicJwk> {
  const own: Uint8Array[] = [];
  try {
    const name = text(algorithm, "algorithm");
    const key = bytes(publicKey, "publicKey", own);
    const kid = keyIdOption(options);
    return await run(() => parse<PublicJwk>(jwkFromPublicKey(name, key, kid)));
  } finally {
    wipe(own);
  }
}

/** Takes a private JWK apart: algorithm, public key, 32-byte seed and key ID. */
export async function toKeyPair(privateJwk: PrivateJwk | string): Promise<KeyPairWithId> {
  const jwkJson = jsonText(privateJwk, "privateJwk");
  return withPrivateJwk<DetachedKey, KeyPairWithId>(
    jwkJson,
    prepareDetached,
    async (prepared, seed) => ({
      algorithm: prepared.algorithm as JwsAlgorithm,
      publicKey: prepared.publicKey,
      privateKey: seed.slice(),
      kid: prepared.kid,
    }),
    () => runWithSecretText(jwkJson, (utf8) => jwkToKeyPair(utf8) as KeyPairWithId),
  );
}

/** Takes a public JWK apart: algorithm, public key and key ID. */
export async function toPublicKey(publicJwk: PublicJwk | string): Promise<PublicKeyWithId> {
  const jwkJson = jsonText(publicJwk, "publicJwk");
  return runWithSecretText(jwkJson, (utf8) => jwkToPublicKey(utf8) as PublicKeyWithId);
}

/**
 * A JWK Set for your `jwks_uri` (serve it as `application/json`). Every key
 * is validated; a private JWK is refused, so a secret cannot be published
 * by mistake.
 */
export async function keySet(publicJwks: readonly (PublicJwk | string)[]): Promise<JwkSet> {
  if (!Array.isArray(publicJwks)) {
    invalidArgument("keySet takes an array of public JWKs");
  }
  const jwkJson = `[${publicJwks.map((key, index) => jsonText(key, `publicJwks[${index}]`)).join(",")}]`;
  return runWithSecretText(jwkJson, (utf8) => parse<JwkSet>(jwkSet(utf8)));
}
