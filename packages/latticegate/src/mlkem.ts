/**
 * ML-KEM key encapsulation (FIPS 203): one side publishes a public key, the
 * other encapsulates to it and sends the ciphertext, and both end up with
 * the same 32-byte shared secret.
 *
 * The private key is the 64-byte seed (d‖z), WebCrypto's `raw-seed`
 * format. Use the shared secret as input to a key-derivation function
 * (for example HKDF) and an AEAD cipher; do not use it as a password.
 *
 * Each call runs in the JavaScript runtime's own ML-KEM where it has the
 * parameter set and passed latticegate's known-answer self-test, and in
 * latticegate's WebAssembly build otherwise, with the same results and the
 * same errors; `info().primitives` says which (decision record 0014).
 *
 * Byte arguments are read when a function is called. It works on copies of
 * its own, which it zeroes when its promise settles: an array you change or
 * wipe after the call changes nothing.
 *
 * @module
 */

import { onPath, runtimeCrypto } from "./primitives.js";
import { bytes, run, text, wipe } from "./util.js";
import {
  mlkemCheckPublicKey,
  mlkemDecapsulate,
  mlkemEncapsulate,
  mlkemGenerate,
  mlkemPublicKey,
} from "./wasm/latticegate.js";

/** The ML-KEM parameter sets, by their FIPS 203 names. */
export type MlKemAlgorithm = "ML-KEM-512" | "ML-KEM-768" | "ML-KEM-1024";

/** Every ML-KEM parameter set this package supports. */
export const algorithms: readonly MlKemAlgorithm[] = Object.freeze(["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]);

/**
 * The parameter set {@link generateKeyPair} uses when you do not name one:
 * ML-KEM-768, which NIST recommends as the default (FIPS 203, Section 8).
 * Use ML-KEM-1024 for CNSA 2.0.
 */
export const defaultAlgorithm: MlKemAlgorithm = "ML-KEM-768";

/** Sizes in bytes (FIPS 203, Table 3). */
export const sizes: Readonly<
  Record<
    MlKemAlgorithm,
    {
      readonly publicKey: number;
      readonly privateKey: number;
      readonly ciphertext: number;
      readonly sharedSecret: number;
    }
  >
> = Object.freeze({
  "ML-KEM-512": Object.freeze({ publicKey: 800, privateKey: 64, ciphertext: 768, sharedSecret: 32 }),
  "ML-KEM-768": Object.freeze({ publicKey: 1184, privateKey: 64, ciphertext: 1088, sharedSecret: 32 }),
  "ML-KEM-1024": Object.freeze({ publicKey: 1568, privateKey: 64, ciphertext: 1568, sharedSecret: 32 }),
});

/** An ML-KEM key pair. `privateKey` is the 64-byte seed: keep it secret. */
export interface MlKemKeyPair {
  readonly algorithm: MlKemAlgorithm;
  /** The encapsulation key (FIPS 203 `ek`), to publish. */
  readonly publicKey: Uint8Array;
  /** The 64-byte seed d‖z. */
  readonly privateKey: Uint8Array;
}

/** What {@link encapsulate} returns. */
export interface Encapsulation {
  /** Send this to the holder of the private key. */
  readonly ciphertext: Uint8Array;
  /** 32 bytes. Keep it secret; derive keys from it. */
  readonly sharedSecret: Uint8Array;
}

/**
 * Whether the runtime path takes this input: a parameter set by its exact
 * name and a value of the length FIPS 203 prescribes. Anything else goes to
 * the core, which refuses it with its own error.
 */
function sized(name: string, field: "publicKey" | "privateKey" | "ciphertext", value: Uint8Array): boolean {
  return Object.hasOwn(sizes, name) && sizes[name as MlKemAlgorithm][field] === value.length;
}

/**
 * Generates a key pair with the runtime's cryptographically secure random
 * source. NIST advises an ephemeral key pair per key establishment where
 * the protocol allows it.
 */
export async function generateKeyPair(algorithm: MlKemAlgorithm = defaultAlgorithm): Promise<MlKemKeyPair> {
  const name = text(algorithm, "algorithm");
  return onPath(
    name,
    Object.hasOwn(sizes, name) ? (api) => runtimeCrypto.mlkemGenerate(api, name) as Promise<MlKemKeyPair> : undefined,
    () => run(() => mlkemGenerate(name) as MlKemKeyPair),
  );
}

/** Derives the public (encapsulation) key from a 64-byte seed. */
export async function getPublicKey(algorithm: MlKemAlgorithm, privateKey: Uint8Array): Promise<Uint8Array> {
  const own: Uint8Array[] = [];
  try {
    const name = text(algorithm, "algorithm");
    const seed = bytes(privateKey, "privateKey", own);
    return await onPath(
      name,
      sized(name, "privateKey", seed) ? (api) => runtimeCrypto.mlkemPublicKey(api, name, seed) : undefined,
      () => run(() => mlkemPublicKey(name, seed)),
    );
  } finally {
    wipe(own);
  }
}

/**
 * Encapsulates to a public key, after checking it (FIPS 203, Section 7.2).
 * Rejects with `ERR_INVALID_PUBLIC_KEY` if the key fails that check.
 */
export async function encapsulate(algorithm: MlKemAlgorithm, publicKey: Uint8Array): Promise<Encapsulation> {
  const own: Uint8Array[] = [];
  try {
    const name = text(algorithm, "algorithm");
    const key = bytes(publicKey, "publicKey", own);
    return await onPath(
      name,
      sized(name, "publicKey", key) ? (api) => runtimeCrypto.mlkemEncapsulate(api, name, key) : undefined,
      () => run(() => mlkemEncapsulate(name, key) as Encapsulation),
      // The core checks the key (FIPS 203, Section 7.2) before the runtime sees it, so that its refusal is the
      // core's. Both read the copy made at the call: the key that is checked is the key that is used.
      { check: () => run(() => mlkemCheckPublicKey(name, key)) },
    );
  } finally {
    wipe(own);
  }
}

/**
 * Recovers the shared secret from a ciphertext. A ciphertext that was
 * modified in transit does not cause an error: it yields an unrelated
 * secret (implicit rejection, FIPS 203), so authenticate what you derive
 * from it.
 */
export async function decapsulate(
  algorithm: MlKemAlgorithm,
  privateKey: Uint8Array,
  ciphertext: Uint8Array,
): Promise<Uint8Array> {
  const own: Uint8Array[] = [];
  try {
    const name = text(algorithm, "algorithm");
    const seed = bytes(privateKey, "privateKey", own);
    const ct = bytes(ciphertext, "ciphertext", own);
    return await onPath(
      name,
      sized(name, "privateKey", seed) && sized(name, "ciphertext", ct)
        ? (api) => runtimeCrypto.mlkemDecapsulate(api, name, seed, ct)
        : undefined,
      () => run(() => mlkemDecapsulate(name, seed, ct)),
    );
  } finally {
    wipe(own);
  }
}
