/**
 * The protocol between `jwt.verify` and key sources that fetch their keys
 * (`latticegate/jwks`). Kept in its own small module so that the root
 * export knows how to use a remote key set without carrying the code that
 * fetches one. Not exported by the package.
 *
 * @module
 */

import type { JwkSet } from "./jwk.js";

/** One fetched JWK Set: the validated set and the JSON text the verifier takes. */
export interface KeySnapshot {
  readonly set: JwkSet;
  readonly text: string;
}

/** What `jwt.verify` calls on a key source. */
export interface KeySourceProtocol {
  /** The keys to verify with now. Rejects with `ERR_JWKS_UNAVAILABLE` or `ERR_JWKS_INVALID`. */
  current(): Promise<KeySnapshot>;
  /**
   * A token named a key that `seen` does not have. Resolves to a newer
   * snapshot if one is (or becomes) available within the rate limits, or
   * to `seen` itself.
   */
  refresh(seen: KeySnapshot): Promise<KeySnapshot>;
  /** Whole seconds until the next fetch attempt is allowed, at least 1: the `Retry-After` of a 503. */
  retryAfter(): number;
}

/** A JWK Set fetched from the issuer's `jwks_uri`; see `latticegate/jwks`. */
export interface RemoteJwkSet {
  /** The URL the keys are fetched from. */
  readonly url: string;
  /** The least seconds between fetches that an unknown `kid` or a failed fetch causes. */
  readonly cooldown: number;
  /** The keys a token would be verified with now, fetching them if the cache is empty or stale. */
  current(): Promise<JwkSet>;
}

const sources = new WeakMap<object, KeySourceProtocol>();

/** Registers `source` as the protocol behind `handle`. */
export function registerKeySource(handle: RemoteJwkSet, source: KeySourceProtocol): void {
  sources.set(handle, source);
}

/** The protocol behind `value` if it is a key source this package created. */
export function keySourceOf(value: unknown): KeySourceProtocol | undefined {
  return typeof value === "object" && value !== null ? sources.get(value) : undefined;
}

/**
 * Key sets that hold a provider's classical (RS256, ES256, EdDSA) keys, which
 * `latticegate/exchange` uses to verify the provider's tokens once at the
 * edge. They are never registered in `sources`, so `jwt.verify` cannot use
 * them; `jwt.verify` and `latticegate/auth` also refuse them by name.
 */
const classicalSources = new WeakSet<object>();

/** Marks `handle` as a classical key set. */
export function markClassical(handle: object): void {
  classicalSources.add(handle);
}

/** Whether `value` is a classical key set of `latticegate/exchange`. */
export function isClassicalKeySource(value: unknown): boolean {
  return typeof value === "object" && value !== null && classicalSources.has(value);
}

/**
 * The claim every token of a test issuer (`latticegate/testing`) carries.
 * Verifiers refuse a token that has it, unless their keys are the key set
 * of the test issuer's `authenticatorOptions()`: a test issuer wired into
 * something that verifies real requests fails loudly, even if its key was
 * also trusted there.
 */
export const TEST_TOKEN_CLAIM = "latticegate_test_token";

/** Issuers made by `latticegate/testing`: the only issuers that may put the test marker in a token. */
const testIssuers = new WeakSet<object>();

/** Lets `issuer` (one `latticegate/testing` made) sign tokens that carry {@link TEST_TOKEN_CLAIM}. */
export function markTestIssuer(issuer: object): void {
  testIssuers.add(issuer);
}

/** Whether `issuer` may sign a token carrying {@link TEST_TOKEN_CLAIM}. */
export function signsTestTokens(issuer: object): boolean {
  return testIssuers.has(issuer);
}

/** Key sets made by `latticegate/testing` for its `authenticatorOptions()`: the only verifiers that accept test tokens. */
const testSources = new WeakSet<object>();

/** Marks `handle` as the key set of a test issuer. */
export function markTestKeys(handle: object): void {
  testSources.add(handle);
}

/** Whether `value` is the key set of a test issuer (and so accepts its test tokens). */
export function acceptsTestTokens(value: unknown): boolean {
  return typeof value === "object" && value !== null && testSources.has(value);
}

/** What `jwt.verify` and `latticegate/auth` say when they are given a classical key set. */
export const CLASSICAL_KEYS_REFUSED =
  "is the classical (RS256, ES256 or EdDSA) key set of an identity provider, which latticegate/exchange uses to " +
  "verify the provider's tokens once, at the edge. Post-quantum verifiers never accept classical keys: verify the " +
  "ML-DSA token the exchange minted, with the exchange's JWK Set (its jwksResponse() or jwks())";
