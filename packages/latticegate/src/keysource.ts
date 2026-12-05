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
