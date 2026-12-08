/**
 * Remote JWK Sets: the issuer's public keys, fetched from its `jwks_uri`,
 * cached, and refreshed when the issuer rotates its key.
 *
 * ```ts
 * import { createRemoteJwkSet } from "latticegate/jwks";
 * import { jwt } from "latticegate";
 *
 * const keys = createRemoteJwkSet("https://id.example.com/.well-known/jwks.json");
 * const { claims } = await jwt.verify(token, keys, { algorithms: ["ML-DSA-65"], issuer, audience });
 * ```
 *
 * Every rule below exists because a verifier that fetches keys can be
 * turned against its issuer, or tricked into trusting someone else's keys:
 *
 * - **https only.** `http:` is accepted for exactly `localhost`,
 *   `127.0.0.0/8` and `[::1]`, and otherwise only with
 *   `dangerouslyAllowHttp: true`. No credentials in the URL. No redirects
 *   unless `allowRedirects: true`, and then at most 5, each checked, and
 *   only on the configured origin (never from https to http, never to
 *   another host or port).
 * - **One fetch at a time.** Concurrent callers share the fetch in flight.
 * - **Cache.** A fetched set is used for `maxAge` seconds (default 300),
 *   never longer: there is no stale fallback. In the last part of that
 *   lifetime (from `maxAge - min(2 × cooldown, maxAge / 2)`, 240 s by
 *   default), one request refreshes the set and waits for it (at most
 *   `timeout`), while the others keep using the set, so a short outage of the
 *   issuer is retried before the cached set expires.
 * - **Rotation.** A token whose key is not in the set makes the set be
 *   fetched again, at most once per `cooldown` (default 30 s); fetches
 *   that fail count toward the cool-down too. Tokens with made-up key IDs
 *   (which anyone can send) therefore cause at most one fetch per
 *   cool-down, and an issuer that is down is not hammered.
 * - **Fail closed.** A fetch that fails, times out (`timeout`, default
 *   5 s, through an `AbortSignal`), answers anything but 200, sends more than
 *   128 KiB (counted while reading, after any decompression the runtime's
 *   `fetch` does) or more than 32 keys, is not a JSON object with a `keys`
 *   array, contains private or symmetric key material, or two keys with one
 *   `kid`, makes verification reject with `ERR_JWKS_UNAVAILABLE` or
 *   `ERR_JWKS_INVALID` (HTTP 503) when no current set is cached, never with
 *   stale keys and never with a token error. A refetch that fails or is
 *   refused never replaces a cached set that is still current; it is
 *   reported to `onError`. Keys of other algorithms (RSA, EC, ...) are
 *   skipped; a set without any usable ML-DSA key is refused.
 * - **No background work.** Nothing runs between requests: no timers, no
 *   intervals, nothing that keeps Node.js alive or outlives a Cloudflare
 *   Workers request.
 *
 * @module
 */

import "#platform";
import type { LatticegateError } from "./errors.js";
import { privateMember } from "./http.js";
import type { JwkSet, PublicJwk } from "./jwk.js";
import { keySet } from "./jwk.js";
import { createKeyCache, describe, invalid, type KeyCacheOptions, MAX_JWKS_KEYS } from "./keycache.js";
import { type KeySnapshot, type RemoteJwkSet, registerKeySource } from "./keysource.js";
import { algorithms as mldsaAlgorithms } from "./mldsa.js";
import { fetchTelemetry, type TelemetryOptions } from "./telemetry.js";

export { checkUrl, displayUrl, MAX_JWKS_BYTES, MAX_JWKS_KEYS } from "./keycache.js";
export type { RemoteJwkSet } from "./keysource.js";
export type {
  TelemetryAttributes,
  TelemetryCounter,
  TelemetryHistogram,
  TelemetryInstrumentOptions,
  TelemetryMeter,
  TelemetryOptions,
  TelemetrySpan,
  TelemetryTracer,
} from "./telemetry.js";

/** Options for {@link createRemoteJwkSet}. Every duration is in seconds. */
export interface RemoteJwkSetOptions {
  /**
   * How long a fetched set is used before it is fetched again. Default 300,
   * at most 86400. Longer means a key the issuer withdrew is accepted longer.
   */
  readonly maxAge?: number;
  /**
   * The least time between fetches caused by an unknown `kid` or following a
   * failed fetch. Default 30; at least 1, at most 300 and at most `maxAge`.
   */
  readonly cooldown?: number;
  /** How long one fetch (connection, headers, redirects and body) may take. Default 5, at most `cooldown`. */
  readonly timeout?: number;
  /**
   * Follow up to 5 HTTP redirects, on the same origin only (scheme, host and
   * port of the configured URL). Default `false`: a redirect is a failed
   * fetch. Weakens the defaults: whoever controls a path on that origin can
   * then point you at other keys.
   */
  readonly allowRedirects?: boolean;
  /**
   * Accept an `http:` URL for a host that is not a loopback address. Anyone
   * on the network path could then replace the keys and sign tokens you
   * accept. Only for a network you trust completely (a service mesh with its
   * own encryption, for example).
   */
  readonly dangerouslyAllowHttp?: boolean;
  /** The `fetch` to use. Default: `globalThis.fetch`, looked up at each fetch. For tests and custom agents. */
  readonly fetch?: (input: string, init: RequestInit) => Promise<Response>;
  /** The clock, in milliseconds since 1970 like `Date.now`. For tests. */
  readonly now?: () => number;
  /**
   * Called when a refetch fails, or fetches a set that is refused, while the
   * cached set is still in use, so that no verification reports it. (Failures
   * that make a verification fail reach that verification's caller instead.)
   * Exceptions it throws are ignored.
   */
  readonly onError?: (error: LatticegateError) => void;
  /**
   * OpenTelemetry instruments, from `@opentelemetry/api` (which this package
   * does not depend on): `{ meter, tracer }`, either or both. Counts every
   * fetch of the set (`latticegate.jwks.fetches`, by outcome: `fetched`,
   * `failed` or `refused`, and by cause: `load`, `refresh` or `unknown_kid`)
   * and records a span `latticegate.jwks.fetch` for each. Never the URL or
   * an error message: https://latticegate.dev/docs/reference/telemetry.
   * Whatever the meter, tracer or an exporter throws is ignored.
   */
  readonly telemetry?: TelemetryOptions;
}

/**
 * A key source for `jwt.verify` (and `latticegate/auth`) that fetches the
 * issuer's JWK Set from `url`, caches it, and fetches it again when a token
 * names a key it does not have. See the module documentation for the rules.
 *
 * Creating it fetches nothing; the first verification does. Throws
 * `ERR_CONFIGURATION` at once for a URL or an option that is not allowed.
 */
export function createRemoteJwkSet(url: string | URL, options?: RemoteJwkSetOptions): RemoteJwkSet {
  const observe = fetchTelemetry(options?.telemetry, "options.telemetry");
  const cache = createKeyCache<KeySnapshot>(url, options as KeyCacheOptions | undefined, validateSet, observe);
  const handle: RemoteJwkSet = Object.freeze({
    url: cache.href,
    cooldown: cache.cooldown,
    current: async (): Promise<JwkSet> => (await cache.current()).set,
  });
  registerKeySource(handle, cache);
  return handle;
}

async function validateSet(text: string, href: string): Promise<KeySnapshot> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw invalid(href, "is not JSON (UTF-8)");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw invalid(href, "is not a JSON object");
  }
  const entries = (parsed as { keys?: unknown }).keys;
  if (!Array.isArray(entries)) throw invalid(href, 'has no "keys" array');
  if (entries.length > MAX_JWKS_KEYS) {
    throw invalid(href, `has ${entries.length} keys, more than the ${MAX_JWKS_KEYS} accepted`);
  }
  const usable: { readonly index: number; readonly key: PublicJwk }[] = [];
  const skipped: string[] = [];
  for (const [index, entry] of entries.entries()) {
    if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
      skipped.push(`keys[${index}] (not a JSON object)`);
      continue;
    }
    const secret = privateMember(entry);
    if (secret !== undefined) {
      throw invalid(
        href,
        `contains private or symmetric key material (keys[${index}], ${secret}). The issuer is publishing a secret: ` +
          "treat that key as compromised and have it replaced. The whole set is refused",
      );
    }
    const key = entry as { kty?: unknown; alg?: unknown; use?: unknown; key_ops?: unknown };
    const signing =
      (key.use === undefined || key.use === "sig") &&
      (key.key_ops === undefined || (Array.isArray(key.key_ops) && key.key_ops.includes("verify")));
    if (key.kty === "AKP" && mldsaAlgorithms.includes(key.alg as never) && signing) {
      usable.push({ index, key: entry as PublicJwk });
    } else {
      skipped.push(`${typeof key.kty === "string" ? key.kty : "?"}/${typeof key.alg === "string" ? key.alg : "?"}`);
    }
  }
  // Keys this package cannot use are skipped, not fatal (RFC 7517, Section 5),
  // as latticegate-jose's JwkSet does; a set left without one is refused.
  const keys: PublicJwk[] = [];
  for (const { index, key } of usable) {
    try {
      const [validated] = (await keySet([key])).keys;
      if (validated !== undefined) keys.push(Object.freeze({ ...validated }));
    } catch (error) {
      skipped.push(`keys[${index}] (an ML-DSA key that does not import: ${describe(error)})`);
    }
  }
  const kids = new Set<string>();
  for (const key of keys) {
    if (key.kid === undefined) continue;
    if (kids.has(key.kid)) {
      throw invalid(
        href,
        `has two keys with the kid ${JSON.stringify(key.kid.slice(0, 64))}; a key ID must name one key`,
      );
    }
    kids.add(key.kid);
  }
  if (keys.length === 0) {
    throw invalid(
      href,
      `has no usable ML-DSA signing key (${entries.length === 0 ? "it is empty" : `only ${skipped.join(", ")}`}); ` +
        "latticegate verifies post-quantum tokens only, so the issuer must publish its ML-DSA public key here",
    );
  }
  const set: JwkSet = Object.freeze({ keys: Object.freeze(keys) });
  return Object.freeze({ set, text: JSON.stringify(set) });
}
