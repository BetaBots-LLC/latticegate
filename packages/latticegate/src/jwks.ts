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
import { configurationError, LatticegateError } from "./errors.js";
import { privateMember } from "./http.js";
import type { JwkSet, PublicJwk } from "./jwk.js";
import { keySet } from "./jwk.js";
import { type KeySnapshot, type RemoteJwkSet, registerKeySource } from "./keysource.js";
import { algorithms as mldsaAlgorithms } from "./mldsa.js";
import { knownOptions } from "./util.js";

export type { RemoteJwkSet } from "./keysource.js";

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
}

const OPTIONS = [
  "maxAge",
  "cooldown",
  "timeout",
  "allowRedirects",
  "dangerouslyAllowHttp",
  "fetch",
  "now",
  "onError",
] as const;
const HINTS: Readonly<Record<string, string>> = {
  cacheMaxAge: "did you mean maxAge (seconds)?",
  cooldownDuration: "did you mean cooldown (seconds)?",
  timeoutDuration: "did you mean timeout (seconds)?",
  allowHttp: "http is refused except for loopback hosts; if you must, the option is dangerouslyAllowHttp: true",
  insecure: "http is refused except for loopback hosts; if you must, the option is dangerouslyAllowHttp: true",
  headers: "custom request headers are not supported; pass your own fetch if the issuer needs them",
  agent: "pass your own fetch (the fetch option) to use a custom agent or proxy",
  staleIfError: "a stale JWK Set is never used past maxAge; raise maxAge if the issuer is often unreachable",
};

/** The largest JWK Set accepted, in bytes: 32 ML-DSA-87 keys (about 3.6 KB each) with room to spare. */
export const MAX_JWKS_BYTES = 131_072;
/** The most keys a JWK Set may hold (of any algorithm). */
export const MAX_JWKS_KEYS = 32;

/**
 * A key source for `jwt.verify` (and `latticegate/auth`) that fetches the
 * issuer's JWK Set from `url`, caches it, and fetches it again when a token
 * names a key it does not have. See the module documentation for the rules.
 *
 * Creating it fetches nothing; the first verification does. Throws
 * `ERR_CONFIGURATION` at once for a URL or an option that is not allowed.
 */
export function createRemoteJwkSet(url: string | URL, options?: RemoteJwkSetOptions): RemoteJwkSet {
  knownOptions(options, OPTIONS, "options", "ERR_CONFIGURATION", HINTS);
  for (const flag of ["allowRedirects", "dangerouslyAllowHttp"] as const) {
    if (options?.[flag] !== undefined && typeof options[flag] !== "boolean") {
      configurationError(`options.${flag} must be true or false`);
    }
  }
  const allowHttp = options?.dangerouslyAllowHttp === true;
  const allowRedirects = options?.allowRedirects === true;
  const target = checkUrl(url, allowHttp, "the JWK Set URL");
  const maxAge = seconds(options?.maxAge, 300, 1, 86_400, "maxAge");
  // At least one second, or tokens with made-up key IDs could make it fetch
  // many times a second; at most five minutes, or a rotation or a recovered
  // issuer would go unnoticed for that long.
  const cooldown = seconds(
    options?.cooldown,
    30,
    1,
    Math.min(maxAge, 300),
    "cooldown",
    maxAge < 300 ? "maxAge" : undefined,
  );
  // At most the cool-down, so that one fetch is over before the next may start.
  const timeout = seconds(options?.timeout, 5, 0, cooldown, "timeout", "cooldown");
  if (options?.fetch !== undefined && typeof options.fetch !== "function") {
    configurationError("options.fetch must be a function with the signature of fetch");
  }
  if (options?.now !== undefined && typeof options.now !== "function") {
    configurationError("options.now must be a function that returns milliseconds since 1970, like Date.now");
  }
  const onError = options?.onError;
  if (onError !== undefined && typeof onError !== "function") configurationError("options.onError must be a function");
  const maxAgeMs = maxAge * 1000;
  const cooldownMs = cooldown * 1000;
  const timeoutMs = timeout * 1000;
  // Refresh early during the last part of the lifetime: at most two tries
  // (one per cool-down) before the set expires, never in its first half.
  const refreshAfterMs = maxAgeMs - Math.min(2 * cooldownMs, maxAgeMs / 2);
  const clock = options?.now ?? (() => Date.now()); // looked up at each call, so a mocked Date.now is seen
  const now = (): number => {
    const t = clock();
    if (typeof t !== "number" || !Number.isFinite(t)) {
      throw new LatticegateError(
        "ERR_INTERNAL",
        "options.now returned something other than a finite number",
        "internal",
      );
    }
    return t;
  };
  const href = target.href;
  const shown = displayUrl(target);

  let cached: { readonly snapshot: KeySnapshot; readonly fetchedAt: number } | undefined;
  let inflight: Promise<KeySnapshot> | undefined;
  /** No fetch for an unknown kid, and no retry after a failure, before this time. */
  let blockedUntil = Number.NEGATIVE_INFINITY;
  let lastFailure: LatticegateError | undefined;

  const start = (unknownKid: boolean): Promise<KeySnapshot> => {
    const startedAt = now();
    if (unknownKid) blockedUntil = startedAt + cooldownMs;
    const attempt = download(target, shown, { allowHttp, allowRedirects, timeoutMs, fetchImpl: options?.fetch }).then(
      (snapshot) => {
        cached = { snapshot, fetchedAt: startedAt };
        lastFailure = undefined;
        return snapshot;
      },
      (error: unknown) => {
        // A failed or refused fetch never replaces the cached set: it is still
        // used until it expires, and the failure counts toward the cool-down.
        blockedUntil = Math.max(blockedUntil, startedAt + cooldownMs);
        lastFailure = asJwksError(error, shown);
        if (onError !== undefined && cached !== undefined && now() - cached.fetchedAt < maxAgeMs) {
          try {
            const result = onError(lastFailure) as unknown;
            if (result instanceof Promise) result.catch(() => undefined);
          } catch {
            // A logging hook must not change what verification sees.
          }
        }
        throw lastFailure;
      },
    );
    inflight = attempt;
    const settle = () => {
      if (inflight === attempt) inflight = undefined;
    };
    attempt.then(settle, settle);
    return attempt;
  };

  const current = (): Promise<KeySnapshot> => {
    const t = now();
    if (cached !== undefined && t - cached.fetchedAt < maxAgeMs) {
      if (inflight === undefined && t - cached.fetchedAt >= refreshAfterMs && t >= blockedUntil) {
        // This one request waits for the early refresh (at most `timeout`); the
        // others keep using the set. If the refresh fails, the set is used only
        // if it is still current now, after the wait: never past maxAge.
        return start(false).catch((error: unknown) => {
          if (cached !== undefined && now() - cached.fetchedAt < maxAgeMs) return cached.snapshot;
          throw error;
        });
      }
      return Promise.resolve(cached.snapshot);
    }
    if (inflight !== undefined) return inflight;
    if (lastFailure !== undefined && t < blockedUntil) {
      const wait = Math.ceil((blockedUntil - t) / 1000);
      return Promise.reject(
        new LatticegateError(
          "ERR_JWKS_UNAVAILABLE",
          `${lastFailure.message} (not retried for another ${wait} s)`,
          "unavailable",
          { cause: lastFailure },
        ),
      );
    }
    return start(false);
  };

  const refresh = (seen: KeySnapshot): Promise<KeySnapshot> => {
    if (cached !== undefined && cached.snapshot !== seen) return Promise.resolve(cached.snapshot);
    if (inflight !== undefined) return inflight;
    if (now() < blockedUntil) return Promise.resolve(seen);
    return start(true);
  };

  const retryAfter = (): number =>
    blockedUntil === Number.NEGATIVE_INFINITY
      ? Math.ceil(cooldown)
      : Math.max(1, Math.ceil((blockedUntil - now()) / 1000));

  const handle: RemoteJwkSet = Object.freeze({
    url: href,
    cooldown,
    current: async (): Promise<JwkSet> => (await current()).set,
  });
  registerKeySource(handle, { current, refresh, retryAfter });
  return handle;
}

/**
 * A URL as error messages show it: scheme, host, port and path. A query
 * string (which may carry an API key) and user information never appear.
 */
export function displayUrl(url: URL): string {
  return `${url.protocol}//${url.host}${url.pathname}${url.search === "" ? "" : "?…"}`;
}

/** Checks a JWK Set URL; returns it without a fragment. */
export function checkUrl(input: unknown, allowHttp: boolean, what: string): URL {
  if (typeof input !== "string" && !(input instanceof URL)) {
    configurationError(
      `${what} must be a string such as "https://id.example.com/.well-known/jwks.json", got ${typeof input}`,
    );
  }
  let url: URL;
  try {
    url = new URL(String(input));
  } catch {
    return configurationError(
      `${what} ${JSON.stringify(String(input).split(/[?#@]/)[0]?.slice(0, 80))} is not an absolute URL; write it in full, such as "https://id.example.com/.well-known/jwks.json"`,
    );
  }
  if (url.username !== "" || url.password !== "") {
    configurationError(`${what} must not contain a user name or password; the JWK Set is public`);
  }
  if (url.protocol === "http:" && !allowHttp && !isLoopback(url.hostname)) {
    configurationError(
      `${what} ${displayUrl(url)} uses http: anyone on the network path could replace the issuer's keys and sign tokens ` +
        "you would accept. Use https. (http is accepted for localhost, 127.0.0.1 and [::1]; for a network you trust " +
        "completely, there is dangerouslyAllowHttp: true.)",
    );
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    configurationError(`${what} must be an https URL, got ${url.protocol}`);
  }
  url.hash = "";
  return url;
}

/**
 * Exactly `localhost`, `127.0.0.0/8` and `[::1]`, as the URL parser
 * normalises them (`127.1` and `2130706433` become `127.0.0.1`). Not
 * `*.localhost` or `localhost.`, which a resolver may send anywhere.
 */
function isLoopback(hostname: string): boolean {
  return hostname === "localhost" || hostname === "[::1]" || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(hostname);
}

/** A duration option in seconds: more than 0, at least `min`, at most `max` (which may be another option). */
function seconds(value: unknown, fallback: number, min: number, max: number, name: string, maxName?: string): number {
  if (value === undefined) {
    if (fallback > max) {
      configurationError(
        `options.${maxName} is ${max} s, less than the default ${name} of ${fallback} s; set ${name} too`,
      );
    }
    return fallback;
  }
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0 || value < min || value > max) {
    const range = `${min > 0 ? `at least ${min}` : "more than 0"} and at most ${max}${maxName === undefined ? "" : ` (${maxName})`}`;
    return configurationError(
      `options.${name} must be a number of seconds, ${range}, got ${String(value)}` +
        (typeof value === "number" && value > max && value >= 1000 ? " (seconds, not milliseconds)" : ""),
    );
  }
  return value;
}

interface DownloadOptions {
  readonly allowHttp: boolean;
  readonly allowRedirects: boolean;
  readonly timeoutMs: number;
  readonly fetchImpl: ((input: string, init: RequestInit) => Promise<Response>) | undefined;
}

/** Redirects followed when `allowRedirects` is set. */
const MAX_REDIRECTS = 5;

/** Fetches, bounds, parses and validates the set, all within `timeoutMs`. */
async function download(target: URL, shown: string, options: DownloadOptions): Promise<KeySnapshot> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timedOut = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      reject(
        new LatticegateError(
          "ERR_JWKS_UNAVAILABLE",
          `the JWK Set at ${shown} did not arrive within ${options.timeoutMs / 1000} s; check that the issuer is reachable from this server`,
          "unavailable",
        ),
      );
    }, options.timeoutMs);
    // Node.js: a pending fetch must not keep the process alive on its own.
    (timer as { unref?: () => void }).unref?.();
  });
  // Anything the fetch or the parser throws, synchronously or not, becomes a
  // rejection of `work`, so the shared attempt always settles.
  const work = (async () => fetchAndParse(target, shown, options, controller.signal))();
  work.catch(() => undefined); // if the timeout wins, a later rejection is expected and ignored
  try {
    return await Promise.race([work, timedOut]);
  } finally {
    clearTimeout(timer);
    controller.abort(); // stops reading a body that is no longer wanted
  }
}

async function fetchAndParse(
  target: URL,
  shown: string,
  options: DownloadOptions,
  signal: AbortSignal,
): Promise<KeySnapshot> {
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  if (typeof fetchImpl !== "function") {
    throw new LatticegateError(
      "ERR_JWKS_UNAVAILABLE",
      "there is no global fetch in this runtime; pass one with the fetch option",
      "unavailable",
    );
  }
  let url = target;
  for (let hop = 0; ; hop++) {
    let response: Response;
    try {
      response = await fetchImpl(url.href, {
        method: "GET",
        headers: { accept: "application/jwk-set+json, application/json" },
        // Redirects are followed here, one hop at a time, so that each target is checked.
        redirect: options.allowRedirects ? "manual" : "error",
        signal,
      });
    } catch (error) {
      const reason = describe(error);
      throw new LatticegateError(
        "ERR_JWKS_UNAVAILABLE",
        `GET ${displayUrl(url)} failed (${redact(reason)}); check that the issuer is reachable from this server` +
          (/redirect/i.test(reason)
            ? ". The issuer answered with a redirect: configure the final URL, or set allowRedirects: true"
            : ""),
        "unavailable",
        { cause: error },
      );
    }
    const redirect = [301, 302, 303, 307, 308].includes(response.status);
    if (response.redirected || (!options.allowRedirects && (redirect || response.type === "opaqueredirect"))) {
      await response.body?.cancel().catch(() => undefined);
      throw new LatticegateError(
        "ERR_JWKS_UNAVAILABLE",
        `GET ${displayUrl(url)} answered with a redirect; configure the final URL of the JWK Set, or set allowRedirects: true`,
        "unavailable",
      );
    }
    if (redirect) {
      await response.body?.cancel().catch(() => undefined);
      url = redirectTarget(url, target, response.headers.get("location"), hop, options.allowHttp);
      continue;
    }
    if (response.status !== 200) {
      await response.body?.cancel().catch(() => undefined);
      throw new LatticegateError(
        "ERR_JWKS_UNAVAILABLE",
        `GET ${displayUrl(url)} answered ${response.status}; the issuer must serve its JWK Set with status 200`,
        "unavailable",
      );
    }
    const body = await readCapped(response, shown);
    let parsed: unknown;
    try {
      parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body));
    } catch {
      throw invalid(shown, "is not JSON (UTF-8)");
    }
    return validateSet(parsed, shown);
  }
}

/**
 * The next URL of a redirect, if it may be followed: at most
 * {@link MAX_REDIRECTS} hops, and only to the origin (scheme, host and port)
 * of the configured URL, so never from https to http and never to another
 * host.
 */
function redirectTarget(from: URL, configured: URL, location: string | null, hop: number, allowHttp: boolean): URL {
  const refuse = (why: string) =>
    new LatticegateError(
      "ERR_JWKS_UNAVAILABLE",
      `GET ${displayUrl(from)} redirected ${why}; configure the final URL of the JWK Set`,
      "unavailable",
    );
  if (hop >= MAX_REDIRECTS) throw refuse(`more than ${MAX_REDIRECTS} times`);
  if (location === null || location === "") throw refuse("without a Location header");
  let next: URL;
  try {
    next = new URL(location, from);
  } catch {
    throw refuse("to a Location that is not a URL");
  }
  if (next.origin !== configured.origin) {
    throw refuse(
      `to ${next.protocol === "http:" && configured.protocol === "https:" ? "plain http" : "another origin"} (${displayUrl(next)}), which is refused: redirects are followed on the configured origin only`,
    );
  }
  try {
    return checkUrl(next, allowHttp, "the redirected JWK Set URL");
  } catch (error) {
    throw refuse(`to ${displayUrl(next)}, which is refused: ${describe(error)}`);
  }
}

/** Removes URLs' query strings and user information from a runtime's error text. */
function redact(text: string): string {
  text = text.slice(0, 500); // bounded before any regular expression runs on it
  return text.replace(/(https?:\/\/)[^\s/@]*@/gi, "$1").replace(/(https?:\/\/[^\s?#]*)\?[^\s#]*/gi, "$1?…");
}

async function readCapped(response: Response, href: string): Promise<Uint8Array> {
  const declared = Number(response.headers.get("content-length") ?? Number.NaN);
  if (Number.isFinite(declared) && declared > MAX_JWKS_BYTES) {
    await response.body?.cancel().catch(() => undefined);
    throw invalid(href, `is ${declared} bytes, more than the ${MAX_JWKS_BYTES} accepted`);
  }
  if (response.body === null) return new Uint8Array(0);
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_JWKS_BYTES) {
      await reader.cancel().catch(() => undefined);
      throw invalid(href, `is more than the ${MAX_JWKS_BYTES} bytes accepted`);
    }
    chunks.push(value);
  }
  const body = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return body;
}

async function validateSet(parsed: unknown, href: string): Promise<KeySnapshot> {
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

function invalid(href: string, what: string, cause?: unknown): LatticegateError {
  return new LatticegateError(
    "ERR_JWKS_INVALID",
    `the JWK Set at ${href} ${what}. Requests are refused (HTTP 503) until the issuer serves a valid set`,
    "unavailable",
    cause === undefined ? undefined : { cause },
  );
}

function asJwksError(error: unknown, href: string): LatticegateError {
  if (error instanceof LatticegateError && error.kind === "unavailable") return error;
  return new LatticegateError(
    "ERR_JWKS_UNAVAILABLE",
    `fetching the JWK Set at ${href} failed (${redact(describe(error))})`,
    "unavailable",
    { cause: error },
  );
}

function describe(error: unknown): string {
  if (error instanceof Error) {
    const cause = (error as { cause?: unknown }).cause;
    return cause instanceof Error && cause.message !== "" ? `${error.message}: ${cause.message}` : error.message;
  }
  return String(error);
}
