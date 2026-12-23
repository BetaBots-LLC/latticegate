/**
 * The fetch-and-cache engine behind remote key sets: `createRemoteJwkSet`
 * (`latticegate/jwks`, ML-DSA keys that `jwt.verify` uses) and the classical
 * key set of `latticegate/exchange` (a provider's RS256/ES256 keys, which
 * `jwt.verify` never accepts). The rules are those documented in
 * `latticegate/jwks`; only the validation of a fetched document differs, and
 * it is passed in. Not exported by the package.
 *
 * @module
 */

import { configurationError, LatticegateError } from "./errors.js";
import type { FetchTelemetry, TelemetryOptions } from "./telemetry.js";
import { knownOptions } from "./util.js";

/** Options of a remote key set. Every duration is in seconds. See `RemoteJwkSetOptions` in `latticegate/jwks`. */
export interface KeyCacheOptions {
  readonly maxAge?: number;
  readonly cooldown?: number;
  readonly timeout?: number;
  readonly allowRedirects?: boolean;
  readonly dangerouslyAllowHttp?: boolean;
  readonly fetch?: (input: string, init: RequestInit) => Promise<Response>;
  readonly now?: () => number;
  readonly onError?: (error: LatticegateError) => void;
  /** Checked by the caller, which passes the result as `observe`. */
  readonly telemetry?: TelemetryOptions;
}

/**
 * Parses and validates the text of a fetched JWK Set (UTF-8 already checked)
 * into a snapshot; rejects with `ERR_JWKS_INVALID` (see {@link invalid}).
 * `shown` is the URL as error messages show it.
 */
export type SetValidator<S> = (text: string, shown: string) => Promise<S>;

/** What {@link createKeyCache} returns: the protocol a verifier calls. */
export interface KeyCache<S> {
  /** The configured URL, without a fragment. */
  readonly href: string;
  /** The URL as error messages show it (no query string). */
  readonly shown: string;
  readonly cooldown: number;
  /** The keys to verify with now. Rejects with `ERR_JWKS_UNAVAILABLE` or `ERR_JWKS_INVALID`. */
  current(): Promise<S>;
  /** A token named a key that `seen` does not have: a newer snapshot within the rate limits, or `seen`. */
  refresh(seen: S): Promise<S>;
  /** Whole seconds until the next fetch attempt is allowed, at least 1. */
  retryAfter(): number;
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
  "telemetry",
] as const;
const HINTS: Readonly<Record<string, string>> = {
  cacheMaxAge: "did you mean maxAge (seconds)?",
  cooldownDuration: "did you mean cooldown (seconds)?",
  timeoutDuration: "did you mean timeout (seconds)?",
  allowHttp:
    "http is refused except for loopback hosts: serve the JWK Set over https. Only if this service's network is one you trust completely, the option is dangerouslyAllowHttp: true",
  insecure:
    "http is refused except for loopback hosts: serve the JWK Set over https. Only if this service's network is one you trust completely, the option is dangerouslyAllowHttp: true",
  headers: "custom request headers are not supported; pass your own fetch if the issuer needs them",
  agent: "pass your own fetch (the fetch option) to use a custom agent or proxy",
  staleIfError:
    "a stale JWK Set is never used past maxAge, so that a withdrawn key stops being trusted; make the issuer's JWK Set reachable. Only if it is often unreachable and a withdrawn key may stay trusted longer, raise maxAge (at most 86400)",
};

/** The largest JWK Set accepted, in bytes: 32 ML-DSA-87 keys (about 3.6 KB each) with room to spare. */
export const MAX_JWKS_BYTES = 131_072;
/** The most keys a JWK Set may hold (of any algorithm). */
export const MAX_JWKS_KEYS = 32;

/**
 * A cached, single-flight, rate-limited, fail-closed fetch of the JWK Set at
 * `url`, whose documents `validate` turns into snapshots. Throws
 * `ERR_CONFIGURATION` at once for a URL or an option that is not allowed.
 * `observe` records each fetch (the `telemetry` option of `latticegate/jwks`).
 */
export function createKeyCache<S>(
  url: string | URL,
  options: KeyCacheOptions | undefined,
  validate: SetValidator<S>,
  observe?: FetchTelemetry,
): KeyCache<S> {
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
  const fetchImpl = options?.fetch; // read once: changing the caller's options later changes nothing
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

  let cached: { readonly snapshot: S; readonly fetchedAt: number } | undefined;
  let inflight: Promise<S> | undefined;
  /** No fetch for an unknown kid, and no retry after a failure, before this time. */
  let blockedUntil = Number.NEGATIVE_INFINITY;
  let lastFailure: LatticegateError | undefined;

  /**
   * The cached set, if it may be used at time `t`: fetched at most `maxAge`
   * ago, and not after `t`. A set fetched "after now" means the clock was set
   * back since the fetch, so how old the set is cannot be known any more: it
   * counts as expired and is fetched again, never trusted for as long as the
   * clock was wrong by.
   */
  const usable = (t: number) => {
    if (cached === undefined) return undefined;
    const age = t - cached.fetchedAt;
    return age >= 0 && age < maxAgeMs ? cached : undefined;
  };
  /**
   * `blockedUntil` as seen at time `t`: never more than one cool-down away.
   * Further away, the clock was set back since the block was set, and the
   * wait would be as long as the clock was wrong by.
   */
  const blockedAt = (t: number): number => {
    if (blockedUntil - t > cooldownMs) blockedUntil = t + cooldownMs;
    return blockedUntil;
  };

  const start = (unknownKid: boolean, early = false): Promise<S> => {
    const startedAt = now();
    if (unknownKid) blockedUntil = startedAt + cooldownMs;
    const fetched = observe?.(unknownKid ? "unknown_kid" : early ? "refresh" : "load");
    const attempt = download(target, shown, {
      allowHttp,
      allowRedirects,
      timeoutMs,
      fetchImpl,
      validate,
    }).then(
      (snapshot) => {
        cached = { snapshot, fetchedAt: startedAt };
        lastFailure = undefined;
        fetched?.("fetched");
        return snapshot;
      },
      (error: unknown) => {
        // A failed or refused fetch never replaces the cached set: it is still
        // used until it expires, and the failure counts toward the cool-down.
        blockedUntil = Math.max(blockedUntil, startedAt + cooldownMs);
        lastFailure = asJwksError(error, shown);
        fetched?.(lastFailure.code === "ERR_JWKS_INVALID" ? "refused" : "failed");
        if (onError !== undefined && usable(now()) !== undefined) {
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

  const current = (): Promise<S> => {
    const t = now();
    const held = usable(t);
    if (held !== undefined) {
      if (inflight === undefined && t - held.fetchedAt >= refreshAfterMs && t >= blockedAt(t)) {
        // This one request waits for the early refresh (at most `timeout`); the
        // others keep using the set. If the refresh fails, the set is used only
        // if it is still current now, after the wait: never past maxAge.
        return start(false, true).catch((error: unknown) => {
          const still = usable(now());
          if (still !== undefined) return still.snapshot;
          throw error;
        });
      }
      return Promise.resolve(held.snapshot);
    }
    if (inflight !== undefined) return inflight;
    if (lastFailure !== undefined && t < blockedAt(t)) {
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

  const refresh = (seen: S): Promise<S> => {
    if (cached !== undefined && cached.snapshot !== seen) return Promise.resolve(cached.snapshot);
    if (inflight !== undefined) return inflight;
    const t = now();
    if (t < blockedAt(t)) return Promise.resolve(seen);
    return start(true);
  };

  const retryAfter = (): number => {
    if (blockedUntil === Number.NEGATIVE_INFINITY) return Math.ceil(cooldown);
    const t = now();
    return Math.max(1, Math.ceil((blockedAt(t) - t) / 1000));
  };

  return Object.freeze({ href, shown, cooldown, current, refresh, retryAfter });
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
        "you would accept. Use https. (http is accepted for localhost, 127.0.0.0/8 and [::1]. Only if this service " +
        "and the issuer share a network you trust completely, there is dangerouslyAllowHttp: true.)",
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
export function isLoopback(hostname: string): boolean {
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

interface DownloadOptions<S> {
  readonly allowHttp: boolean;
  readonly allowRedirects: boolean;
  readonly timeoutMs: number;
  readonly fetchImpl: ((input: string, init: RequestInit) => Promise<Response>) | undefined;
  readonly validate: SetValidator<S>;
}

/** Redirects followed when `allowRedirects` is set. */
const MAX_REDIRECTS = 5;

/** Fetches, bounds, parses and validates the set, all within `timeoutMs`. */
async function download<S>(target: URL, shown: string, options: DownloadOptions<S>): Promise<S> {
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

async function fetchAndParse<S>(
  target: URL,
  shown: string,
  options: DownloadOptions<S>,
  signal: AbortSignal,
): Promise<S> {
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
        // Never followed by the runtime: a redirect comes back as a response, and is refused below
        // or, with allowRedirects, followed here one hop at a time, so that each target is checked.
        // "manual" in both cases, and not "error" to have the runtime refuse: Cloudflare Workers
        // rejects "error" as a value unless a compatibility flag is set, so that every fetch of
        // the set failed there.
        redirect: "manual",
        signal,
      });
    } catch (error) {
      const reason = describe(error);
      throw new LatticegateError(
        "ERR_JWKS_UNAVAILABLE",
        `GET ${displayUrl(url)} failed (${redact(reason)}); check that the issuer is reachable from this server` +
          // Only a fetch passed in can fail for a redirect (it was asked not to follow one).
          (/redirect/i.test(reason)
            ? ". If the issuer answered with a redirect, configure the final URL of the JWK Set (where the redirect leads). " +
              "Only if this issuer must be reached through a redirect on its own origin, set allowRedirects: true"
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
        `GET ${displayUrl(url)} answered with a redirect; configure the final URL of the JWK Set (where the redirect leads). ` +
          "Only if this issuer must be reached through a redirect on its own origin, set allowRedirects: true",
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
    let text: string;
    try {
      text = new TextDecoder("utf-8", { fatal: true }).decode(body);
    } catch {
      throw invalid(shown, "is not JSON (UTF-8)");
    }
    return options.validate(text, shown);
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

/** An `ERR_JWKS_INVALID` error: the set at `href` cannot be used, for the reason `what`. */
export function invalid(href: string, what: string, cause?: unknown): LatticegateError {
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

/** The message of an error, with the message of its cause. */
export function describe(error: unknown): string {
  if (error instanceof Error) {
    const cause = (error as { cause?: unknown }).cause;
    return cause instanceof Error && cause.message !== "" ? `${error.message}: ${cause.message}` : error.message;
  }
  return String(error);
}
