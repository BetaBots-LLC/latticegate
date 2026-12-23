/**
 * Call an API with an access token: a `fetch` that attaches the token to the
 * origins you list and to no other, gets a new token once when the API says
 * the token is no longer valid, however many requests are waiting, and sends
 * each of them again once.
 *
 * ```ts
 * import { createAuthFetch } from "latticegate/client";
 *
 * const api = createAuthFetch({
 *   origins: ["https://api.example.com"],
 *   getToken: () => session.token, // null: the request goes without a token
 *   refresh: () => session.renew(), // the new token, or null when the session is over
 * });
 * const response = await api("https://api.example.com/orders");
 * ```
 *
 * Nothing here is specific to post-quantum tokens: it sends whatever bearer
 * token `getToken` returns. It imports neither the WebAssembly module nor any
 * cryptography, and uses only `fetch`, `Request`, `Response`, `Headers`,
 * `URL` and `AbortSignal`, so it runs unchanged in browsers, Node.js 20 or
 * later, Deno, Bun and Cloudflare Workers.
 *
 * The rules (ADR 0010):
 *
 * - **Where the token goes.** `origins` lists exact origins (scheme, host,
 *   port). A request whose URL, resolved as `fetch` resolves it, has one of
 *   them gets `Authorization: Bearer <token>`; a request to any other origin
 *   is passed to `fetch` unchanged and `getToken` is not called. No
 *   wildcards, no suffix matching, no same-origin default; `http:` only for
 *   loopback hosts.
 * - **Your own `Authorization` header** on a request to a listed origin is
 *   refused (`ERR_INVALID_ARGUMENT`): it is never replaced and never sent.
 * - **Redirects.** A request that carries the token is sent with
 *   `redirect: "manual"`, so no runtime ever forwards the header. The
 *   wrapper follows a redirect itself, with the token, only to a listed
 *   origin and at most 5 times; any other redirect is refused
 *   (`ERR_CLIENT_REDIRECT_REFUSED`), and so is one whose target the runtime
 *   hides (browsers). With `redirect: "manual"` you get the 3xx response.
 * - **Refresh once.** Only a 401 whose `WWW-Authenticate` has a `Bearer`
 *   challenge with `error="invalid_token"` calls `refresh`, once for all the
 *   requests waiting; each is sent again once with the new token, and its
 *   answer, a second 401 included, is returned as it is. A request that took
 *   its token before a refresh ended and is refused after it takes that
 *   refresh's outcome. A request sent without a token never refreshes.
 * - **Bodies.** A body is kept, up to `maxReplayBytes`, while it is sent, so
 *   that it can be sent again; a larger one cannot be
 *   (`ERR_CLIENT_BODY_NOT_REPLAYABLE`).
 *
 * @module
 */

import { configurationError, type ErrorCode, LatticegateError } from "./errors.js";

/** A token as `getToken` and `refresh` give it: the token, or `null`/`undefined` for none. */
export type TokenResult = string | null | undefined;

/** Options for {@link createAuthFetch}. Read once, when it is called. */
export interface AuthFetchOptions {
  /**
   * The origins the token is sent to, exactly: scheme, host and port, such
   * as `"https://api.example.com"` (strings or `URL`s; a trailing `/` is
   * accepted, a path is not). No wildcards. `http:` only for `localhost`,
   * `127.0.0.0/8` and `[::1]`. Required, at least one.
   */
  readonly origins: readonly (string | URL)[];
  /**
   * The current access token, or `null`/`undefined` when there is none: the
   * request is then sent without one, and a 401 it gets is returned as it
   * is. Called once per request to a listed origin; may be async. Required.
   */
  readonly getToken: () => TokenResult | Promise<TokenResult>;
  /**
   * Gets a new token after the API answered 401 with
   * `WWW-Authenticate: Bearer error="invalid_token"`. Called once however
   * many requests are waiting; may be async. Resolves to the new token (keep
   * it where `getToken` finds it), or `null`/`undefined` when there is none
   * (the session is over): each waiting request then gets its 401 as it is.
   * A rejection rejects every request refused before it ended with one
   * `ERR_CLIENT_REFRESH_FAILED`. Without `refresh`, every 401 is returned as
   * it is.
   */
  readonly refresh?: () => TokenResult | Promise<TokenResult>;
  /**
   * The `fetch` to call, with one `Request`. Default: `globalThis.fetch`,
   * looked up at each call. It must honour `redirect: "manual"`, as every
   * standard `fetch` does.
   */
  readonly fetch?: (request: Request) => Promise<Response>;
  /**
   * The largest request body, in bytes, that is kept to be sent again (after
   * a refresh, or to follow a 307 or 308 redirect). Default 1,048,576
   * (1 MiB); 0 keeps none.
   */
  readonly maxReplayBytes?: number;
}

/** What {@link createAuthFetch} returns: a function with the signature of `fetch`. */
export type AuthFetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

/** The `error` codes of `latticegate/auth`'s answers (its JSON body, and the RFC 6750 challenge). */
export type AuthErrorCode =
  | "unauthorized"
  | "invalid_request"
  | "invalid_token"
  | "insufficient_scope"
  | "temporarily_unavailable"
  | "server_error";

/** What {@link readAuthFailure} reads from a refusal. */
export interface AuthFailureInfo {
  /** The HTTP status. */
  readonly status: number;
  /**
   * The error: the `error` parameter of the `Bearer` challenge, else the JSON
   * body's `error`; `null` if neither is one of {@link AuthErrorCode}.
   */
  readonly error: AuthErrorCode | null;
  /** The JSON body's `message`, when the body is `{ "error": string, "message": string }`; else `null`. */
  readonly message: string | null;
  /** The scopes the API requires (the challenge's `scope`, with `insufficient_scope`). */
  readonly scopes: readonly string[];
  /** Seconds to wait, from `Retry-After` (with a 503), or `null`. */
  readonly retryAfter: number | null;
  /** The parameters of the `Bearer` challenge (names in lower case), or `null` if there is none. */
  readonly challenge: Readonly<Record<string, string>> | null;
}

/** At most this many redirects are followed with the token. */
export const MAX_REDIRECTS = 5;
/** The default of `maxReplayBytes`. */
export const DEFAULT_MAX_REPLAY_BYTES = 1_048_576;

const OPTIONS = ["origins", "getToken", "refresh", "fetch", "maxReplayBytes"] as const;
const ORIGIN_EXAMPLE = '["https://api.example.com"]';
const HINTS: Readonly<Record<string, string>> = {
  origin: `did you mean origins (a list, such as ${ORIGIN_EXAMPLE})?`,
  allowedOrigins: "did you mean origins?",
  baseUrl: "requests take full URLs (or, in a browser, URLs relative to the page); list the API's origin in origins",
  baseURL: "requests take full URLs (or, in a browser, URLs relative to the page); list the API's origin in origins",
  token: "pass getToken, a function that returns the current token; it is called at each request",
  accessToken: "pass getToken, a function that returns the current token; it is called at each request",
  refreshToken: "did you mean refresh (a function that resolves to the new access token)?",
  onRefresh: "did you mean refresh?",
  retries: "a request is sent again once, after a refresh, never more",
  maxRetries: "a request is sent again once, after a refresh, never more",
  headers: "pass headers with each request, as with fetch",
  credentials: "pass credentials with each request, as with fetch",
  redirect: "pass redirect with each request; with the token, redirects are followed only to the listed origins",
  dangerouslyAllowHttp:
    "http is accepted for loopback hosts only (localhost, 127.0.0.0/8, [::1]); serve the API over https",
  allowHttp: "http is accepted for loopback hosts only (localhost, 127.0.0.0/8, [::1]); serve the API over https",
};

/** Header names a body brings, dropped when a redirect turns a request into a GET (Fetch, "request-body-header name"). */
const BODY_HEADERS = ["content-encoding", "content-language", "content-location", "content-type"] as const;

/**
 * Creates a `fetch` that attaches the access token to the listed origins and
 * refreshes it once. Checks the options at once and throws
 * `ERR_CONFIGURATION` naming what to change. See the module documentation
 * for the rules.
 */
export function createAuthFetch(options: AuthFetchOptions): AuthFetch {
  if (typeof options !== "object" || options === null || Array.isArray(options)) {
    configurationError(`createAuthFetch needs { origins: ${ORIGIN_EXAMPLE}, getToken, refresh }`);
  }
  knownOptions(options);
  // One read of each option: a getter or a Proxy cannot answer differently later.
  const { origins: listed, getToken, refresh, fetch: customFetch, maxReplayBytes: limit } = options;
  if (!Array.isArray(listed) || listed.length === 0) {
    configurationError(
      `options.origins is required: the origins the token may be sent to, such as ${ORIGIN_EXAMPLE}; there is no default, not even the page's own origin`,
    );
  }
  const origins = new Set<string>(listed.map((value: unknown, index: number) => checkOrigin(value, index)));
  if (typeof getToken !== "function") {
    configurationError(
      "options.getToken must be a function that returns the current access token, or null when there is none",
    );
  }
  if (refresh !== undefined && typeof refresh !== "function") {
    configurationError(
      "options.refresh must be a function that resolves to a new access token, or null when there is none",
    );
  }
  if (customFetch !== undefined && typeof customFetch !== "function") {
    configurationError("options.fetch must be a function with the signature of fetch");
  }
  if (limit !== undefined && (!Number.isSafeInteger(limit) || limit < 0)) {
    configurationError("options.maxReplayBytes must be a whole number of bytes, 0 or more (default 1048576)");
  }
  const maxReplayBytes = limit ?? DEFAULT_MAX_REPLAY_BYTES;

  /** One `fetch` call; `globalThis.fetch` is looked up each time, so that a polyfill or a test double is seen. */
  const send = async (request: Request): Promise<Response> => {
    const response = customFetch !== undefined ? await customFetch(request) : await globalThis.fetch(request);
    if (typeof response !== "object" || response === null || typeof (response as Response).status !== "number") {
      configurationError("options.fetch resolved to something other than a Response; it must behave as fetch does");
    }
    return response;
  };

  // The refresh in flight, shared by every request whose token was refused.
  let refreshing: Promise<string | undefined> | undefined;
  // How many refreshes have ended, and the last one: a request sent before it ended takes its outcome
  // (the new token, the end of the session, or the same error) instead of starting another.
  let epoch = 0;
  let last: Promise<string | undefined> | undefined;

  const sharedRefresh = (refresher: () => TokenResult | Promise<TokenResult>): Promise<string | undefined> => {
    const run = (async (): Promise<string | undefined> => {
      let value: unknown;
      try {
        value = await refresher();
      } catch (error) {
        throw clientError(
          "ERR_CLIENT_REFRESH_FAILED",
          "refresh failed (its error is the cause); every request refused before it ended gets this error, and none " +
            "was sent again. Ask the user to sign in again if the session is over; a request sent from now on calls " +
            "refresh again if it is refused",
          error,
        );
      }
      if (value === null || value === undefined) return undefined;
      if (!isBearerToken(value)) {
        throw clientError(
          "ERR_CLIENT_REFRESH_FAILED",
          `refresh resolved to ${describe(value)}; it must resolve to the new access token (RFC 6750 characters: ` +
            "letters, digits, -._~+/ and trailing =), or to null when there is none",
        );
      }
      return value;
    })();
    refreshing = run;
    // Registered first, so it runs before any waiter resumes.
    const settle = () => {
      if (refreshing === run) refreshing = undefined;
      epoch += 1;
      last = run;
    };
    run.then(settle, settle);
    return run;
  };

  /**
   * Sends `request` (which carries `token`) and follows redirects to listed
   * origins, at most {@link MAX_REDIRECTS}.
   */
  const follow = async (
    first: Request,
    base: Request,
    token: string,
    kept: KeptBody | undefined,
  ): Promise<Response> => {
    let request = first;
    for (let hops = 0; ; hops++) {
      const response = await send(request);
      if (!isRedirect(response) || base.redirect === "manual") return response;
      const from = new URL(request.url).origin;
      if (response.type === "opaqueredirect") {
        discard(response);
        throw redirectRefused(
          `${from} answered with a redirect whose target this runtime hides (a browser's redirect: "manual"), so it ` +
            'was not followed with the token. Call the final URL, or pass redirect: "manual" to get the redirect',
        );
      }
      if (base.redirect === "error") {
        discard(response);
        throw redirectRefused(`${from} answered with a redirect, and the request was made with redirect: "error"`);
      }
      const location = response.headers.get("location");
      // As fetch: a redirect status without a Location is the answer. It is returned as it came,
      // so that its body can be read; the body of a redirect that is followed or refused is not.
      if (location === null) return response;
      discard(response);
      let next: URL;
      try {
        next = new URL(location, request.url);
      } catch {
        throw redirectRefused(`${from} answered with a redirect whose Location is not a URL; fix the API`);
      }
      if (next.protocol !== "https:" && next.protocol !== "http:") {
        throw redirectRefused(`${from} redirected to a ${next.protocol} URL; only http(s) redirects are followed`);
      }
      if (next.username !== "" || next.password !== "") {
        throw redirectRefused(`${from} redirected to a URL with a user name or password; fix the API`);
      }
      if (!origins.has(next.origin)) {
        throw redirectRefused(
          `${from} redirected to ${next.origin}, which is not in options.origins: the token is never sent there, and the ` +
            'request is not followed without it. Call that URL yourself if you trust it, or pass redirect: "manual" to get the redirect',
        );
      }
      if (hops >= MAX_REDIRECTS) {
        throw redirectRefused(`${from} redirected more than ${MAX_REDIRECTS} times; fix the redirect loop in the API`);
      }
      // Fetch, "HTTP-redirect fetch", step 12: 301 and 302 turn POST into GET; 303 turns everything but HEAD into GET.
      const toGet =
        ((response.status === 301 || response.status === 302) && request.method === "POST") ||
        (response.status === 303 && request.method !== "GET" && request.method !== "HEAD");
      let body: Uint8Array<ArrayBuffer> | null = null;
      if (!toGet && kept !== undefined) {
        const bytes = await untilAborted(kept.bytes, base.signal);
        if (bytes === undefined) {
          throw bodyNotReplayable(
            `${from} answered ${response.status}, a redirect that must send the body again, but the body was larger than ` +
              `maxReplayBytes (${maxReplayBytes}) or could not be read`,
          );
        }
        body = bytes;
      }
      request = attempt(next.href, base, token, body, toGet ? "GET" : request.method, toGet);
    }
  };

  const authFetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    // The URL as fetch resolves it (relative URLs against the page, as fetch would); this Request is what is sent.
    const base = new Request(input, init);
    if (!origins.has(new URL(base.url).origin)) return send(base);
    if (base.headers.has("authorization")) {
      throw new LatticegateError(
        "ERR_INVALID_ARGUMENT",
        `the request to ${new URL(base.url).origin} already has an Authorization header; createAuthFetch sets it from ` +
          "getToken for the listed origins and never replaces or sends one you set. Remove it, or use fetch itself " +
          "for a request that must carry another credential",
        "argument",
      );
    }
    const signal = base.signal;
    if (signal.aborted) throw abortReason(signal);
    const sentEpoch = epoch;
    const token = await untilAborted(currentToken(getToken), signal);
    if (token === undefined) return send(base);
    if (member(() => base.mode) === "no-cors") {
      throw new LatticegateError(
        "ERR_INVALID_ARGUMENT",
        'a request in mode "no-cors" cannot carry an Authorization header (the browser removes it); use the default mode "cors"',
        "argument",
      );
    }
    const kept = base.body === null ? undefined : keepBody(base.clone(), maxReplayBytes);
    try {
      const first = await follow(
        new Request(base, { headers: withToken(base.headers, token), redirect: "manual" }),
        base,
        token,
        kept,
      );
      if (refresh === undefined || !mustRefresh(first)) return first;
      // One refresh for every refused request: the one in flight, else the last one if it ended after this
      // request took its token, else a new one.
      const outcome = refreshing ?? (sentEpoch < epoch && last !== undefined ? last : sharedRefresh(refresh));
      let fresh: string | undefined;
      try {
        fresh = await untilAborted(outcome, signal);
      } catch (error) {
        discard(first);
        throw error;
      }
      // No new token (the session is over), or the very token refused: the 401 is the answer.
      if (fresh === undefined || fresh === token) return first;
      let body: Uint8Array<ArrayBuffer> | null = null;
      if (kept !== undefined) {
        const bytes = await untilAborted(kept.bytes, signal);
        if (bytes === undefined) {
          discard(first);
          throw bodyNotReplayable(
            `the API refused the token (401 invalid_token) and a new one was obtained, but the request body was larger ` +
              `than maxReplayBytes (${maxReplayBytes}) or could not be read`,
          );
        }
        body = bytes;
      }
      discard(first);
      // Sent again once; whatever it gets, a second 401 included, is the answer.
      return await follow(attempt(base.url, base, fresh, body, base.method, false), base, fresh, kept);
    } finally {
      kept?.cancel();
    }
  };
  return Object.freeze(authFetch);
}

/**
 * Reads a refusal of `latticegate/auth` (or of any API that answers as
 * RFC 6750 says): the status, the `Bearer` challenge, `Retry-After`, and the
 * JSON body `{ "error", "message" }`. Resolves to `null` for a status below
 * 400. Never throws because of what the server sent: a body that is not
 * latticegate's (HTML, other JSON, too long, already read) only leaves
 * `message` `null`. The response's own body stays readable.
 */
export async function readAuthFailure(response: Response): Promise<AuthFailureInfo | null> {
  if (
    typeof response !== "object" ||
    response === null ||
    typeof response.status !== "number" ||
    typeof response.headers?.get !== "function"
  ) {
    throw new LatticegateError(
      "ERR_INVALID_ARGUMENT",
      "readAuthFailure takes the Response that fetch (or createAuthFetch) resolved to",
      "argument",
    );
  }
  if (response.status < 400) return null;
  const bearer = parseChallenges(response.headers.get("www-authenticate") ?? "").find((c) => c.scheme === "bearer");
  const challenge =
    bearer === undefined
      ? null
      : Object.freeze(
          Object.fromEntries(
            [...bearer.params].filter((entry): entry is [string, string] => entry[1] !== null),
          ) as Record<string, string>,
        );
  const body = await readJsonBody(response);
  const fromChallenge = knownCode(challenge?.error);
  const error = fromChallenge ?? knownCode(body?.error);
  const scope = challenge?.scope;
  return Object.freeze({
    status: response.status,
    error,
    message: body === undefined ? null : body.message,
    scopes: Object.freeze(typeof scope === "string" ? scope.split(" ").filter((s) => s !== "") : []),
    retryAfter: retryAfterSeconds(response.headers.get("retry-after")),
    challenge,
  });
}

// ------------------------------------------------------------------ requests

/** The body of a request with a token, kept while it is sent so that it can be sent again. */
interface KeptBody {
  /** The bytes, or `undefined` if there were more than the limit or the body could not be read. */
  readonly bytes: Promise<Uint8Array<ArrayBuffer> | undefined>;
  /** Stops reading, if it has not finished. */
  cancel(): void;
}

/**
 * Reads `copy`'s body (a clone of the request being sent) at once, up to
 * `limit` bytes, then stops and cancels it: memory stays bounded however
 * large the body, and the request being sent is not delayed.
 */
function keepBody(copy: Request, limit: number): KeptBody {
  const stream = copy.body;
  if (stream === null) return { bytes: Promise.resolve(new Uint8Array(0)), cancel() {} };
  const reader = stream.getReader();
  let finished = false;
  const bytes = (async (): Promise<Uint8Array<ArrayBuffer> | undefined> => {
    const chunks: Uint8Array[] = [];
    let size = 0;
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        size += value.byteLength;
        if (size > limit) {
          finished = true;
          reader.cancel().catch(() => undefined);
          return undefined;
        }
        chunks.push(value);
      }
    } catch {
      return undefined;
    } finally {
      finished = true;
    }
    const out = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) {
      out.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return out;
  })();
  return {
    bytes,
    cancel() {
      if (!finished) reader.cancel().catch(() => undefined);
    },
  };
}

/** A request like `base` to `url`, with the token, `redirect: "manual"`, and `body`. */
function attempt(
  url: string,
  base: Request,
  token: string,
  body: Uint8Array<ArrayBuffer> | null,
  method: string,
  dropBodyHeaders: boolean,
): Request {
  const headers = withToken(base.headers, token);
  if (dropBodyHeaders) for (const name of BODY_HEADERS) headers.delete(name);
  const init: RequestInit = { method, headers, body, redirect: "manual", signal: base.signal };
  // Only what differs from the defaults, so that a runtime without these members (Workers) is not handed them.
  const credentials = member(() => base.credentials);
  const cache = member(() => base.cache);
  const mode = member(() => base.mode);
  const referrer = member(() => base.referrer);
  const referrerPolicy = member(() => base.referrerPolicy);
  const integrity = member(() => base.integrity);
  if (credentials !== undefined && credentials !== "same-origin") init.credentials = credentials;
  if (cache !== undefined && cache !== "default") init.cache = cache;
  if (mode !== undefined && mode !== "cors" && mode !== "navigate") init.mode = mode;
  if (referrer !== undefined && referrer !== "about:client") init.referrer = referrer;
  if (referrerPolicy !== undefined && referrerPolicy !== "") init.referrerPolicy = referrerPolicy;
  if (integrity !== undefined && integrity !== "") init.integrity = integrity;
  if (member(() => base.keepalive) === true) init.keepalive = true;
  return new Request(url, init);
}

/** A member of a Request, or `undefined` where the runtime does not implement it (or reading it throws). */
function member<T>(read: () => T): T | undefined {
  try {
    return read();
  } catch {
    return undefined;
  }
}

function withToken(headers: Headers, token: string): Headers {
  const copy = new Headers(headers);
  copy.set("authorization", `Bearer ${token}`);
  return copy;
}

/** Fetch's redirect statuses, and a browser's opaque redirect. */
function isRedirect(response: Response): boolean {
  const status = response.status;
  return (
    response.type === "opaqueredirect" ||
    status === 301 ||
    status === 302 ||
    status === 303 ||
    status === 307 ||
    status === 308
  );
}

/** A 401 whose `WWW-Authenticate` holds a `Bearer` challenge with `error="invalid_token"` (RFC 6750, Section 3.1). */
function mustRefresh(response: Response): boolean {
  if (response.status !== 401) return false;
  return parseChallenges(response.headers.get("www-authenticate") ?? "").some(
    (challenge) => challenge.scheme === "bearer" && challenge.params.get("error") === "invalid_token",
  );
}

/** Lets go of a response's body that nobody will read. */
function discard(response: Response): void {
  if (response.body !== null && !response.bodyUsed) response.body.cancel().catch(() => undefined);
}

async function currentToken(getToken: () => TokenResult | Promise<TokenResult>): Promise<string | undefined> {
  let value: unknown;
  try {
    value = await getToken();
  } catch (error) {
    throw clientError(
      "ERR_CLIENT_TOKEN_FAILED",
      "getToken failed (its error is the cause), so nothing was sent; it should return the current token, or null " +
        "when there is none",
      error,
    );
  }
  if (value === null || value === undefined) return undefined;
  if (!isBearerToken(value)) {
    throw clientError(
      "ERR_CLIENT_TOKEN_FAILED",
      `getToken returned ${describe(value)}, so nothing was sent; it must return the access token (RFC 6750 ` +
        "characters: letters, digits, -._~+/ and trailing =), or null when there is none",
    );
  }
  return value;
}

/** Resolves or rejects as `promise` does, or rejects with the signal's reason once it aborts. */
function untilAborted<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) return Promise.reject(abortReason(signal));
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(abortReason(signal));
    signal.addEventListener("abort", onAbort, { once: true });
    promise.then(
      (value) => {
        signal.removeEventListener("abort", onAbort);
        resolve(value);
      },
      (error: unknown) => {
        signal.removeEventListener("abort", onAbort);
        reject(error);
      },
    );
  });
}

function abortReason(signal: AbortSignal): unknown {
  return signal.reason ?? new DOMException("This operation was aborted", "AbortError");
}

// ------------------------------------------------------------------- checks

/**
 * RFC 6750, Section 2.1: `b64token = 1*( ALPHA / DIGIT / "-" / "." / "_" /
 * "~" / "+" / "/" ) *"="`. Also keeps CR, LF and spaces out of the header.
 */
function isBearerToken(value: unknown): value is string {
  if (typeof value !== "string") return false;
  let i = 0;
  while (i < value.length && isToken68Char(value.charCodeAt(i))) i++;
  if (i === 0) return false;
  while (i < value.length && value.charCodeAt(i) === EQUALS) i++;
  return i === value.length;
}

/** What a value is, without ever showing it (it may be a token). */
function describe(value: unknown): string {
  if (typeof value === "string") {
    return value === "" ? "an empty string" : "a string that is not a bearer token";
  }
  if (value === null) return "null";
  if (Array.isArray(value)) return "an array";
  return typeof value === "object" ? "an object" : typeof value;
}

/** An origin of `options.origins`, normalised (`URL.origin`). */
function checkOrigin(value: unknown, index: number): string {
  const where = `options.origins[${index}]`;
  if (typeof value !== "string" && !(value instanceof URL)) {
    configurationError(`${where} must be an origin such as "https://api.example.com", got ${describe(value)}`);
  }
  const text = String(value);
  if (text.includes("*")) {
    configurationError(
      `${where} contains *: there are no wildcards. List each origin the token may be sent to, such as "https://api.example.com"`,
    );
  }
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    return configurationError(
      `${where} is not an absolute URL; write the origin in full, with its scheme, such as "https://api.example.com"`,
    );
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    configurationError(`${where} must be an https origin such as "https://api.example.com", not a ${url.protocol} URL`);
  }
  if (url.username !== "" || url.password !== "") {
    configurationError(`${where} must not contain a user name or password; write ${JSON.stringify(url.origin)}`);
  }
  if (url.pathname !== "/" || url.search !== "" || url.hash !== "") {
    configurationError(
      `${where} must be an origin (scheme, host and port) without a path, query or fragment: write ` +
        `${JSON.stringify(url.origin)}. The token is sent to the whole origin, whatever the path`,
    );
  }
  if (url.protocol === "http:" && !isLoopback(url.hostname)) {
    configurationError(
      `${where} ${url.origin} uses http: anyone on the network path could read the token. Serve the API over https ` +
        "(http is accepted for localhost, 127.0.0.0/8 and [::1] only)",
    );
  }
  return url.origin;
}

/**
 * Exactly `localhost`, `127.0.0.0/8` and `[::1]`, as the URL parser
 * normalises them; not `*.localhost` or `localhost.`, which a resolver may
 * send anywhere. The rule of `latticegate/jwks`.
 */
function isLoopback(hostname: string): boolean {
  return hostname === "localhost" || hostname === "[::1]" || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(hostname);
}

/** Refuses option names this module does not implement, with the right name where another library uses another. */
function knownOptions(options: object): void {
  for (const key of Object.keys(options)) {
    if ((OPTIONS as readonly string[]).includes(key)) continue;
    const hint = Object.hasOwn(HINTS, key) ? HINTS[key] : undefined;
    const closest = nearest(key);
    configurationError(
      `options.${key} is not an option of createAuthFetch, so nothing would check it; ${
        hint ?? (closest === undefined ? `the options are ${OPTIONS.join(", ")}` : `did you mean ${closest}?`)
      }`,
    );
  }
}

/** The option closest to `key` (case-insensitive, at most 2 edits), unless two are as close. */
function nearest(key: string): string | undefined {
  let best: string | undefined;
  let bestDistance = 3;
  let tied = false;
  for (const candidate of OPTIONS) {
    const distance = editDistance(key.toLowerCase(), candidate.toLowerCase());
    if (distance < bestDistance) {
      best = candidate;
      bestDistance = distance;
      tied = false;
    } else if (distance === bestDistance && best !== undefined) {
      tied = true;
    }
  }
  return tied ? undefined : best;
}

function editDistance(a: string, b: string): number {
  if (Math.abs(a.length - b.length) > 2) return 3;
  let previous = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const current = [i];
    for (let j = 1; j <= b.length; j++) {
      current[j] = Math.min(
        (previous[j] ?? 0) + 1,
        (current[j - 1] ?? 0) + 1,
        (previous[j - 1] ?? 0) + (a[i - 1] === b[j - 1] ? 0 : 1),
      );
    }
    previous = current;
  }
  return previous[b.length] ?? 3;
}

function clientError(code: ErrorCode, message: string, cause?: unknown): LatticegateError {
  return new LatticegateError(code, message, "client", cause === undefined ? undefined : { cause });
}

function redirectRefused(why: string): LatticegateError {
  return clientError("ERR_CLIENT_REDIRECT_REFUSED", `${why}. Nothing was sent to the redirect's target`);
}

function bodyNotReplayable(why: string): LatticegateError {
  return clientError(
    "ERR_CLIENT_BODY_NOT_REPLAYABLE",
    `${why}, so it cannot be sent again. Send the request again with a new body (it will carry the new token), ` +
      "or raise maxReplayBytes",
  );
}

// ------------------------------------------------------- WWW-Authenticate

/** One challenge of `WWW-Authenticate`: the scheme in lower case, and its parameters (a repeated one is `null`). */
interface Challenge {
  readonly scheme: string;
  readonly params: Map<string, string | null>;
}

/** The longest `WWW-Authenticate` value read; the rest is ignored. */
const MAX_CHALLENGE_LENGTH = 8192;
const SP = 0x20;
const HTAB = 0x09;
const COMMA = 0x2c;
const EQUALS = 0x3d;
const QUOTE = 0x22;
const BACKSLASH = 0x5c;
const isWsp = (code: number) => code === SP || code === HTAB;
const isAlnum = (code: number) =>
  (code >= 0x30 && code <= 0x39) || (code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a);
/** RFC 9110, Section 5.6.2: `tchar`. */
const isTchar = (code: number) => isAlnum(code) || "!#$%&'*+-.^_`|~".includes(String.fromCharCode(code));
/** RFC 9110, Section 11.2: the characters of a `token68` before its padding. */
const isToken68Char = (code: number) =>
  isAlnum(code) || code === 0x2d || code === 0x2e || code === 0x5f || code === 0x7e || code === 0x2b || code === 0x2f;

/**
 * The challenges of a `WWW-Authenticate` value (RFC 9110, Section 11.6.1):
 * several challenges, separated by commas, each a scheme followed by a
 * `token68` or by `name=value` parameters, values as tokens or quoted
 * strings (with `\` escapes, commas inside). Schemes and parameter names are
 * compared case-insensitively. One pass, left to right; what does not parse
 * is skipped up to the next comma outside a quoted string.
 */
function parseChallenges(header: string): Challenge[] {
  const s = header.length > MAX_CHALLENGE_LENGTH ? header.slice(0, MAX_CHALLENGE_LENGTH) : header;
  const n = s.length;
  const list: Challenge[] = [];
  let current: Challenge | undefined;
  let i = 0;
  while (i < n) {
    const code = s.charCodeAt(i);
    if (isWsp(code) || code === COMMA) {
      i++;
      continue;
    }
    const start = i;
    while (i < n && isTchar(s.charCodeAt(i))) i++;
    if (i === start) {
      i = skipElement(s, i);
      continue;
    }
    const word = s.slice(start, i);
    let j = i;
    while (j < n && isWsp(s.charCodeAt(j))) j++;
    if (current !== undefined && j < n && s.charCodeAt(j) === EQUALS) {
      // auth-param = token BWS "=" BWS ( token / quoted-string )
      j++;
      while (j < n && isWsp(s.charCodeAt(j))) j++;
      let value: string | undefined;
      if (j < n && s.charCodeAt(j) === QUOTE) {
        const [text, end] = quotedString(s, j);
        value = text;
        j = end;
      } else {
        const valueStart = j;
        while (j < n && isTchar(s.charCodeAt(j))) j++;
        if (j > valueStart) value = s.slice(valueStart, j);
      }
      if (value !== undefined) {
        const name = word.toLowerCase();
        // RFC 9110: a parameter occurs once per challenge; a repeated one is ambiguous, and counts as absent.
        current.params.set(name, current.params.has(name) ? null : value);
      }
      i = skipElement(s, j);
      continue;
    }
    // A new challenge, whose scheme is `word`.
    const challenge: Challenge = { scheme: word.toLowerCase(), params: new Map() };
    list.push(challenge);
    current = challenge;
    i = j;
    if (j > start + word.length) {
      // A token68 right after the scheme ("Negotiate abc=="): the challenge has no parameters, and what
      // follows the next comma is a new challenge or nothing.
      let k = j;
      while (k < n && isToken68Char(s.charCodeAt(k))) k++;
      if (k > j) {
        while (k < n && s.charCodeAt(k) === EQUALS) k++;
        let after = k;
        while (after < n && isWsp(s.charCodeAt(after))) after++;
        if (after === n || s.charCodeAt(after) === COMMA) {
          i = after;
          current = undefined;
        }
      }
    }
  }
  return list;
}

/** A quoted-string starting at `s[start]` (a quote): its text, and the index after it; `undefined` if unterminated. */
function quotedString(s: string, start: number): [string | undefined, number] {
  let text = "";
  let k = start + 1;
  while (k < s.length) {
    const code = s.charCodeAt(k);
    if (code === QUOTE) return [text, k + 1];
    if (code === BACKSLASH) {
      if (k + 1 >= s.length) break;
      text += s.charAt(k + 1);
      k += 2;
      continue;
    }
    text += s.charAt(k);
    k++;
  }
  return [undefined, s.length];
}

/** The index of the next comma at or after `i` that is not inside a quoted string (or the end). */
function skipElement(s: string, i: number): number {
  let k = i;
  while (k < s.length) {
    const code = s.charCodeAt(k);
    if (code === COMMA) return k;
    if (code === QUOTE) {
      k = quotedString(s, k)[1];
      continue;
    }
    k++;
  }
  return s.length;
}

// ------------------------------------------------------------ refusals

const AUTH_ERROR_CODES: readonly string[] = [
  "unauthorized",
  "invalid_request",
  "invalid_token",
  "insufficient_scope",
  "temporarily_unavailable",
  "server_error",
];

function knownCode(value: unknown): AuthErrorCode | null {
  return typeof value === "string" && AUTH_ERROR_CODES.includes(value) ? (value as AuthErrorCode) : null;
}

/** The most of a body read to look for latticegate's JSON. Its own bodies are under 100 bytes. */
const MAX_BODY_BYTES = 8192;
/** The longest message kept. */
const MAX_MESSAGE_LENGTH = 512;

/** `{ error, message }` from a JSON body, without consuming the caller's body; `undefined` if it is not that. */
async function readJsonBody(response: Response): Promise<{ error: string; message: string } | undefined> {
  const type = (response.headers.get("content-type") ?? "").split(";")[0]?.trim().toLowerCase() ?? "";
  if (type !== "application/json" && !type.endsWith("+json")) return undefined;
  if (response.bodyUsed || response.body === null) return undefined;
  let text: string;
  try {
    const reader = response.clone().body?.getReader();
    if (reader === undefined) return undefined;
    const chunks: Uint8Array[] = [];
    let size = 0;
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_BODY_BYTES) {
        reader.cancel().catch(() => undefined);
        return undefined;
      }
      chunks.push(value);
    }
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return undefined;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return undefined;
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return undefined;
  const { error, message } = parsed as { error?: unknown; message?: unknown };
  if (typeof error !== "string" || typeof message !== "string") return undefined;
  // Printable characters only, and not too many: the message is the API's, and goes to logs.
  const shown = message.replace(/\p{Cc}/gu, "").slice(0, MAX_MESSAGE_LENGTH);
  return { error, message: shown };
}

/** `Retry-After` as seconds from now (RFC 9110, Section 10.2.3): delay-seconds or an HTTP-date; else `null`. */
function retryAfterSeconds(value: string | null): number | null {
  if (value === null) return null;
  const text = value.trim();
  if (/^\d{1,10}$/.test(text)) return Number(text);
  const date = Date.parse(text);
  if (Number.isNaN(date) || !/[A-Za-z]{3},? /.test(text)) return null;
  return Math.max(0, Math.ceil((date - Date.now()) / 1000));
}
