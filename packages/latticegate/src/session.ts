/**
 * Server-side sessions behind an opaque cookie: the browser holds a small
 * HMAC-protected reference (a 90-byte value); the session data, including
 * any post-quantum token, stays on the server.
 *
 * Why not put the token in the cookie? An ML-DSA-65 JWT is about 4.7 KB and
 * an ML-DSA-87 JWT about 6.5 KB; browsers only have to store 4096 bytes per
 * cookie (RFC 6265, Section 6.1) and may drop a larger one without an
 * error. Nothing in this module puts a token in a cookie.
 *
 * ```ts
 * import { createMemorySessionStore, createSessionManager } from "latticegate/session";
 *
 * const sessions = createSessionManager<{ userId: string; token: string }>({
 *   secret: process.env.SESSION_SECRET, // 32+ random bytes, base64url
 *   store: createMemorySessionStore(),   // development only
 * });
 * const { setCookie } = await sessions.create({ userId, token });
 * const session = await sessions.read(request); // null unless the cookie is genuine and current
 * ```
 *
 * The cookie is `__Host-session=v1.<id>.<tag>; Max-Age=…; Path=/; HttpOnly;
 * Secure; SameSite=Lax`: `<id>` is 32 bytes from `crypto.getRandomValues`,
 * `<tag>` the HMAC-SHA-256 under your secret (the first, if you list
 * several to rotate it) of
 * `"latticegate-session/v1" NUL <cookie name> NUL <id>`, checked with
 * `crypto.subtle.verify`, so a cookie of another manager (another name)
 * never verifies even with the same secret. The `__Host-` prefix makes
 * browsers refuse the cookie unless it is `Secure`, has `Path=/` and no
 * `Domain`, so another subdomain cannot set it. There is no option to drop
 * `HttpOnly` or `Secure`. Stores only ever see a SHA-256 hash of the ID and
 * the cookie name, so a copy of the store does not contain working cookies.
 *
 * HMAC-SHA-256 with a 256-bit key is a symmetric primitive. NIST IR 8547
 * (Section 4.1.3) says that approved symmetric primitives with at least 128
 * bits of classical security "are believed to meet the requirements of at
 * least Category 1 security"; on that basis the cookie does not carry an
 * ML-DSA signature (the section does not name HMAC: applying it to HMAC is
 * this project's reading).
 *
 * @module
 */

import "#platform";
import { configurationError, invalidArgument, LatticegateError } from "./errors.js";
import { base64url, cookieValues, fromBase64url, type RequestLike, randomBytes, webCrypto } from "./http.js";
import { json, knownOptions } from "./util.js";

export type { RequestLike } from "./http.js";

/** A session as the store keeps it. Plain JSON. Times are seconds since 1970. */
export interface StoredSession {
  readonly data: unknown;
  readonly createdAt: number;
  readonly expiresAt: number;
}

/**
 * Where sessions live. Implement it over Redis, a database or a key-value
 * service; every method is asynchronous. `id` is a store key (43 base64url
 * characters, a SHA-256 hash of the session ID and the cookie name), never
 * the ID in the cookie. `ttlSeconds` is the time until the session expires,
 * for stores that expire entries themselves. Values are JSON: store them as
 * text and parse them on `get`.
 *
 * What an implementation must guarantee: `add`, `replace` and `delete` are
 * each atomic (Redis `SET … NX EX`, `SET … XX EX` and `DEL`; SQL `INSERT`,
 * `UPDATE … WHERE id = ?` and `DELETE … WHERE id = ?` with their row
 * counts). With a store that implements `replace` as a read followed by a
 * write, an update that races a sign-out can bring the session back.
 */
export interface SessionStore {
  /** The session stored under `id`, or `null`/`undefined` if there is none (or it expired). */
  get(id: string): Promise<StoredSession | null | undefined>;
  /** Stores a new session; resolves `false`, and stores nothing, if `id` is taken. */
  add(id: string, session: StoredSession, ttlSeconds: number): Promise<boolean>;
  /** Replaces the session under `id` only if there is one; resolves `false`, and stores nothing, if there is none. */
  replace(id: string, session: StoredSession, ttlSeconds: number): Promise<boolean>;
  /** Deletes the session under `id`; resolves `true` if there was one. */
  delete(id: string): Promise<boolean>;
}

/** A session, as {@link SessionManager.read} returns it. Times are seconds since 1970. */
export interface Session<T = unknown> {
  /**
   * The session's key in the store (43 base64url characters). Safe to log:
   * it cannot be turned into a cookie. `update`, `rotate` and `destroy`
   * use it, so a copy of a session object works as well as the original.
   */
  readonly id: string;
  readonly data: T;
  readonly createdAt: number;
  /** The end of the absolute lifetime: the session is refused from this second on, whatever happens before. */
  readonly expiresAt: number;
}

/** A new session and the `Set-Cookie` header value that hands its reference to the browser. */
export interface IssuedSession<T = unknown> {
  readonly session: Session<T>;
  readonly setCookie: string;
}

/** A session secret: at least 32 random bytes, as base64url text or a `Uint8Array`. */
export type SessionSecret = string | Uint8Array;

/** Options for {@link createSessionManager}. */
export interface SessionManagerOptions {
  /**
   * The HMAC key: at least 32 random bytes, as a `Uint8Array` or as
   * base64url text (so `process.env.SESSION_SECRET` works as is). Make one
   * with `node -e "console.log(require('node:crypto').randomBytes(32).toString('base64url'))"`.
   *
   * To rotate it without signing anyone out, list several (at most
   * {@link MAX_SECRETS}): new cookies are signed with the first, and a
   * cookie verifies under any of them, in time that does not depend on
   * which one matched. Every entry must be at least 32 bytes.
   */
  readonly secret: SessionSecret | readonly (SessionSecret | undefined)[] | undefined;
  /** Where sessions are kept. {@link createMemorySessionStore} for development; Redis or a database in production. */
  readonly store: SessionStore;
  /** Cookie name after the `__Host-` prefix. Default `"session"` (cookie `__Host-session`). */
  readonly name?: string;
  /** Absolute lifetime in seconds. Default 28800 (eight hours); at least 60, at most 2592000 (30 days). */
  readonly maxAge?: number;
  /** `"Lax"` (default) or `"Strict"`. `"None"` is not offered. */
  readonly sameSite?: "Lax" | "Strict";
}

/** What {@link createSessionManager} returns. */
export interface SessionManager<T = unknown> {
  /** The cookie name, `__Host-` and the `name` option. */
  readonly cookieName: string;
  /** The cookie attributes after `Max-Age`: `"Path=/; HttpOnly; Secure; SameSite=Lax"`. */
  readonly cookieAttributes: string;
  /** The absolute lifetime in seconds. */
  readonly maxAge: number;
  /** A `Set-Cookie` header value that removes the session cookie. */
  readonly clearCookie: string;
  /** Starts a session for `data` (JSON) and returns the `Set-Cookie` header value for it. */
  create(data: T): Promise<IssuedSession<T>>;
  /**
   * The session the request's cookie refers to, or `null` when there is no
   * cookie, more than one, a forged or malformed one, an unknown or an
   * expired session. Never throws for anything the client sent.
   */
  read(request: RequestLike): Promise<Session<T> | null>;
  /**
   * Replaces the data of a session; the ID and the expiry stay. A conditional
   * write (`store.replace`): if the session has ended meanwhile (destroyed,
   * rotated, expired), nothing is written and it rejects with
   * `ERR_SESSION_GONE`, so an update racing a sign-out cannot bring the
   * session back. Answer that with {@link clearCookie} and a new sign-in.
   */
  update(session: Session<T>, data: T): Promise<Session<T>>;
  /**
   * Gives the session a new ID (and new data, if given); the expiry stays.
   * Call it whenever privileges change (sign-in, elevation, role change) and
   * send the new `setCookie`. The old ID is deleted first: of two concurrent
   * rotations of one session, exactly one succeeds; the other, and a
   * rotation of a session that has ended, rejects with `ERR_SESSION_GONE`.
   * If deleting fails,
   * nothing new is issued and the old ID may still be valid; if storing the
   * new session fails, neither ID is valid. Either way it rejects: answer
   * with {@link clearCookie} and ask the user to sign in again.
   */
  rotate(session: Session<T>, data?: T): Promise<IssuedSession<T>>;
  /**
   * Ends a session (or the session a request's cookie refers to) and returns
   * {@link clearCookie} for the response. Rejects only if the store cannot
   * delete it. Sign-out is idempotent: a session (object or cookie) that has
   * already ended, two concurrent sign-outs, no cookie or a forged one all
   * resolve with the clearing cookie, since the session is gone, which is
   * what was asked.
   */
  destroy(target: Session<T> | RequestLike): Promise<string>;
}

const VERSION = "v1";
/** Domain separation for the cookie tag and the store key (with the cookie name and the ID after it). */
const MAC_LABEL = "latticegate-session/v1";
const STORE_LABEL = "latticegate-session-store/v1";
const STORE_KEY = /^[A-Za-z0-9_-]{43}$/;
/** Browsers must store at least this many bytes per cookie, name and attributes included (RFC 6265, Section 6.1). */
export const COOKIE_LIMIT_BYTES = 4096;

const OPTIONS = ["secret", "store", "name", "maxAge", "sameSite"] as const;
/** The most secrets a manager verifies with: the current one and three earlier ones. */
export const MAX_SECRETS = 4;
const PATTERN_HINT =
  "the cookie holds only an opaque reference; put the token and anything else in the session data, which stays in the store on the server";
const HINTS: Readonly<Record<string, string>> = {
  secure: "the cookie is always Secure (the __Host- prefix requires it)",
  httpOnly: "the cookie is always HttpOnly: page scripts never need the session reference",
  httponly: "the cookie is always HttpOnly: page scripts never need the session reference",
  domain: "__Host- cookies have no Domain; the cookie belongs to this host only",
  path: "__Host- cookies have Path=/",
  cookieName: "did you mean name (the part after __Host-)?",
  ttl: "did you mean maxAge (seconds)?",
  expiresIn: "did you mean maxAge (seconds)?",
  lifetime: "did you mean maxAge (seconds)?",
  secrets: "did you mean secret? It takes one secret, or a list to rotate it: [newSecret, oldSecret]",
  key: "did you mean secret?",
  value: PATTERN_HINT,
  token: PATTERN_HINT,
  payload: PATTERN_HINT,
  cookieValue: PATTERN_HINT,
  stateless: PATTERN_HINT,
  encrypt: PATTERN_HINT,
};

const encoder = new TextEncoder();

/**
 * Creates a session manager. Checks the options at once and throws
 * `ERR_CONFIGURATION` with what to change.
 */
export function createSessionManager<T = unknown>(options: SessionManagerOptions): SessionManager<T> {
  if (typeof options !== "object" || options === null) {
    configurationError("createSessionManager needs { secret, store }");
  }
  knownOptions(options, OPTIONS, "options", "ERR_CONFIGURATION", HINTS);
  options = { ...options }; // one read of each option
  const secrets = secretList(options.secret);
  const store = options.store;
  if (
    typeof store !== "object" ||
    store === null ||
    typeof store.get !== "function" ||
    typeof store.add !== "function" ||
    typeof store.replace !== "function" ||
    typeof store.delete !== "function"
  ) {
    configurationError(
      "options.store must have get, add, replace and delete methods (add, replace and delete atomic: Redis SET NX, SET XX and DEL); " +
        "for development use createMemorySessionStore()",
    );
  }
  const name = options.name ?? "session";
  if (typeof name !== "string" || !/^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/.test(name)) {
    configurationError("options.name must be a cookie name: letters, digits and !#$%&'*+.^_`|~- only");
  }
  const maxAge = options.maxAge ?? 28_800;
  if (typeof maxAge !== "number" || !Number.isSafeInteger(maxAge) || maxAge < 60 || maxAge > 2_592_000) {
    configurationError(
      `options.maxAge must be whole seconds between 60 and 2592000 (30 days), got ${String(maxAge)}` +
        (typeof maxAge === "number" && maxAge > 2_592_000 ? " (seconds, not milliseconds)" : ""),
    );
  }
  const sameSite = options.sameSite ?? "Lax";
  if (sameSite !== "Lax" && sameSite !== "Strict") {
    configurationError('options.sameSite must be "Lax" or "Strict"; SameSite=None would send the cookie cross-site');
  }
  const cookieName = `__Host-${name}`;
  const cookieAttributes = `Path=/; HttpOnly; Secure; SameSite=${sameSite}`;
  const setCookieFor = (value: string, seconds: number): string => {
    const header = `${cookieName}=${value}; Max-Age=${seconds}; ${cookieAttributes}`;
    if (encoder.encode(header).length > COOKIE_LIMIT_BYTES) {
      throw new LatticegateError(
        "ERR_COOKIE_TOO_LARGE",
        `the Set-Cookie value would be ${encoder.encode(header).length} bytes; browsers only have to keep ${COOKIE_LIMIT_BYTES} ` +
          "per cookie (RFC 6265, Section 6.1) and may drop a larger one silently. Keep the cookie a small opaque " +
          "reference (a short name) and the token in the session data, on the server",
        "configuration",
      );
    }
    return header;
  };
  // The largest cookie this manager can produce, checked now rather than on the first sign-in.
  setCookieFor(`${VERSION}.${"x".repeat(43)}.${"x".repeat(43)}`, 2_592_000);
  const clearCookie = `${cookieName}=; Max-Age=0; ${cookieAttributes}`;

  const crypto = webCrypto();
  // One HMAC key per secret; the first signs. Each copy of a secret is wiped once imported.
  const keys = secrets.map((secret) => {
    const key = crypto.subtle
      .importKey("raw", secret, { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"])
      .finally(() => secret.fill(0));
    key.catch(() => undefined); // reported where it is awaited
    return key;
  });
  const signingKey = keys[0] as Promise<CryptoKey>;

  const nowSeconds = () => Math.floor(Date.now() / 1000);

  // The tag covers a label, the cookie name and the ID, so a cookie of
  // another manager (another name) or of another format version never
  // verifies here, even with the same secret.
  const macInput = (idText: string) => encoder.encode(`${MAC_LABEL}\0${cookieName}\0${idText}`);
  const tag = async (idText: string): Promise<Uint8Array> =>
    new Uint8Array(await crypto.subtle.sign("HMAC", await signingKey, macInput(idText)));
  const storeKey = async (idText: string): Promise<string> =>
    base64url(
      new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(`${STORE_LABEL}\0${cookieName}\0${idText}`))),
    );
  const handOut = (id: string, record: StoredSession): Session<T> =>
    Object.freeze({ id, data: record.data as T, createdAt: record.createdAt, expiresAt: record.expiresAt });
  const ttl = (record: StoredSession) => Math.max(1, record.expiresAt - nowSeconds());
  const usable = (stored: unknown): stored is StoredSession =>
    typeof stored === "object" &&
    stored !== null &&
    Number.isSafeInteger((stored as StoredSession).createdAt) &&
    Number.isSafeInteger((stored as StoredSession).expiresAt) &&
    "data" in stored &&
    (stored as StoredSession).expiresAt > nowSeconds();
  const issue = async (record: StoredSession): Promise<IssuedSession<T>> => {
    for (let attempt = 0; attempt < 3; attempt++) {
      const idText = base64url(randomBytes(32));
      const id = await storeKey(idText);
      if (!(await store.add(id, record, ttl(record)))) continue; // 256 random bits: only a broken store collides
      const value = `${VERSION}.${idText}.${base64url(await tag(idText))}`;
      return { session: handOut(id, record), setCookie: setCookieFor(value, record.expiresAt - nowSeconds()) };
    }
    throw new LatticegateError(
      "ERR_INTERNAL",
      "store.add refused three new random session IDs; check that add resolves true when it stores a new session",
      "internal",
    );
  };
  const ended = (what: string): never => {
    throw new LatticegateError(
      "ERR_SESSION_GONE",
      `${what}: this session has ended (expired, destroyed, or rotated to a new ID) and nothing was changed; ` +
        "answer with clearCookie and ask the user to sign in again (or start a new session with create())",
      "policy",
    );
  };
  /** The store key of a session object (or a copy of one) this manager handed out. */
  const keyOf = (session: unknown, what: string): string => {
    const id = typeof session === "object" && session !== null ? (session as { id?: unknown }).id : undefined;
    if (typeof id !== "string" || !STORE_KEY.test(id)) {
      return invalidArgument(
        `${what} takes a session that read(), create(), update() or rotate() returned (or a copy of one, with its id)`,
      );
    }
    return id;
  };
  /** The stored record of a session that is still current, from the store (the only authority on its times). */
  const current = async (id: string, what: string): Promise<StoredSession> => {
    const stored = await store.get(id);
    return usable(stored) ? stored : ended(what);
  };
  const record = (data: unknown, createdAt: number, expiresAt: number): StoredSession => {
    // One JSON copy: refuses what JSON cannot carry here rather than in the store, and the store gets what was checked.
    return { data: JSON.parse(json(data, "data")) as unknown, createdAt, expiresAt };
  };

  /** The store key of the session in the request's cookie, if the cookie is well formed and its tag verifies. */
  const authenticatedKey = async (request: RequestLike): Promise<string | null> => {
    const values = cookieValues(request, cookieName);
    if (values.length !== 1) return null;
    const value = values[0] ?? "";
    if (value.length !== 90) return null; // "v1." + 43 + "." + 43
    const parts = value.split(".");
    if (parts.length !== 3 || parts[0] !== VERSION) return null;
    const idText = parts[1] ?? "";
    const tagText = parts[2] ?? "";
    if (idText.length !== 43 || tagText.length !== 43) return null;
    // Canonical base64url only: decoders that ignore the spare bits of the
    // last character would accept several spellings of one value.
    const given = fromBase64url(tagText);
    if (fromBase64url(idText) === undefined || given === undefined) return null;
    // crypto.subtle.verify compares a tag without an early exit, and the tag
    // is checked under every secret, whichever matches: the time taken does
    // not say which secret signed the cookie (or whether an old one did).
    const input = macInput(idText);
    const results = await Promise.all(keys.map(async (key) => crypto.subtle.verify("HMAC", await key, given, input)));
    const ok = results.includes(true);
    return ok ? storeKey(idText) : null;
  };

  const manager: SessionManager<T> = {
    cookieName,
    cookieAttributes,
    maxAge,
    clearCookie,

    async create(data) {
      const now = nowSeconds();
      return issue(record(data, now, now + maxAge));
    },

    async read(request) {
      const id = await authenticatedKey(request);
      if (id === null) return null;
      const stored = await store.get(id);
      if (stored === null || stored === undefined) return null;
      if (!usable(stored)) {
        await store.delete(id); // expired, or not a session record
        return null;
      }
      return handOut(id, stored);
    },

    async update(session, data) {
      const id = keyOf(session, "update()");
      const stored = await current(id, "update()");
      const next = record(data, stored.createdAt, stored.expiresAt);
      // A conditional write: nothing is stored if the session ended since it was read.
      if (!(await store.replace(id, next, ttl(next)))) ended("update()");
      return handOut(id, next);
    },

    async rotate(session, data) {
      const id = keyOf(session, "rotate()");
      const stored = await current(id, "rotate()");
      // Delete first: only the rotation that deleted the old ID may issue a new one.
      if (!(await store.delete(id))) ended("rotate()");
      return issue(record(data === undefined ? stored.data : data, stored.createdAt, stored.expiresAt));
    },

    async destroy(target) {
      if (typeof target === "object" && target !== null && typeof (target as { id?: unknown }).id === "string") {
        // Sign-out is idempotent: a session that has already ended is what was asked for.
        await store.delete(keyOf(target, "destroy()"));
        return clearCookie;
      }
      // A request: whatever the client sent, signing out clears the cookie.
      const id = await authenticatedKey(target as RequestLike);
      if (id !== null) await store.delete(id);
      return clearCookie;
    },
  };
  return Object.freeze(manager);
}

const HOW =
  "Make one with: node -e \"console.log(require('node:crypto').randomBytes(32).toString('base64url'))\" " +
  "and keep it in your secret manager (SESSION_SECRET)";

/** The secrets as bytes (copies), the signing one first; every one checked. */
function secretList(secret: unknown): Uint8Array<ArrayBuffer>[] {
  if (!Array.isArray(secret)) return [secretBytes(secret, "options.secret")];
  if (secret.length === 0) {
    configurationError(`options.secret is an empty list: give at least one secret of 32 random bytes. ${HOW}`);
  }
  if (secret.length > MAX_SECRETS) {
    configurationError(
      `options.secret lists ${secret.length} secrets; at most ${MAX_SECRETS} (the current one and earlier ones still verifying). ` +
        "Remove a secret once the session lifetime (maxAge) has passed since the one after it started signing",
    );
  }
  const list: Uint8Array<ArrayBuffer>[] = [];
  try {
    for (const [index, entry] of secret.entries()) {
      if (entry === undefined && index > 0) {
        configurationError(
          `options.secret[${index}] is missing (undefined): if the rotation is over, remove it from the list; ` +
            "otherwise set it (an environment variable that is not set?)",
        );
      }
      const bytes = secretBytes(entry, `options.secret[${index}]`);
      list.push(bytes);
      const same = list.findIndex((other) => other !== bytes && sameBytes(other, bytes));
      if (same !== -1) {
        configurationError(
          `options.secret[${index}] is the same secret as options.secret[${same}]; list each secret once`,
        );
      }
    }
  } catch (error) {
    for (const bytes of list) bytes.fill(0); // the copies made so far
    throw error;
  }
  return list;
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, index) => byte === b[index]);
}

function secretBytes(secret: unknown, name: string): Uint8Array<ArrayBuffer> {
  let bytes: Uint8Array<ArrayBuffer> | undefined;
  if (secret === undefined || secret === "") {
    configurationError(`${name} is missing: it must be at least 32 random bytes. ${HOW}`);
  } else if (secret instanceof Uint8Array) {
    bytes = new Uint8Array(secret);
  } else if (typeof secret === "string") {
    bytes = fromBase64url(secret);
    if (bytes === undefined) {
      configurationError(`${name} must be base64url text (A-Z a-z 0-9 - _, no padding) or a Uint8Array. ${HOW}`);
    }
  } else {
    configurationError(`${name} must be base64url text or a Uint8Array (or a list of them, to rotate it). ${HOW}`);
  }
  const refuse = (why: string): never => {
    bytes?.fill(0); // the copy of a refused secret is wiped too
    return configurationError(`${name} ${why}. ${HOW}`);
  };
  if (bytes.length < 32) refuse(`is ${bytes.length} bytes; it must be at least 32 random bytes`);
  if (bytes.every((b) => b === bytes[0])) refuse("is the same byte repeated, which is not a secret");
  return bytes;
}

/** Options for {@link createMemorySessionStore}. */
export interface MemorySessionStoreOptions {
  /**
   * The most sessions kept. When the store is full, a new session ends the
   * oldest one, so a client that signs in in a loop cannot exhaust memory.
   * Default 10000.
   */
  readonly maxSessions?: number;
}

/**
 * A session store in this process's memory, **for development and tests
 * only**: it forgets every session when the process restarts and is not
 * shared between processes or servers. Use Redis, a database or your
 * platform's key-value store in production. Bounded: see
 * {@link MemorySessionStoreOptions.maxSessions}; anyone who can create
 * sessions (for example by signing in repeatedly) can therefore evict
 * everyone else's. Values are kept as JSON text, as a real store would.
 */
export function createMemorySessionStore(options?: MemorySessionStoreOptions): SessionStore {
  knownOptions(options, ["maxSessions"], "options", "ERR_CONFIGURATION");
  const maxSessions = options?.maxSessions ?? 10_000;
  if (!Number.isSafeInteger(maxSessions) || maxSessions < 1) {
    configurationError("options.maxSessions must be a whole number of at least 1");
  }
  const sessions = new Map<string, { readonly json: string; readonly expiresAt: number }>();
  const live = (id: string, now: number) => {
    const entry = sessions.get(id);
    if (entry !== undefined && entry.expiresAt <= now) {
      sessions.delete(id);
      return undefined;
    }
    return entry;
  };
  const put = (id: string, session: StoredSession, ttlSeconds: number, now: number) => {
    sessions.set(id, { json: JSON.stringify(session), expiresAt: now + ttlSeconds * 1000 });
  };
  // Every method runs to completion without awaiting, so each is atomic.
  return Object.freeze({
    async get(id: string) {
      const entry = live(id, Date.now());
      return entry === undefined ? null : (JSON.parse(entry.json) as StoredSession);
    },
    async add(id: string, session: StoredSession, ttlSeconds: number) {
      const now = Date.now();
      if (live(id, now) !== undefined) return false;
      if (sessions.size >= maxSessions) {
        for (const [key, entry] of sessions) if (entry.expiresAt <= now) sessions.delete(key);
      }
      // A Map iterates in insertion order: the first keys are the oldest sessions.
      for (const key of sessions.keys()) {
        if (sessions.size < maxSessions) break;
        sessions.delete(key);
      }
      put(id, session, ttlSeconds, now);
      return true;
    },
    async replace(id: string, session: StoredSession, ttlSeconds: number) {
      const now = Date.now();
      if (live(id, now) === undefined) return false;
      put(id, session, ttlSeconds, now);
      return true;
    },
    async delete(id: string) {
      const existed = live(id, Date.now()) !== undefined;
      sessions.delete(id);
      return existed;
    },
  });
}
