// Step 2: the session. The browser gets an opaque, HMAC-protected reference
// (about 90 bytes); the post-quantum token stays here, on the server.
//
// Why not put the token in the cookie? This example's ML-DSA-65 JWT is about
// 4.7 KB and its ML-DSA-87 JWT about 6.5 KB; browsers are only required to
// store 4096 bytes per cookie (RFC 6265, Section 6.1) and may drop a larger
// one without an error. NIST IR 8547 (October 2026), Section 4.1.3: approved
// symmetric primitives with at least 128 bits of classical security, such as
// HMAC-SHA-256 with a 256-bit key, "are believed to meet the requirements of
// at least Category 1 security" against quantum attack, so this cookie does
// not need a post-quantum signature.
//
// TEACHING EXAMPLE: the store is an in-process Map with a size cap. It
// forgets every session on restart and is not shared between server
// instances. Use Redis or a database in production.

import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";

/**
 * `__Host-` makes browsers refuse the cookie unless it is Secure, has
 * `Path=/` and no `Domain`, so a sibling subdomain cannot overwrite it.
 */
export const SESSION_COOKIE = "__Host-session";
/** Attributes of the session cookie (RFC 6265bis). */
export const SESSION_COOKIE_ATTRIBUTES = "Path=/; HttpOnly; Secure; SameSite=Lax";
const VERSION = "v1";

export interface Session {
  readonly subject: string;
  readonly createdAt: number;
  readonly expiresAt: number;
  /** The post-quantum access token. Never sent to the browser. */
  token: string;
  tokenExpiresAt: number;
}

export interface SessionStore {
  /** Stores a session and returns the cookie value that refers to it. */
  create(session: Omit<Session, "createdAt" | "expiresAt">): { cookieValue: string; session: Session };
  /** The session a cookie value refers to, or `null` if the value is forged, unknown or expired. */
  read(cookieValue: string | undefined): Session | null;
  destroy(cookieValue: string | undefined): void;
  readonly ttlSeconds: number;
}

/**
 * @param maxSessions When the store is full, signing in ends the oldest
 *   session, so a client that signs in in a loop cannot exhaust memory
 *   (each session holds a token of about 5 KB).
 */
export function createSessionStore(secret: Uint8Array, ttlSeconds = 15 * 60, maxSessions = 10_000): SessionStore {
  // Keyed by a hash of the session ID, so a dump of the store does not hand
  // out working cookie values.
  const sessions = new Map<string, Session>();
  const mac = (id: string) => createHmac("sha256", secret).update(`${VERSION}.${id}`).digest();
  const key = (id: string) => createHash("sha256").update(id).digest("base64url");

  /** The session ID inside a cookie value whose HMAC checks out. */
  const authenticatedId = (cookieValue: string | undefined): string | null => {
    const [version, id, tag, ...rest] = (cookieValue ?? "").split(".");
    if (version !== VERSION || id === undefined || tag === undefined || rest.length > 0 || id.length !== 43) {
      return null;
    }
    // Compare the encoded text, not decoded bytes: base64url decoders ignore
    // the spare bits of the last character, so decoding would accept several
    // spellings of one tag.
    const given = Buffer.from(tag);
    const expected = Buffer.from(mac(id).toString("base64url"));
    return given.length === expected.length && timingSafeEqual(given, expected) ? id : null;
  };

  return {
    ttlSeconds,
    create(data) {
      const now = Date.now();
      for (const [k, s] of sessions) if (s.expiresAt <= now) sessions.delete(k);
      // A Map iterates in insertion order: the first key is the oldest session.
      for (const k of sessions.keys()) {
        if (sessions.size < maxSessions) break;
        sessions.delete(k);
      }
      const id = randomBytes(32).toString("base64url"); // 256 bits from the OS
      const session: Session = { ...data, createdAt: now, expiresAt: now + ttlSeconds * 1000 };
      sessions.set(key(id), session);
      return { cookieValue: `${VERSION}.${id}.${mac(id).toString("base64url")}`, session };
    },
    read(cookieValue) {
      const id = authenticatedId(cookieValue);
      if (id === null) return null;
      const session = sessions.get(key(id));
      if (session === undefined) return null;
      if (session.expiresAt <= Date.now()) {
        sessions.delete(key(id));
        return null;
      }
      return session;
    },
    destroy(cookieValue) {
      const id = authenticatedId(cookieValue);
      if (id !== null) sessions.delete(key(id));
    },
  };
}

/** The `Set-Cookie` value that stores a session reference. */
export function sessionCookie(value: string, maxAgeSeconds: number): string {
  return `${SESSION_COOKIE}=${value}; Max-Age=${maxAgeSeconds}; ${SESSION_COOKIE_ATTRIBUTES}`;
}

/** The `Set-Cookie` value that removes it. */
export function clearedSessionCookie(): string {
  return `${SESSION_COOKIE}=; Max-Age=0; ${SESSION_COOKIE_ATTRIBUTES}`;
}

/** The session cookie's value in a request, if any. */
export function readSessionCookie(request: Request): string | undefined {
  for (const part of (request.headers.get("cookie") ?? "").split(";")) {
    const [name, ...value] = part.trim().split("=");
    if (name === SESSION_COOKIE) return value.join("=");
  }
  return undefined;
}
