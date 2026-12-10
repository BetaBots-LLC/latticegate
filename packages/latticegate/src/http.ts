/**
 * Internal helpers shared by `latticegate/jwks`, `latticegate/session`,
 * `latticegate/auth` and the framework adapters: reading headers from the
 * request shapes of Fetch, Node.js and the frameworks, bearer-token
 * extraction (RFC 6750, Section 2.1), cookies, canonical base64url, and
 * WebCrypto access. Not exported by the package.
 *
 * @module
 */

import { LatticegateError } from "./errors.js";

/** A header map as Node.js and most frameworks hand it out (lowercase names). */
export interface HeaderRecord {
  readonly [name: string]: string | readonly string[] | undefined;
}

/**
 * What the request-reading functions accept: a Fetch API `Request` or
 * `Headers` (Hono, TanStack Start, Cloudflare Workers, Deno, Bun), a
 * Node.js `IncomingMessage` or anything with its `headers` and
 * `headersDistinct` (Express, Fastify's `request.raw`), or a plain header
 * object.
 */
export type RequestLike =
  | Request
  | Headers
  | {
      readonly headers: HeaderRecord | Headers;
      /** Node.js 18.3+: every value of every header, duplicates kept. */
      readonly headersDistinct?: { readonly [name: string]: readonly string[] | undefined };
    }
  | HeaderRecord;

function isHeaders(value: unknown): value is Headers {
  return typeof Headers !== "undefined" && value instanceof Headers;
}

function isRequest(value: unknown): value is Request {
  return typeof Request !== "undefined" && value instanceof Request;
}

/**
 * Every value of header `name` (lowercase) in `input`, one entry per field
 * where the request shape keeps fields apart (Node.js `headersDistinct`,
 * arrays in a header object). A Fetch `Headers` object joins repeated
 * fields with ", ", so there they arrive as one value.
 */
export function headerValues(input: RequestLike, name: string): string[] {
  if (isRequest(input)) return single(input.headers.get(name));
  if (isHeaders(input)) return single(input.get(name));
  if (typeof input !== "object" || input === null) {
    throw new LatticegateError(
      "ERR_INVALID_ARGUMENT",
      "request must be a Fetch API Request or Headers, a Node.js request (req), or a header object",
      "argument",
    );
  }
  const node = input as { headers?: unknown; headersDistinct?: unknown };
  if (typeof node.headers === "object" && node.headers !== null) {
    const distinct = node.headersDistinct as { readonly [name: string]: readonly string[] | undefined } | undefined;
    const values = typeof distinct === "object" && distinct !== null ? distinct[name] : undefined;
    if (Array.isArray(values)) return values.filter((value): value is string => typeof value === "string");
    if (isHeaders(node.headers)) return single(node.headers.get(name));
    return fromRecord(node.headers as HeaderRecord, name);
  }
  return fromRecord(input as HeaderRecord, name);
}

function single(value: string | null): string[] {
  return value === null ? [] : [value];
}

function fromRecord(record: HeaderRecord, name: string): string[] {
  const values: string[] = [];
  for (const [key, value] of Object.entries(record)) {
    if (key.toLowerCase() !== name) continue;
    if (typeof value === "string") values.push(value);
    else if (Array.isArray(value)) for (const item of value) if (typeof item === "string") values.push(item);
  }
  return values;
}

// Everything below runs on request-controlled text. It scans each value once,
// left to right, with indexes: no regular expression that can backtrack, and
// no search that restarts from the same position, so the work is linear in
// the length of the header.

/**
 * The longest `Authorization` value read at all: the longest token
 * `jwt.verify` accepts (16,384 bytes) plus room for the scheme and spaces.
 * A longer value is refused before any other work.
 */
export const MAX_AUTHORIZATION_LENGTH = 16_384 + 64;

const SP = 0x20;
const HTAB = 0x09;
const isWsp = (code: number) => code === SP || code === HTAB;
/** RFC 9110, Section 5.5: a field value is visible ASCII, space and tab. */
const isFieldChar = (code: number) => code === HTAB || (code >= 0x20 && code <= 0x7e);
/** RFC 6750, Section 2.1: the characters of a `b64token` before its padding. */
const isB64TokenChar = (code: number) =>
  (code >= 0x30 && code <= 0x39) || // 0-9
  (code >= 0x41 && code <= 0x5a) || // A-Z
  (code >= 0x61 && code <= 0x7a) || // a-z
  code === 0x2d || // -
  code === 0x2e || // .
  code === 0x5f || // _
  code === 0x7e || // ~
  code === 0x2b || // +
  code === 0x2f; // /
/** RFC 9110, Section 5.6.2: `tchar`, the characters of an auth-scheme. */
const isTokenChar = (code: number) =>
  (code >= 0x30 && code <= 0x39) ||
  (code >= 0x41 && code <= 0x5a) ||
  (code >= 0x61 && code <= 0x7a) ||
  "!#$%&'*+.^_`|~-".includes(String.fromCharCode(code));

/** `b64token = 1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"="`, in one pass. */
function isB64Token(text: string): boolean {
  let i = 0;
  while (i < text.length && isB64TokenChar(text.charCodeAt(i))) i++;
  if (i === 0) return false;
  while (i < text.length && text.charCodeAt(i) === 0x3d) i++;
  return i === text.length;
}

/**
 * Whether a second `Bearer` credential follows a comma in `value`: the word
 * `Bearer`, after spaces and tabs, then whitespace, a comma or the end
 * (not `Bearer=`, an auth-param of another scheme's credential). What a
 * Fetch `Headers` makes of two Authorization fields. One pass; the
 * whitespace after each comma is skipped once.
 */
function hasSecondBearer(value: string): boolean {
  for (let comma = value.indexOf(","); comma !== -1; comma = value.indexOf(",", comma + 1)) {
    let k = comma + 1;
    while (k < value.length && isWsp(value.charCodeAt(k))) k++;
    if (
      value.slice(k, k + 6).toLowerCase() === "bearer" &&
      (k + 6 === value.length || isWsp(value.charCodeAt(k + 6)) || value.charCodeAt(k + 6) === 0x2c)
    ) {
      return true;
    }
    comma = Math.max(comma, k - 1);
  }
  return false;
}

function malformed(why: string): LatticegateError {
  return new LatticegateError(
    "ERR_BEARER_MALFORMED",
    `${why}; the client must send exactly one Authorization: Bearer <token> header (RFC 6750, Section 2.1)`,
    "request",
  );
}

function multiple(why: string): LatticegateError {
  return new LatticegateError(
    "ERR_BEARER_MULTIPLE",
    `${why}; the client must send exactly one Authorization: Bearer <token> header (RFC 6750, Section 3.1, invalid_request)`,
    "request",
  );
}

/**
 * The bearer token of a request (RFC 6750, Section 2.1; RFC 9110,
 * Sections 5.3, 5.4, 5.5 and 11.6.2): from the Authorization header only,
 * never from the URL or the body. The same rules, checked in the same
 * order, as the Rust core `latticegate-tower` (which the Python package
 * uses) and the Go middleware:
 *
 * 1. no header field: `ERR_BEARER_MISSING`; more than one:
 *    `ERR_BEARER_MULTIPLE`;
 * 2. a value longer than {@link MAX_AUTHORIZATION_LENGTH}: `ERR_JWT_TOO_LARGE`,
 *    before any other work, as `jwt.verify` answers a token over its limit;
 * 3. bytes other than visible ASCII, space and tab: `ERR_BEARER_MALFORMED`;
 * 4. a comma followed, after spaces and tabs, by the word `Bearer` and then
 *    whitespace, a comma or the end (two credentials, as two header fields
 *    joined by a comma make): `ERR_BEARER_MULTIPLE`;
 * 5. another scheme: `ERR_BEARER_MISSING`;
 * 6. a tab before the token, `Bearer` without a token, whitespace inside the
 *    token, a character outside `b64token`: `ERR_BEARER_MALFORMED`.
 *
 * The scheme is matched case-insensitively and followed by one or more
 * spaces.
 */
export function bearerToken(input: RequestLike): string {
  const values = headerValues(input, "authorization");
  if (values.length === 0) {
    throw new LatticegateError(
      "ERR_BEARER_MISSING",
      "the request has no Authorization header; the client must send Authorization: Bearer <token>",
      "request",
    );
  }
  if (values.length > 1) throw multiple(`the request has ${values.length} Authorization headers`);
  const raw = values[0] ?? "";
  if (raw.length > MAX_AUTHORIZATION_LENGTH) {
    throw new LatticegateError(
      "ERR_JWT_TOO_LARGE",
      `the Authorization header is ${raw.length} characters, more than a token of at most 16384 bytes needs; the client must send the compact token as issued`,
      "malformed",
    );
  }
  for (let i = 0; i < raw.length; i++) {
    if (!isFieldChar(raw.charCodeAt(i))) {
      throw malformed("the Authorization header contains bytes that are not visible ASCII");
    }
  }
  let start = 0;
  let end = raw.length;
  while (start < end && isWsp(raw.charCodeAt(start))) start++;
  while (end > start && isWsp(raw.charCodeAt(end - 1))) end--;
  const value = raw.slice(start, end);
  if (hasSecondBearer(value)) throw multiple("the Authorization header carries more than one credential");
  let schemeEnd = 0;
  while (schemeEnd < value.length && !isWsp(value.charCodeAt(schemeEnd))) schemeEnd++;
  const scheme = value.slice(0, schemeEnd);
  if (scheme.toLowerCase() !== "bearer") {
    let printable = scheme.length > 0;
    for (let i = 0; i < scheme.length && printable; i++) printable = isTokenChar(scheme.charCodeAt(i));
    throw new LatticegateError(
      "ERR_BEARER_MISSING",
      `the Authorization header uses the ${printable ? JSON.stringify(scheme.slice(0, 20)) : "unreadable"} scheme; this API accepts only Authorization: Bearer <token>`,
      "request",
    );
  }
  let tokenStart = schemeEnd;
  while (tokenStart < value.length && value.charCodeAt(tokenStart) === SP) tokenStart++;
  if (tokenStart < value.length && value.charCodeAt(tokenStart) === HTAB) {
    throw malformed("a tab separates Bearer from the token");
  }
  const token = value.slice(tokenStart);
  if (token === "") throw malformed("the Authorization header says Bearer but carries no token");
  for (let i = 0; i < token.length; i++) {
    if (isWsp(token.charCodeAt(i))) throw malformed("the bearer token contains whitespace");
  }
  if (!isB64Token(token)) throw malformed("the bearer token contains a character outside the b64token syntax");
  return token;
}

/** `text[start, end)` without leading and trailing spaces and tabs. */
function trimmed(text: string, start: number, end: number): string {
  let a = start;
  let b = end;
  while (a < b && isWsp(text.charCodeAt(a))) a++;
  while (b > a && isWsp(text.charCodeAt(b - 1))) b--;
  return text.slice(a, b);
}

/**
 * The values of cookie `name` in the request's Cookie header(s), strictly:
 * pairs are separated by `;` only (RFC 6265, Section 4.2.1; servers join
 * HTTP/2 cookie crumbs with "; "), so a comma, a quote or an `=` inside
 * another cookie's value stays in that value. Names are compared exactly
 * (case-sensitively), after removing the spaces and tabs around them; a pair
 * without `=` has no name and is ignored; values are taken as they are,
 * without unquoting. One pass over each header.
 */
export function cookieValues(input: RequestLike, name: string): string[] {
  const found: string[] = [];
  for (const header of headerValues(input, "cookie")) {
    let start = 0;
    while (start <= header.length) {
      let end = header.indexOf(";", start);
      if (end === -1) end = header.length;
      const equals = header.slice(start, end).indexOf("=");
      if (equals !== -1 && trimmed(header, start, start + equals) === name) {
        found.push(trimmed(header, start + equals + 1, end));
      }
      start = end + 1;
    }
  }
  return found;
}

const B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const B64URL_INDEX = new Map([...B64URL].map((char, index) => [char, index]));

/** Base64url without padding (RFC 4648, Section 5). */
export function base64url(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const chunk = bytes.subarray(i, i + 3);
    const n = ((chunk[0] ?? 0) << 16) | ((chunk[1] ?? 0) << 8) | (chunk[2] ?? 0);
    const chars = chunk.length + 1; // 1 byte -> 2 characters, 2 -> 3, 3 -> 4
    for (let c = 0; c < chars; c++) out += B64URL.charAt((n >> (18 - 6 * c)) & 63);
  }
  return out;
}

/**
 * Decodes canonical base64url without padding, or returns `undefined`.
 * Canonical means the unused low bits of the last character are zero, so
 * every byte string has exactly one accepted spelling.
 */
export function fromBase64url(text: string): Uint8Array<ArrayBuffer> | undefined {
  if (text.length % 4 === 1) return undefined;
  const out = new Uint8Array(Math.floor((text.length * 3) / 4));
  let bits = 0;
  let value = 0;
  let o = 0;
  for (const char of text) {
    const index = B64URL_INDEX.get(char);
    if (index === undefined) return undefined;
    value = ((value << 6) | index) & 0xffff; // at most 13 bits are pending at any time
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (value >> bits) & 0xff;
    }
  }
  if ((value & ((1 << bits) - 1)) !== 0) return undefined;
  return out;
}

/** `globalThis.crypto`, or an `ERR_RANDOM_SOURCE` error that says what is missing. */
export function webCrypto(): Crypto {
  const crypto = globalThis.crypto;
  if (crypto === undefined || typeof crypto.getRandomValues !== "function" || crypto.subtle === undefined) {
    throw new LatticegateError(
      "ERR_RANDOM_SOURCE",
      "WebCrypto (globalThis.crypto with getRandomValues and subtle) is not available; use Node.js 20 or later, Deno, Bun, Cloudflare Workers or a browser",
      "random",
    );
  }
  return crypto;
}

/** `n` random bytes from `crypto.getRandomValues`. */
export function randomBytes(n: number): Uint8Array<ArrayBuffer> {
  const crypto = webCrypto();
  try {
    return crypto.getRandomValues(new Uint8Array(n));
  } catch (error) {
    throw new LatticegateError(
      "ERR_RANDOM_SOURCE",
      "crypto.getRandomValues failed; nothing was generated and there is no fallback. On Cloudflare Workers, call this inside a request handler",
      "random",
      { cause: error },
    );
  }
}

/** JWK members that hold private or symmetric key material (RFC 7518, Section 6; RFC 9964, Section 3). */
export const PRIVATE_MEMBERS: readonly string[] = Object.freeze(["priv", "d", "p", "q", "dp", "dq", "qi", "oth", "k"]);

/** The first private member of a JWK-shaped object, or `undefined`. */
export function privateMember(key: unknown): string | undefined {
  if (typeof key !== "object" || key === null) return undefined;
  if ((key as { kty?: unknown }).kty === "oct") return "kty: oct";
  return PRIVATE_MEMBERS.find((member) => Object.hasOwn(key, member));
}

/**
 * The message for a signing key that is not configured: where it goes, and
 * how to make one without printing the private key (the command of the
 * README's first step, which writes a new owner-only file).
 */
export function missingKeyMessage(what: string, variable: string): string {
  return (
    `options.key is missing: pass ${what} (for example process.env.${variable}, holding the JSON of a private JWK ` +
    "from your secret manager). To make one in a new file only you can read (the private key is not printed):\n" +
    "  node -e \"import('latticegate').then(async ({ jwk }) => require('node:fs').writeFileSync('issuer.jwk', " +
    "JSON.stringify(await jwk.generate()) + '\\n', { flag: 'wx', mode: 0o600 }))\"\n" +
    `or latticegate keygen --out issuer.jwk; then move the file's content into your secret manager as ${variable} ` +
    "and delete the file."
  );
}

/** A JSON response for a failure description (the adapters for Fetch-based frameworks use it). */
export function jsonResponse(status: number, headers: Readonly<Record<string, string>>, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...headers, "content-type": "application/json; charset=utf-8" },
  });
}
