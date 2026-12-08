/**
 * Verification of an identity provider's classical tokens (RS256, ES256,
 * EdDSA), for `latticegate/exchange` only: the one place where this package
 * accepts a quantum-vulnerable signature, so that it can exchange the
 * provider's token for a post-quantum one. Not exported by the package.
 *
 * Signatures are verified with WebCrypto (`crypto.subtle`) and nothing else:
 * RSASSA-PKCS1-v1_5 with SHA-256 for RS256 (RFC 7518, Section 3.3), ECDSA on
 * P-256 with SHA-256 for ES256 (RFC 7518, Section 3.4), Ed25519 for EdDSA
 * (RFC 8037, Section 3.1). The JOSE envelope is checked here, strictly and in
 * time linear in the token's length, without regular expressions: exactly
 * three canonical base64url parts, a size limit before any work, `alg` from
 * the configured allow-list only (`none` and HMAC never), no `crit`, no `b64`,
 * keys from the provider's JWK Set only (a `jwk`, `jku`, `x5u` or `x5c` in the
 * header is never used), duplicate JSON member names refused.
 *
 * The keys live in a key set made with {@link createClassicalKeySet}: the same
 * cache as `createRemoteJwkSet`, but never registered as a key source of
 * `jwt.verify`, which refuses it by name (see `isClassicalKeySource`).
 *
 * @module
 */

import { LatticegateError } from "./errors.js";
import { fromBase64url, PRIVATE_MEMBERS, privateMember, webCrypto } from "./http.js";
import { createKeyCache, invalid, type KeyCache, type KeyCacheOptions, MAX_JWKS_KEYS } from "./keycache.js";
import { markClassical } from "./keysource.js";

/** The classical JWS algorithms an exchange can accept from a provider. All are quantum-vulnerable. */
export type ClassicalAlgorithm = "RS256" | "ES256" | "EdDSA";

/** Every {@link ClassicalAlgorithm}. */
export const CLASSICAL_ALGORITHMS: readonly ClassicalAlgorithm[] = Object.freeze(["RS256", "ES256", "EdDSA"]);

/** The longest provider token accepted, in bytes, checked before any other work (as `jwt.verify`'s default). */
export const MAX_UPSTREAM_TOKEN_LENGTH = 16_384;
/** RSA moduli outside these bounds are refused: under 2048 bits is too weak (NIST SP 800-131A), over 8192 too slow. */
export const MIN_RSA_BITS = 2048;
export const MAX_RSA_BITS = 8192;
/** The longest `sub` copied into a minted token. */
const MAX_SUBJECT_LENGTH = 512;
/** The most entries an `aud` array may have. */
const MAX_AUDIENCES = 64;
/** The deepest JSON nesting accepted in a header, a payload or a JWK Set. */
const MAX_JSON_DEPTH = 32;

/** One usable key of a provider's set. */
export interface ClassicalKey {
  readonly kid: string | undefined;
  readonly alg: ClassicalAlgorithm;
  readonly key: CryptoKey;
  /** The length of a valid signature in bytes (the modulus length for RSA, 64 otherwise). */
  readonly signatureLength: number;
}

/** A validated provider key set. */
export interface ClassicalSnapshot {
  readonly keys: readonly ClassicalKey[];
}

/**
 * What the rules of a provider say about a token's audience: the claim read
 * (`aud`; `azp` for Clerk; `client_id` for Amazon Cognito and WorkOS access
 * tokens, which have no `aud`), the accepted values, and what to add to the
 * refusal of a token without the claim or with another value.
 */
export interface AudienceRule {
  readonly claim: "aud" | "azp" | "client_id";
  readonly values: readonly string[];
  readonly missingHint?: string;
  readonly mismatchHint?: string;
}

/** The rules a provider token is verified against. */
export interface ClassicalPolicy {
  /** The exact `iss`. */
  readonly issuer: string;
  readonly algorithms: readonly ClassicalAlgorithm[];
  /** Accepted `typ` values, lower case, without an `application/` prefix. */
  readonly types: readonly string[];
  /** Whether a token without `typ` is accepted. */
  readonly typeOptional: boolean;
  readonly audience: AudienceRule;
  /** Seconds of clock skew allowed for `exp`, `nbf` and `iat`. */
  readonly clockTolerance: number;
  /** Added to the message that refuses an HMAC (`HS*`) token. */
  readonly hmacHint?: string;
  /** Other issuers of the same provider, each with what to add to the refusal of a token whose `iss` is exactly it. */
  readonly issuerHints?: readonly (readonly [issuer: string, hint: string])[];
  /**
   * Time claims the provider's tokens must carry, each a NumericDate not later
   * than now plus the clock tolerance (Firebase's `auth_time`), with the
   * message that refuses a token without it.
   */
  readonly pastTimes?: readonly { readonly claim: string; readonly missing: string }[];
  /** What the provider is called in messages ("Clerk", "the provider"). */
  readonly provider: string;
}

/** `message`, with `. hint` after it when there is a hint. */
function hinted(message: string, hint: string | undefined): string {
  return hint === undefined ? message : `${message}. ${hint}`;
}

/** A verified provider token. */
export interface ClassicalResult {
  readonly header: Readonly<Record<string, unknown>>;
  readonly claims: Readonly<Record<string, unknown>>;
  readonly algorithm: ClassicalAlgorithm;
  readonly keyId: string | null;
  readonly subject: string;
  readonly expiresAt: number;
  /** The `sub` of the party acting for the subject (the token's `act` claim), if any. */
  readonly actor: string | undefined;
}

const encoder = new TextEncoder();
// ignoreBOM: a byte order mark stays in the text, where the JSON scan refuses it.
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function fail(code: Parameters<typeof jwtError>[0], message: string): never {
  throw jwtError(code, message);
}

function jwtError(
  code:
    | "ERR_JWT_TOO_LARGE"
    | "ERR_JWT_MALFORMED"
    | "ERR_JWT_ALGORITHM_NOT_ALLOWED"
    | "ERR_JWT_CRITICAL_HEADER"
    | "ERR_JWT_UNENCODED_PAYLOAD"
    | "ERR_JWT_TYPE_MISMATCH"
    | "ERR_JWT_INVALID_CLAIM"
    | "ERR_JWT_MISSING_CLAIM"
    | "ERR_JWT_UNKNOWN_ISSUER"
    | "ERR_JWT_KEY_NOT_FOUND"
    | "ERR_JWT_AMBIGUOUS_KEY"
    | "ERR_JWT_SIGNATURE_INVALID"
    | "ERR_JWT_EXPIRED"
    | "ERR_JWT_NOT_YET_VALID"
    | "ERR_JWT_ISSUED_IN_FUTURE"
    | "ERR_JWT_AUDIENCE_MISMATCH",
  message: string,
): LatticegateError {
  const kind =
    code === "ERR_JWT_SIGNATURE_INVALID"
      ? "signature"
      : code === "ERR_JWT_TOO_LARGE" || code === "ERR_JWT_MALFORMED" || code === "ERR_JWT_INVALID_CLAIM"
        ? "malformed"
        : "policy";
  return new LatticegateError(code, message, kind);
}

/**
 * Whether a UTF-16 code unit may appear in an error message: not a C0 or C1
 * control character, DEL, a quote or a backslash, a line or paragraph
 * separator, or a bidirectional control (U+061C, U+200E, U+200F, U+202A to
 * U+202E, U+2066 to U+2069), so a value from a token can neither forge a log
 * line nor reorder one. The Rust crate's `quote` drops the same.
 */
function shownInMessages(c: number): boolean {
  return !(
    c < 0x20 ||
    (c >= 0x7f && c <= 0x9f) ||
    c === 0x22 ||
    c === 0x5c ||
    c === 0x2028 ||
    c === 0x2029 ||
    c === 0x061c ||
    c === 0x200e ||
    c === 0x200f ||
    (c >= 0x202a && c <= 0x202e) ||
    (c >= 0x2066 && c <= 0x2069)
  );
}

/**
 * A string from a token, for an error message: at most 64 characters, control
 * characters, quotes, line separators and bidirectional controls left out, so a
 * message never carries a token or anything that could forge or reorder a log
 * line. One pass, no regular expression.
 */
export function quote(value: unknown): string {
  if (typeof value !== "string") return typeof value;
  let out = "";
  for (let i = 0; i < value.length && out.length < 64; i++) {
    if (shownInMessages(value.charCodeAt(i))) out += value[i];
  }
  return `"${out}${value.length > 64 ? "…" : ""}"`;
}

// ------------------------------------------------------------------ JSON

/**
 * Parses `text` as one JSON object, refusing duplicate member names at any
 * depth (RFC 7515, Section 5.2 and RFC 7519, Section 4 let a parser refuse
 * them; JSON.parse would keep the last one silently) and nesting deeper than
 * {@link MAX_JSON_DEPTH}. The scan visits each character a bounded number of
 * times; member names with escapes are decoded once each. Returns `undefined`
 * for anything that is not such an object.
 */
export function parseJsonObject(text: string): Record<string, unknown> | undefined {
  if (!scan(text)) return undefined;
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return undefined;
  }
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

/** Whether `text` is a JSON object without duplicate member names, within the depth limit (values are checked by JSON.parse). */
function scan(text: string): boolean {
  let i = 0;
  const n = text.length;
  const ws = () => {
    while (i < n) {
      const c = text.charCodeAt(i);
      if (c !== 0x20 && c !== 0x09 && c !== 0x0a && c !== 0x0d) break;
      i++;
    }
  };
  /** Reads a string at `i` (which is a quote); returns its decoded value, or undefined. */
  const string = (): string | undefined => {
    const start = i;
    let escaped = false;
    i++;
    while (i < n) {
      const c = text.charCodeAt(i);
      if (c === 0x22) {
        i++;
        const raw = text.slice(start, i);
        if (!escaped) return raw.slice(1, -1);
        try {
          return JSON.parse(raw) as string;
        } catch {
          return undefined;
        }
      }
      if (c < 0x20) return undefined;
      if (c === 0x5c) {
        escaped = true;
        i += 2;
        continue;
      }
      i++;
    }
    return undefined;
  };
  const value = (depth: number): boolean => {
    if (depth > MAX_JSON_DEPTH) return false;
    ws();
    if (i >= n) return false;
    const c = text.charCodeAt(i);
    if (c === 0x7b) {
      // {
      i++;
      const names = new Set<string>();
      ws();
      if (text.charCodeAt(i) === 0x7d) {
        i++;
        return true;
      }
      for (;;) {
        ws();
        if (text.charCodeAt(i) !== 0x22) return false;
        const name = string();
        if (name === undefined || names.has(name)) return false;
        names.add(name);
        ws();
        if (text.charCodeAt(i) !== 0x3a) return false;
        i++;
        if (!value(depth + 1)) return false;
        ws();
        const next = text.charCodeAt(i);
        i++;
        if (next === 0x7d) return true;
        if (next !== 0x2c) return false;
      }
    }
    if (c === 0x5b) {
      // [
      i++;
      ws();
      if (text.charCodeAt(i) === 0x5d) {
        i++;
        return true;
      }
      for (;;) {
        if (!value(depth + 1)) return false;
        ws();
        const next = text.charCodeAt(i);
        i++;
        if (next === 0x5d) return true;
        if (next !== 0x2c) return false;
      }
    }
    if (c === 0x22) return string() !== undefined;
    // A number or a literal: its characters; JSON.parse checks the grammar.
    const start = i;
    while (i < n) {
      const d = text.charCodeAt(i);
      const numberish = (d >= 0x30 && d <= 0x39) || d === 0x2d || d === 0x2b || d === 0x2e;
      const letter = d >= 0x61 && d <= 0x7a; // true, false, null, and the e of an exponent
      if (!numberish && !letter && d !== 0x45) break;
      i++;
    }
    return i > start;
  };
  ws();
  if (text.charCodeAt(i) !== 0x7b) return false;
  if (!value(0)) return false;
  ws();
  return i === n;
}

// ------------------------------------------------------------------ keys

/**
 * A key set for a provider's classical keys: the cache of
 * `createRemoteJwkSet` (single flight, cool-down, `maxAge`, fail closed, size
 * limits, https only) with a validator that keeps only keys of `algorithms`.
 * The returned object is marked so that `jwt.verify` and `latticegate/auth`
 * refuse it.
 */
export function createClassicalKeySet(
  url: string,
  options: KeyCacheOptions | undefined,
  algorithms: readonly ClassicalAlgorithm[],
  emptyHint: string,
): KeyCache<ClassicalSnapshot> {
  const cache = createKeyCache<ClassicalSnapshot>(url, options, (text, shown) =>
    validateClassicalSet(text, shown, algorithms, emptyHint),
  );
  markClassical(cache);
  return cache;
}

/**
 * Validates a provider's JWK Set: refused whole if it is not a JSON object
 * with a `keys` array of at most {@link MAX_JWKS_KEYS} entries, has duplicate
 * member names, contains private or symmetric key material anywhere, or two
 * usable keys with one `kid`. Entries that do not fit (another `kty`, curve or
 * `alg`, `use` other than `sig`, `key_ops` without `verify`, an RSA modulus
 * outside 2048 to 8192 bits, an exponent other than 65537, a coordinate of the
 * wrong length, an encoding that is not canonical base64url) are skipped, and
 * a set left without a usable key is refused.
 */
export async function validateClassicalSet(
  text: string,
  href: string,
  algorithms: readonly ClassicalAlgorithm[],
  emptyHint: string,
): Promise<ClassicalSnapshot> {
  const parsed = parseJsonObject(text);
  if (parsed === undefined) {
    throw invalid(href, "is not a JSON object (or repeats a member name, or nests deeper than 32 levels)");
  }
  const entries = parsed.keys;
  if (!Array.isArray(entries)) throw invalid(href, 'has no "keys" array');
  if (entries.length > MAX_JWKS_KEYS) {
    throw invalid(href, `has ${entries.length} keys, more than the ${MAX_JWKS_KEYS} accepted`);
  }
  for (const [index, entry] of entries.entries()) {
    const secret = privateMember(entry);
    if (secret !== undefined) {
      throw invalid(
        href,
        `contains private or symmetric key material (keys[${index}], ${secret}). The provider is publishing a secret: ` +
          "treat that key as compromised and report it to the provider. The whole set is refused",
      );
    }
  }
  const keys: ClassicalKey[] = [];
  const skipped: string[] = [];
  for (const [index, entry] of entries.entries()) {
    const result = await importClassicalKey(entry, algorithms);
    if (typeof result === "string") skipped.push(`keys[${index}]: ${result}`);
    else keys.push(result);
  }
  const kids = new Set<string>();
  for (const key of keys) {
    if (key.kid === undefined) continue;
    if (kids.has(key.kid)) {
      throw invalid(href, `has two usable keys with the kid ${quote(key.kid)}; a key ID must name one key`);
    }
    kids.add(key.kid);
  }
  if (keys.length === 0) {
    throw invalid(
      href,
      `has no usable ${algorithms.join(" or ")} public key (${entries.length === 0 ? "it is empty" : skipped.join("; ")}). ${emptyHint}`,
    );
  }
  return Object.freeze({ keys: Object.freeze(keys) });
}

/** The canonical base64url bytes of member `name` of `jwk`, or undefined. */
function member(jwk: Record<string, unknown>, name: string): Uint8Array<ArrayBuffer> | undefined {
  const value = jwk[name];
  return typeof value === "string" ? fromBase64url(value) : undefined;
}

/** A big-endian byte string as a BigInt. */
function bigEndian(bytes: Uint8Array): bigint {
  let n = 0n;
  for (const byte of bytes) n = (n << 8n) | BigInt(byte);
  return n;
}

/** `base` to the power `exponent`, modulo `modulus` (square and multiply; public values only). */
function power(base: bigint, exponent: bigint, modulus: bigint): bigint {
  let result = 1n;
  let b = ((base % modulus) + modulus) % modulus;
  let e = exponent;
  while (e > 0n) {
    if ((e & 1n) === 1n) result = (result * b) % modulus;
    b = (b * b) % modulus;
    e >>= 1n;
  }
  return result;
}

/** P-256 (SEC 2, Section 2.4.2; FIPS 186-5 / SP 800-186): field prime and curve constant b, with a = -3. */
const P256_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const P256_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;

/** Whether (x, y) is a point of P-256: both coordinates below p, and y² = x³ - 3x + b (mod p). */
export function onP256(x: Uint8Array, y: Uint8Array): boolean {
  const px = bigEndian(x);
  const py = bigEndian(y);
  if (px >= P256_P || py >= P256_P) return false;
  const left = (py * py) % P256_P;
  const right = (((px * px * px - 3n * px + P256_B) % P256_P) + P256_P) % P256_P;
  return left === right;
}

/** Ed25519 (RFC 8032, Section 5.1): p = 2^255 - 19 and d. */
const ED_P = (1n << 255n) - 19n;
/** d = -121665/121666 (mod p) (RFC 8032, Section 5.1), computed rather than copied. */
const ED_D = ((ED_P - 121665n) * power(121666n, ED_P - 2n, ED_P)) % ED_P;
/** The y coordinate of two of the four Ed25519 points of order 8; the other two have p minus it (libsodium's blocklist). */
const ED_ORDER8_Y = 2707385501144840649318225287225658788936804267575313519463743609750303402022n;
/** y coordinates of the eight points of small order (1, 2, 4, 8): with either sign bit, they are refused. */
const ED_SMALL_ORDER_Y: readonly bigint[] = [1n, ED_P - 1n, 0n, ED_ORDER8_Y, ED_P - ED_ORDER8_Y];

/**
 * Why an Ed25519 public key (RFC 8032, Section 5.1.3 encoding) is refused,
 * or undefined: a y coordinate that is not below p (a non-canonical
 * encoding), one of the eight points of small order (with which a signature
 * of R = identity, S = 0 verifies for every message on some runtimes), or a
 * y with no point on the curve. Done here because runtimes differ.
 */
export function ed25519KeyProblem(x: Uint8Array): string | undefined {
  const bytes = Uint8Array.from(x);
  const sign = (bytes[31] ?? 0) >> 7;
  bytes[31] = (bytes[31] ?? 0) & 0x7f;
  let y = 0n;
  for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(bytes[i] ?? 0);
  if (y >= ED_P) return "an Ed25519 key with a non-canonical encoding (y not below p)";
  if (ED_SMALL_ORDER_Y.includes(y)) return "an Ed25519 key of small order";
  const y2 = (y * y) % ED_P;
  const u = (y2 - 1n + ED_P) % ED_P;
  const v = (ED_D * y2 + 1n) % ED_P;
  const xx = (u * power(v, ED_P - 2n, ED_P)) % ED_P;
  if (xx === 0n) return sign === 1 ? "an Ed25519 key with a non-canonical encoding (x = 0, sign 1)" : undefined;
  // Euler's criterion: x² must be a square modulo p for a point to exist.
  if (power(xx, (ED_P - 1n) / 2n, ED_P) !== 1n) return "an Ed25519 key that is not a point of the curve";
  return undefined;
}

/** The number of significant bits of a big-endian unsigned integer without leading zero bytes. */
function bitLength(bytes: Uint8Array): number {
  const first = bytes[0] ?? 0;
  return (bytes.length - 1) * 8 + (32 - Math.clz32(first));
}

/** Imports one entry of a provider's set as a verification key, or says why it is skipped. */
export async function importClassicalKey(
  entry: unknown,
  algorithms: readonly ClassicalAlgorithm[],
): Promise<ClassicalKey | string> {
  if (typeof entry !== "object" || entry === null || Array.isArray(entry)) return "not a JSON object";
  const jwk = entry as Record<string, unknown>;
  for (const name of PRIVATE_MEMBERS) {
    if (Object.hasOwn(jwk, name)) return `private member ${name}`; // validateClassicalSet refuses the set before this
  }
  const kid = jwk.kid;
  if (kid !== undefined && (typeof kid !== "string" || kid === "")) return "a kid that is not a non-empty string";
  if (jwk.use !== undefined && jwk.use !== "sig") return `use ${quote(jwk.use)}, not "sig"`;
  if (jwk.key_ops !== undefined && !(Array.isArray(jwk.key_ops) && jwk.key_ops.includes("verify"))) {
    return 'key_ops without "verify"';
  }
  const declared = jwk.alg;
  if (declared !== undefined && typeof declared !== "string") return "an alg that is not a string";
  let alg: ClassicalAlgorithm;
  let imported: {
    readonly algorithm: AlgorithmIdentifier | RsaHashedImportParams | EcKeyImportParams;
    readonly jwk: JsonWebKey;
  };
  let signatureLength = 64;
  if (jwk.kty === "RSA") {
    alg = "RS256";
    if (declared !== undefined && declared !== "RS256") return `an RSA key for ${quote(declared)}, not RS256`;
    const n = member(jwk, "n");
    if (n === undefined || n.length === 0) return "an RSA key whose n is not canonical base64url";
    if (n[0] === 0) return "an RSA key whose n has a leading zero byte (RFC 7518, Section 6.3.1.1)";
    const bits = bitLength(n);
    if (bits < MIN_RSA_BITS) return `an RSA key of ${bits} bits; at least ${MIN_RSA_BITS} are required`;
    if (bits > MAX_RSA_BITS) return `an RSA key of ${bits} bits; at most ${MAX_RSA_BITS} are accepted`;
    if (jwk.e !== "AQAB") return "an RSA key whose exponent is not 65537 (AQAB)";
    signatureLength = n.length;
    imported = {
      algorithm: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      jwk: { kty: "RSA", n: jwk.n as string, e: "AQAB" },
    };
  } else if (jwk.kty === "EC") {
    alg = "ES256";
    if (jwk.crv !== "P-256") return `an EC key on ${quote(jwk.crv)}, not P-256`;
    if (declared !== undefined && declared !== "ES256") return `a P-256 key for ${quote(declared)}, not ES256`;
    const x = member(jwk, "x");
    const y = member(jwk, "y");
    if (x?.length !== 32 || y?.length !== 32) {
      return "a P-256 key whose x or y is not 32 bytes of canonical base64url";
    }
    // Checked here because not every runtime's WebCrypto checks it on import.
    if (!onP256(x, y)) return "a P-256 key that is not a point of the curve";
    imported = {
      algorithm: { name: "ECDSA", namedCurve: "P-256" },
      jwk: { kty: "EC", crv: "P-256", x: jwk.x as string, y: jwk.y as string },
    };
  } else if (jwk.kty === "OKP") {
    alg = "EdDSA";
    if (jwk.crv !== "Ed25519") return `an OKP key on ${quote(jwk.crv)}, not Ed25519`;
    if (declared !== undefined && declared !== "EdDSA" && declared !== "Ed25519") {
      return `an Ed25519 key for ${quote(declared)}, not EdDSA`;
    }
    const x = member(jwk, "x");
    if (x?.length !== 32) return "an Ed25519 key whose x is not 32 bytes of canonical base64url";
    const problem = ed25519KeyProblem(x);
    if (problem !== undefined) return problem;
    imported = { algorithm: { name: "Ed25519" }, jwk: { kty: "OKP", crv: "Ed25519", x: jwk.x as string } };
  } else {
    return `kty ${quote(jwk.kty)}, not RSA, EC or OKP`;
  }
  if (!algorithms.includes(alg)) return `a key for ${alg}, which this provider's tokens may not use`;
  let key: CryptoKey;
  try {
    // Only the public members checked above are imported, never the entry as is.
    key = await webCrypto().subtle.importKey("jwk", imported.jwk, imported.algorithm, false, ["verify"]);
  } catch (error) {
    return `a ${alg} key that WebCrypto does not import (${error instanceof Error ? error.message.slice(0, 120) : "error"})`;
  }
  return Object.freeze({ kid: kid as string | undefined, alg, key, signatureLength });
}

// ------------------------------------------------------------------ tokens

/** The parts of a compact JWS, decoded and checked, before any key is looked up. */
interface Envelope {
  readonly header: Record<string, unknown>;
  readonly claims: Record<string, unknown>;
  readonly algorithm: ClassicalAlgorithm;
  readonly kid: string | undefined;
  readonly signingInput: Uint8Array<ArrayBuffer>;
  readonly signature: Uint8Array<ArrayBuffer>;
}

/** A `typ` value as compared: ASCII lower case, without an `application/` prefix (RFC 7515, Section 4.1.9). */
export function mediaType(value: string): string {
  let lower = "";
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    lower += c >= 0x41 && c <= 0x5a ? String.fromCharCode(c + 0x20) : value[i];
  }
  return lower.startsWith("application/") ? lower.slice("application/".length) : lower;
}

/** Splits, decodes and checks the envelope: size, form, header, claims JSON. */
function envelope(token: string, policy: ClassicalPolicy): Envelope {
  if (token.length > MAX_UPSTREAM_TOKEN_LENGTH) {
    fail(
      "ERR_JWT_TOO_LARGE",
      `the ${policy.provider} token is ${token.length} characters, more than the ${MAX_UPSTREAM_TOKEN_LENGTH} accepted; send the compact token as the provider issued it`,
    );
  }
  const first = token.indexOf(".");
  const second = first === -1 ? -1 : token.indexOf(".", first + 1);
  if (first === -1 || second === -1) {
    fail(
      "ERR_JWT_MALFORMED",
      `the ${policy.provider} token is not a compact JWS (three base64url parts separated by dots)`,
    );
  }
  if (token.indexOf(".", second + 1) !== -1) {
    fail(
      "ERR_JWT_MALFORMED",
      `the ${policy.provider} token has more than three parts: an encrypted token (JWE) or something else; only signed tokens (JWS) are exchanged`,
    );
  }
  const headerPart = token.slice(0, first);
  const payloadPart = token.slice(first + 1, second);
  const signaturePart = token.slice(second + 1);
  const headerBytes = headerPart === "" ? undefined : fromBase64url(headerPart);
  const payloadBytes = payloadPart === "" ? undefined : fromBase64url(payloadPart);
  const signature = signaturePart === "" ? undefined : fromBase64url(signaturePart);
  if (headerBytes === undefined || payloadBytes === undefined || signature === undefined) {
    fail(
      "ERR_JWT_MALFORMED",
      `a part of the ${policy.provider} token is empty or not canonical base64url (no padding, no other characters, unused bits zero)`,
    );
  }
  const header = jsonPart(headerBytes, "header", policy);
  const alg = header.alg;
  if (typeof alg !== "string") fail("ERR_JWT_MALFORMED", `the ${policy.provider} token's header has no alg string`);
  if (!(policy.algorithms as readonly string[]).includes(alg)) {
    const why =
      alg === "none"
        ? "an unsigned token (alg none) is never accepted"
        : alg.startsWith("HS")
          ? `a token signed with a shared secret (${quote(alg)}) is never accepted: anyone who can verify it could forge it${policy.hmacHint === undefined ? "" : `. ${policy.hmacHint}`}`
          : `${quote(alg)} is not one of the algorithms configured for ${policy.provider} (${policy.algorithms.join(", ")})`;
    fail("ERR_JWT_ALGORITHM_NOT_ALLOWED", `the ${policy.provider} token's alg is refused: ${why}`);
  }
  if (Object.hasOwn(header, "crit")) {
    fail(
      "ERR_JWT_CRITICAL_HEADER",
      `the ${policy.provider} token has a crit header; no critical extension is implemented here, so it is refused (RFC 7515, Section 4.1.11)`,
    );
  }
  if (Object.hasOwn(header, "b64")) {
    fail(
      "ERR_JWT_UNENCODED_PAYLOAD",
      `the ${policy.provider} token has a b64 header (RFC 7797); only tokens with a base64url-encoded payload are exchanged`,
    );
  }
  const typ = header.typ;
  if (typ === undefined) {
    if (!policy.typeOptional) {
      fail(
        "ERR_JWT_TYPE_MISMATCH",
        `the ${policy.provider} token has no typ header; ${policy.provider} access tokens carry ${policy.types.map((t) => JSON.stringify(t)).join(" or ")}`,
      );
    }
  } else if (typeof typ !== "string" || !policy.types.includes(mediaType(typ))) {
    fail(
      "ERR_JWT_TYPE_MISMATCH",
      `the ${policy.provider} token's typ is ${quote(typ)}, not ${policy.types.map((t) => JSON.stringify(t)).join(" or ")}: it is another kind of token (an ID token, a logout or event token, ...), which is not exchanged`,
    );
  }
  const kid = header.kid;
  if (kid !== undefined && (typeof kid !== "string" || kid === "")) {
    fail("ERR_JWT_MALFORMED", `the ${policy.provider} token's kid is not a non-empty string`);
  }
  const claims = jsonPart(payloadBytes, "payload", policy);
  return {
    header,
    claims,
    algorithm: alg as ClassicalAlgorithm,
    kid: kid as string | undefined,
    signingInput: encoder.encode(`${headerPart}.${payloadPart}`),
    signature,
  };
}

function jsonPart(bytes: Uint8Array, what: string, policy: ClassicalPolicy): Record<string, unknown> {
  let text: string;
  try {
    text = decoder.decode(bytes);
  } catch {
    return fail("ERR_JWT_MALFORMED", `the ${policy.provider} token's ${what} is not UTF-8`);
  }
  const value = parseJsonObject(text);
  if (value === undefined) {
    fail(
      "ERR_JWT_MALFORMED",
      `the ${policy.provider} token's ${what} is not a JSON object, repeats a member name, or nests deeper than ${MAX_JSON_DEPTH} levels`,
    );
  }
  return value;
}

/** The key for `envelope` in `snapshot`: by `kid` when the token names one, else the only key of its algorithm. */
function select(snapshot: ClassicalSnapshot, envelope: Envelope): ClassicalKey | "ambiguous" | undefined {
  const candidates = snapshot.keys.filter((key) => key.alg === envelope.algorithm);
  if (envelope.kid !== undefined) return candidates.find((key) => key.kid === envelope.kid);
  if (candidates.length > 1) return "ambiguous";
  return candidates[0];
}

/** Why the signature of `envelope` does not verify with `key`, or undefined if it does. */
async function signatureProblem(key: ClassicalKey, envelope: Envelope): Promise<string | undefined> {
  if (envelope.signature.length !== key.signatureLength) return "has the wrong length";
  // ES256 signatures are malleable: (r, s) and (r, n - s) both verify. Both
  // are accepted, because signers do not normalise s (Go's crypto/ecdsa, which
  // Supabase Auth uses, and WebCrypto give a high s half the time); a replay
  // check must therefore key on the signed part, never on the token's text
  // (onExchange's id does).
  const subtle = webCrypto().subtle;
  const algorithm: AlgorithmIdentifier | EcdsaParams =
    key.alg === "RS256"
      ? { name: "RSASSA-PKCS1-v1_5" }
      : key.alg === "ES256"
        ? { name: "ECDSA", hash: "SHA-256" }
        : { name: "Ed25519" };
  try {
    return (await subtle.verify(algorithm, key.key, envelope.signature, envelope.signingInput))
      ? undefined
      : "does not verify";
  } catch {
    return "does not verify";
  }
}

/** A NumericDate claim: absent, or a finite number (RFC 7519, Section 2). */
function time(claims: Record<string, unknown>, name: string, provider: string): number | undefined {
  const value = claims[name];
  if (value === undefined) return undefined;
  if (typeof value !== "number" || !Number.isFinite(value)) {
    fail(
      "ERR_JWT_INVALID_CLAIM",
      `the ${provider} token's ${name} is ${typeof value === "number" ? "not finite" : `a ${typeof value}`}; it must be a number of seconds since 1970`,
    );
  }
  return value;
}

/**
 * Verifies a provider token against `keys` and `policy` at `nowSeconds`.
 * Checks, in the order of `jwt.verify`: length; compact form; header (`alg`
 * in the allow-list, `crit`, `b64`, `typ`, `kid`); claims JSON; `iss`; key
 * selection among the provider's keys (one rate-limited refetch for an
 * unknown key); signature; `exp` (required), `nbf`, `iat`, the preset's
 * required past times (Firebase's `auth_time`); the audience rule
 * (`aud`, or `azp` for Clerk); `sub` (required). Rejects with a
 * `LatticegateError` whose code names the first check that failed.
 */
export async function verifyClassical(
  token: string,
  keys: KeyCache<ClassicalSnapshot>,
  policy: ClassicalPolicy,
  nowSeconds: number,
): Promise<ClassicalResult> {
  if (typeof token !== "string") {
    fail("ERR_JWT_MALFORMED", `the ${policy.provider} token must be a string (the compact JWS)`);
  }
  const parsed = envelope(token, policy);
  const { claims, header } = parsed;
  const iss = claims.iss;
  if (iss === undefined) fail("ERR_JWT_MISSING_CLAIM", `the ${policy.provider} token has no iss claim`);
  if (iss !== policy.issuer) {
    const hint = policy.issuerHints?.find(([other]) => iss === other)?.[1];
    fail(
      "ERR_JWT_UNKNOWN_ISSUER",
      hinted(
        `the token's iss is ${quote(iss)}, not ${JSON.stringify(policy.issuer)}: it was issued by another issuer, not the configured ${policy.provider} instance, and is not exchanged. Change the preset's options only if this service's configuration is the mistake (the comparison is exact, trailing slash included)`,
        hint,
      ),
    );
  }
  const snapshot = await keys.current();
  let key = select(snapshot, parsed);
  if (key === undefined) {
    // The provider may have rotated its key: ask for the set again, at most once per cool-down.
    try {
      const fresh = await keys.refresh(snapshot);
      if (fresh !== snapshot) key = select(fresh, parsed);
    } catch {
      // The refetch failed; the token names a key we do not have.
    }
  }
  if (key === "ambiguous") {
    fail(
      "ERR_JWT_AMBIGUOUS_KEY",
      `the ${policy.provider} token has no kid and the provider publishes several ${parsed.algorithm} keys; tokens must name their key`,
    );
  }
  if (key === undefined) {
    fail(
      "ERR_JWT_KEY_NOT_FOUND",
      `no ${parsed.algorithm} key ${parsed.kid === undefined ? "" : `with kid ${quote(parsed.kid)} `}in the ${policy.provider} JWK Set (refetched at most once per cool-down); the token was not signed by a current key of the configured provider`,
    );
  }
  const problem = await signatureProblem(key, parsed);
  if (problem !== undefined) {
    fail(
      "ERR_JWT_SIGNATURE_INVALID",
      `the ${policy.provider} token's ${parsed.algorithm} signature ${problem} with the provider's key ${key.kid === undefined ? "" : quote(key.kid)}: it was altered or forged`,
    );
  }
  const exp = time(claims, "exp", policy.provider);
  const nbf = time(claims, "nbf", policy.provider);
  const iat = time(claims, "iat", policy.provider);
  const leeway = policy.clockTolerance;
  if (exp === undefined) {
    fail(
      "ERR_JWT_MISSING_CLAIM",
      `the ${policy.provider} token has no exp claim; tokens without an expiry are refused`,
    );
  }
  if (nowSeconds - leeway >= exp) {
    fail(
      "ERR_JWT_EXPIRED",
      `the ${policy.provider} token expired at ${exp} (now ${nowSeconds}, tolerance ${leeway} s); the client must get a fresh token from ${policy.provider}`,
    );
  }
  if (nbf !== undefined && nowSeconds + leeway < nbf) {
    fail(
      "ERR_JWT_NOT_YET_VALID",
      `the ${policy.provider} token is not valid before ${nbf} (now ${nowSeconds}); check the clocks`,
    );
  }
  if (iat !== undefined && iat > nowSeconds + leeway) {
    fail(
      "ERR_JWT_ISSUED_IN_FUTURE",
      `the ${policy.provider} token was issued at ${iat}, in the future (now ${nowSeconds}); check the clocks`,
    );
  }
  for (const past of policy.pastTimes ?? []) {
    const at = time(claims, past.claim, policy.provider);
    if (at === undefined) fail("ERR_JWT_MISSING_CLAIM", past.missing);
    if (at > nowSeconds + leeway) {
      fail(
        "ERR_JWT_ISSUED_IN_FUTURE",
        `the ${policy.provider} token's ${past.claim} is ${at}, in the future (now ${nowSeconds}, tolerance ${leeway} s); check the clocks`,
      );
    }
  }
  checkAudience(claims, policy);
  const sub = claims.sub;
  if (sub === undefined)
    fail("ERR_JWT_MISSING_CLAIM", `the ${policy.provider} token has no sub claim, so it names no one`);
  if (typeof sub !== "string" || sub === "" || sub.length > MAX_SUBJECT_LENGTH) {
    fail(
      "ERR_JWT_INVALID_CLAIM",
      `the ${policy.provider} token's sub must be a string of 1 to ${MAX_SUBJECT_LENGTH} characters`,
    );
  }
  checkRestrictions(claims, policy);
  return Object.freeze({
    header: Object.freeze(header),
    claims: Object.freeze(claims),
    algorithm: parsed.algorithm,
    keyId: key.kid ?? null,
    subject: sub,
    expiresAt: exp,
    actor: actorOf(claims, policy),
  });
}

/** What the exchange does with a registered claim that restricts or qualifies a token. */
export interface ClaimRule {
  /** The claim name. */
  readonly claim: string;
  /** Where it is registered. */
  readonly source: string;
  /** `checked`: verified as described; `refused`: a token carrying it is not exchanged; `carried`: passed on, validated, in the minted token; `ignored`: neither checked nor copied. */
  readonly action: "checked" | "refused" | "carried" | "ignored";
  readonly why: string;
}

/**
 * Every registered JWT and OAuth claim that restricts how a token may be used,
 * or says who uses it, and what the exchange does with it. A restriction the
 * exchange cannot enforce is refused, never dropped (AGENTS.md, rule 5):
 * exchanging such a token for a plain bearer token would remove it.
 */
export const CLAIM_RULES: readonly ClaimRule[] = Object.freeze(
  [
    ["iss", "RFC 7519, Section 4.1.1", "checked", "compared exactly with the preset's issuer"],
    [
      "aud",
      "RFC 7519, Section 4.1.3",
      "checked",
      "must contain the preset's audience (Clerk: azp instead; Amazon Cognito and WorkOS: client_id instead)",
    ],
    [
      "azp",
      "OpenID Connect Core, Section 2",
      "checked",
      "Clerk: must be one of authorizedParties; other presets ignore it",
    ],
    ["exp", "RFC 7519, Section 4.1.4", "checked", "required; a minted token never outlives it"],
    ["nbf", "RFC 7519, Section 4.1.5", "checked", "not before, with the clock tolerance"],
    ["iat", "RFC 7519, Section 4.1.6", "checked", "not in the future, with the clock tolerance"],
    ["sub", "RFC 7519, Section 4.1.2", "carried", "required; it is the minted token's sub"],
    [
      "cnf",
      "RFC 7800; DPoP (RFC 9449, jkt); mutual TLS (RFC 8705, x5t#S256)",
      "refused",
      "the token is bound to a key its holder must prove; the exchange cannot check that proof, so it will not unbind the token",
    ],
    [
      "authorization_details",
      "RFC 9396",
      "refused",
      "limits what the token may be used for in a form the exchange cannot carry or enforce",
    ],
    [
      "act",
      "RFC 8693, Section 4.1",
      "carried",
      'someone acts for the subject (impersonation, an agent): the minted token says so with act.sub, or the exchange refuses it (actors: "refuse")',
    ],
    [
      "may_act",
      "RFC 8693, Section 4.4",
      "ignored",
      "it authorizes a delegation the exchange never performs (actor_token is refused); it is not copied",
    ],
    [
      "scope",
      "RFC 8693, Section 4.2; RFC 9068",
      "ignored",
      "not copied: the exchange's scopes policy decides (a scopes function can pass the provider's through)",
    ],
    [
      "client_id",
      "RFC 9068, Section 2.2",
      "checked",
      "Amazon Cognito and WorkOS: must be one of the preset's client IDs; Supabase: a token with it is refused; other presets ignore it. Never copied",
    ],
    [
      "nonce, at_hash, c_hash, s_hash",
      "OpenID Connect Core (nonce, at_hash, c_hash); FAPI 1.0 Advanced (s_hash)",
      "refused",
      "only ID tokens carry them, and ID tokens for a client are never exchanged (Firebase ID tokens, which the firebase preset accepts, carry none of them)",
    ],
    [
      "jti",
      "RFC 7519, Section 4.1.7",
      "ignored",
      "not copied (minted tokens get their own); it identifies the token to onExchange",
    ],
    [
      "auth_time",
      "OpenID Connect Core, Section 2; RFC 9470",
      "checked",
      "Firebase: required, and not later than now plus the clock tolerance; other presets ignore it. Not copied; map it with mapClaims if services need it",
    ],
    [
      "acr, amr",
      "OpenID Connect Core, Section 2; RFC 9470",
      "ignored",
      "not copied; map them with mapClaims if services need them",
    ],
  ].map(([claim, source, action, why]) => Object.freeze({ claim, source, action, why } as ClaimRule)),
);

/** Refuses the claims of {@link CLAIM_RULES} whose action is `refused`. */
function checkRestrictions(claims: Record<string, unknown>, policy: ClassicalPolicy): void {
  if (Object.hasOwn(claims, "cnf")) {
    kindError(
      `the ${policy.provider} token is sender-constrained (cnf: bound to a DPoP or mutual-TLS key its holder must prove). The exchange cannot check that proof, so it will not turn the token into an unbound bearer token`,
    );
  }
  if (Object.hasOwn(claims, "authorization_details")) {
    kindError(
      `the ${policy.provider} token carries authorization_details (RFC 9396), which restrict its use in a way the exchange cannot carry or enforce`,
    );
  }
  for (const name of ["nonce", "at_hash", "c_hash", "s_hash"]) {
    if (Object.hasOwn(claims, name)) {
      kindError(
        `the ${policy.provider} token has ${name}, which only ID tokens carry: ID tokens identify a user to a client and are never exchanged; send an access token`,
      );
    }
  }
}

function kindError(message: string): never {
  throw new LatticegateError("ERR_EXCHANGE_TOKEN_KIND", message, "policy");
}

/** The validated current actor of an `act` claim (RFC 8693, Section 4.1): its `sub`, and nothing else. */
function actorOf(claims: Record<string, unknown>, policy: ClassicalPolicy): string | undefined {
  const act = claims.act;
  if (act === undefined) return undefined;
  const sub =
    typeof act === "object" && act !== null && !Array.isArray(act) ? (act as { sub?: unknown }).sub : undefined;
  if (typeof sub !== "string" || sub === "" || sub.length > MAX_SUBJECT_LENGTH) {
    fail(
      "ERR_JWT_INVALID_CLAIM",
      `the ${policy.provider} token's act claim must be an object whose sub (the acting party) is a string of 1 to ${MAX_SUBJECT_LENGTH} characters`,
    );
  }
  return sub;
}

function checkAudience(claims: Record<string, unknown>, policy: ClassicalPolicy): void {
  const rule = policy.audience;
  const value = claims[rule.claim];
  if (value === undefined) {
    fail(
      "ERR_JWT_MISSING_CLAIM",
      hinted(
        rule.claim === "azp"
          ? `the ${policy.provider} token has no azp claim (the origin that requested it), so it cannot be matched against authorizedParties; tokens without one are refused`
          : rule.claim === "client_id"
            ? `the ${policy.provider} token has no client_id claim (the client it was issued to), so it cannot be matched against the configured client IDs`
            : `the ${policy.provider} token has no aud claim; it is not an access token for an API`,
        rule.missingHint,
      ),
    );
  }
  let values: readonly string[];
  if (typeof value === "string") {
    values = [value];
  } else if (
    rule.claim === "aud" &&
    Array.isArray(value) &&
    value.length > 0 &&
    value.length <= MAX_AUDIENCES &&
    value.every((v) => typeof v === "string")
  ) {
    values = value as string[];
  } else {
    fail(
      "ERR_JWT_INVALID_CLAIM",
      `the ${policy.provider} token's ${rule.claim} must be ${rule.claim === "aud" ? `a string or an array of 1 to ${MAX_AUDIENCES} strings` : "a string"}`,
    );
  }
  if (!values.some((v) => rule.values.includes(v))) {
    const configured = rule.values.map((v) => JSON.stringify(v)).join(" or ");
    fail(
      "ERR_JWT_AUDIENCE_MISMATCH",
      hinted(
        rule.claim === "azp"
          ? `the ${policy.provider} token's azp ${quote(values[0])} is not in authorizedParties: it was requested by another origin`
          : rule.claim === "client_id"
            ? `the ${policy.provider} token was issued to the client ${quote(values[0])}, not ${configured}: it belongs to another app; the client must send a token issued to yours. Change the preset's client ID only if this service's configuration is the mistake`
            : `the ${policy.provider} token is for ${values.slice(0, 3).map(quote).join(", ")}, not ${configured}: it was issued for another API (or it is an ID token, whose aud is a client ID); the client must send a token for your API. Change the preset's audience only if this service's configuration is the mistake`,
        rule.mismatchHint,
      ),
    );
  }
}
