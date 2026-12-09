/**
 * Keeping the seed of a private JWK out of WebAssembly memory where the
 * runtime signs (decision record 0014, decision 4). The core still parses
 * and checks the JWK; it is given the JSON text with the value of `priv`
 * replaced by the empty string, and the runtime gets the seed. Not exported
 * by the package.
 *
 * What JavaScript cannot wipe: strings. The caller's JWK (object or text),
 * the copy of `priv` that `JSON.parse` makes here, and the `priv` string of a
 * JWK this package returns stay in the heap until the engine reuses the
 * memory. The bytes of a seed are wiped wherever this package holds them in
 * a `Uint8Array`.
 *
 * @module
 */

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
/** The value of each base64url character code, or -1. */
const VALUES: readonly number[] = Array.from({ length: 128 }, (_, code) => ALPHABET.indexOf(String.fromCharCode(code)));

/**
 * The 32 bytes of `text` if it is canonical base64url without padding of
 * exactly 32 bytes (43 characters, the last two bits zero), as RFC 9964
 * requires of `priv`; otherwise `undefined`.
 */
export function decodeSeed(text: string): Uint8Array | undefined {
  if (text.length !== 43) return undefined;
  const out = new Uint8Array(32);
  let buffer = 0;
  let bits = 0;
  let at = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    const value = code < 128 ? (VALUES[code] ?? -1) : -1;
    if (value < 0) {
      out.fill(0);
      return undefined;
    }
    buffer = ((buffer << 6) | value) & 0xffff;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[at++] = (buffer >> bits) & 0xff;
    }
  }
  // 43 characters carry 258 bits; the 2 left over must be zero (canonical).
  const canonical = (buffer & ((1 << bits) - 1)) === 0;
  buffer = 0;
  if (!canonical) {
    out.fill(0);
    return undefined;
  }
  return out;
}

/** Base64url without padding (RFC 4648, Section 5), built in one string (no intermediate prefixes). */
export function encodeBase64url(bytes: Uint8Array): string {
  const codes = new Uint8Array(Math.ceil((bytes.length * 8) / 6));
  let buffer = 0;
  let bits = 0;
  let at = 0;
  for (const byte of bytes) {
    buffer = ((buffer << 8) | byte) & 0xffff;
    bits += 8;
    while (bits >= 6) {
      bits -= 6;
      codes[at++] = ALPHABET.charCodeAt((buffer >> bits) & 0x3f);
    }
  }
  if (bits > 0) codes[at++] = ALPHABET.charCodeAt((buffer << (6 - bits)) & 0x3f);
  buffer = 0;
  try {
    return String.fromCharCode(...codes);
  } finally {
    codes.fill(0);
  }
}

/**
 * A private JWK's text, as the runtime path takes it:
 *
 * - `split`: the text the core may see (the value of `priv` replaced by the
 *   empty string) and the seed, or `seed: undefined` when `priv` is not
 *   canonical base64url of 32 bytes (the core's error for that is then the
 *   caller's to report);
 * - `none`: no seed to keep out: not an object, or `priv` missing or not a
 *   string. The core refuses it as it is.
 * - `unparsed`: text `JSON.parse` refuses, which the core's parser refuses
 *   too; the core says why.
 * - `unsplittable`: a string `priv` that cannot be cut out exactly (written
 *   with escapes, or its text appearing more than once).
 */
export type Split =
  | {
      readonly kind: "split";
      readonly algorithm: unknown;
      readonly redacted: string;
      readonly seed: Uint8Array | undefined;
    }
  | { readonly kind: "none" | "unparsed" | "unsplittable" };

/**
 * Splits JWK text into the text the core may see and the seed. The split
 * changes nothing but the one string: the replaced range must be exactly
 * the quoted value of `priv`, and `JSON.parse` of both texts must agree on
 * every other member.
 */
export function detachSeed(text: string): Split {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { kind: "unparsed" };
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return { kind: "none" };
  const original = parsed as Record<string, unknown>;
  const priv = original.priv;
  if (typeof priv !== "string") return { kind: "none" };
  // Where the quoted value occurs, found without building a second string of the seed's text.
  let at = -1;
  for (let from = 0; from <= text.length; ) {
    const found = text.indexOf(priv, from);
    if (found < 0 || found < from) break;
    if (text.charCodeAt(found - 1) === 0x22 && text.charCodeAt(found + priv.length) === 0x22) {
      if (at >= 0) return { kind: "unsplittable" };
      at = found;
    }
    from = found + Math.max(priv.length, 1);
  }
  if (at < 0) return { kind: "unsplittable" };
  const redacted = `${text.slice(0, at - 1)}""${text.slice(at + priv.length + 1)}`;
  let check: unknown;
  try {
    check = JSON.parse(redacted);
  } catch {
    return { kind: "unsplittable" };
  }
  const changed = check as Record<string, unknown>;
  if (typeof check !== "object" || check === null || changed.priv !== "") return { kind: "unsplittable" };
  const names = Object.keys(original);
  if (names.length !== Object.keys(changed).length) return { kind: "unsplittable" };
  for (const name of names) {
    if (name === "priv") continue;
    if (!Object.hasOwn(changed, name) || JSON.stringify(original[name]) !== JSON.stringify(changed[name])) {
      return { kind: "unsplittable" };
    }
  }
  return { kind: "split", algorithm: original.alg, redacted, seed: decodeSeed(priv) };
}
