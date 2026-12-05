/** Argument checks shared by the API modules. @module */

import { type ErrorCode, fromWasm, invalidArgument, LatticegateError } from "./errors.js";
import { ready } from "./loader.js";

const encoder = new TextEncoder();

/** Bytes, or text that is encoded as UTF-8. */
export type BytesLike = Uint8Array | string;

/** `value` as bytes: a `Uint8Array` as is, a string as UTF-8. */
export function bytesLike(value: unknown, name: string): Uint8Array {
  if (value instanceof Uint8Array) {
    return value;
  }
  if (typeof value === "string") {
    return encoder.encode(value);
  }
  return invalidArgument(`${name} must be a Uint8Array or a string (UTF-8), got ${describe(value)}`);
}

/** `value`, which must be a `Uint8Array` (keys, signatures, ciphertexts). */
export function bytes(value: unknown, name: string): Uint8Array {
  if (value instanceof Uint8Array) {
    return value;
  }
  return invalidArgument(
    `${name} must be a Uint8Array, got ${describe(value)}` +
      (typeof value === "string" ? "; decode base64 or hex text first" : ""),
  );
}

/** `value`, which must be one of `allowed`. */
export function oneOf<T extends string>(value: unknown, allowed: readonly T[], name: string): T {
  if (typeof value === "string" && (allowed as readonly string[]).includes(value)) {
    return value as T;
  }
  return invalidArgument(
    `${name} must be one of ${allowed.map((a) => JSON.stringify(a)).join(", ")}, got ${describe(value)}`,
  );
}

/** A non-empty string. */
export function text(value: unknown, name: string): string {
  if (typeof value === "string" && value.length > 0) {
    return value;
  }
  return invalidArgument(`${name} must be a non-empty string, got ${describe(value)}`);
}

/** Seconds since 1970 for `date` (default: now), as the bindings take them. */
export function epochSeconds(date: unknown, name = "currentDate"): bigint {
  if (date === undefined) {
    return BigInt(Math.floor(Date.now() / 1000));
  }
  if (date instanceof Date && !Number.isNaN(date.getTime())) {
    return BigInt(Math.floor(date.getTime() / 1000));
  }
  return invalidArgument(`${name} must be a valid Date, got ${describe(date)}`);
}

/** A whole number of seconds. */
export function integer(value: unknown, name: string): number {
  if (typeof value === "number" && Number.isSafeInteger(value)) {
    return value;
  }
  return invalidArgument(
    `${name} must be a whole number of seconds or bytes, got ${describe(value)}` +
      (typeof value === "string" ? ' (strings such as "1h" are not supported: write 3600)' : ""),
  );
}

/** JSON text for a JWK, a JWK Set or claims passed as an object or as text. */
export function jsonText(value: unknown, name: string): string {
  if (typeof value === "string") {
    return value;
  }
  if (typeof value === "object" && value !== null) {
    return json(value, name);
  }
  return invalidArgument(`${name} must be an object or JSON text, got ${describe(value)}`);
}

/**
 * `JSON.stringify(value)`, with the failures of JSON (a `BigInt`, a cycle,
 * a `toJSON` that throws, a value with no JSON form) reported as
 * `ERR_INVALID_ARGUMENT` instead of a bare `TypeError`.
 */
export function json(value: unknown, name: string): string {
  let text: string | undefined;
  try {
    text = JSON.stringify(value);
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    return invalidArgument(
      `${name} cannot be written as JSON (${reason}); use strings or numbers, for example String(value) for a BigInt`,
    );
  }
  if (text === undefined) {
    return invalidArgument(`${name} cannot be written as JSON, got ${describe(value)}`);
  }
  return text;
}

/**
 * Checks that an options object has no member outside `known`. An option
 * this package does not implement must not be accepted silently: a caller
 * who passes `subject` or misspells `clockTolerance` would believe a check
 * ran that never did. `hints` say what to do instead for names other
 * libraries use; other unknown names get the closest known one.
 */
export function knownOptions(
  options: unknown,
  known: readonly string[],
  name: string,
  code: ErrorCode = "ERR_INVALID_ARGUMENT",
  hints: Readonly<Record<string, string>> = {},
): void {
  if (options === undefined) {
    return;
  }
  if (typeof options !== "object" || options === null || Array.isArray(options)) {
    invalidArgument(`${name} must be an object, got ${describe(options)}`);
  }
  for (const key of Object.keys(options)) {
    if (known.includes(key)) {
      continue;
    }
    const hint = Object.hasOwn(hints, key) ? hints[key] : undefined;
    const closest = nearest(key, known);
    const advice = hint ?? (closest === undefined ? `the options are ${known.join(", ")}` : `did you mean ${closest}?`);
    throw new LatticegateError(
      code,
      `${name}.${key} is not an option this function supports, so nothing would check it; ${advice}`,
      code === "ERR_CONFIGURATION" ? "configuration" : "argument",
    );
  }
}

/** The member of `known` closest to `key` (case-insensitive, at most 2 edits), if any. */
export function nearest(key: string, known: readonly string[]): string | undefined {
  const a = key.toLowerCase();
  let best: string | undefined;
  let bestDistance = 3;
  for (const candidate of known) {
    const distance = editDistance(a, candidate.toLowerCase());
    if (distance < bestDistance) {
      best = candidate;
      bestDistance = distance;
    }
  }
  return best;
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

/**
 * Runs `call` with `text` (JWK JSON that may hold a private key) encoded
 * as UTF-8 bytes, and zero-fills those bytes afterwards. The bindings take
 * such text as a `Uint8Array` and copy it into a buffer they wipe; a
 * JavaScript string would be copied by the wasm-bindgen glue into heap
 * blocks that are freed without wiping. The caller's own string cannot be
 * wiped.
 */
export async function runWithSecretText<T>(text: string, call: (bytes: Uint8Array) => T): Promise<T> {
  const bytes = encoder.encode(text);
  try {
    return await run(() => call(bytes));
  } finally {
    bytes.fill(0);
  }
}

/** Today's date in UTC as YYYY-MM-DD, or the given date. */
export function civilDate(value: unknown): string {
  if (value === undefined) {
    return new Date().toISOString().slice(0, 10);
  }
  if (value instanceof Date && !Number.isNaN(value.getTime())) {
    return value.toISOString().slice(0, 10);
  }
  if (typeof value === "string") {
    return value;
  }
  return invalidArgument(`date must be a Date or a "YYYY-MM-DD" string, got ${describe(value)}`);
}

/** Runs `call` once the module is loaded, converting its errors. */
export async function run<T>(call: () => T): Promise<T> {
  await ready();
  try {
    return call();
  } catch (error) {
    throw fromWasm(error);
  }
}

function describe(value: unknown): string {
  if (value === null) return "null";
  if (Array.isArray(value)) return "an array";
  if (value instanceof ArrayBuffer) return "an ArrayBuffer (wrap it: new Uint8Array(buffer))";
  if (ArrayBuffer.isView(value)) return value.constructor.name;
  return typeof value;
}
