// Shared test helpers. Tests import the built package (dist/node.js, the
// file Node.js resolves through the "node" export condition), so that what
// is tested is what ships. Run `pnpm build` first.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { expect } from "vitest";
import { LatticegateError } from "../dist/node.js";
import { expectSafeAdvice } from "./advice.js";

export * from "../dist/node.js";

const repoRoot = fileURLToPath(new URL("../../../", import.meta.url));

/** Reads a JSON file relative to the repository root. */
export function repoJson<T = unknown>(path: string): T {
  return JSON.parse(readFileSync(repoRoot + path, "utf8")) as T;
}

export const hex = (text: string): Uint8Array => Uint8Array.from(Buffer.from(text, "hex"));
export const b64url = (bytes: Uint8Array | string): string =>
  Buffer.from(typeof bytes === "string" ? Buffer.from(bytes, "utf8") : bytes).toString("base64url");
export const fromB64url = (text: string): Uint8Array => Uint8Array.from(Buffer.from(text, "base64url"));
export const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);

/** Asserts that `promise` rejects with a LatticegateError of this code. */
export async function rejectsWith(promise: Promise<unknown>, code: string, kind?: string): Promise<LatticegateError> {
  let caught: unknown;
  try {
    await promise;
  } catch (error) {
    caught = error;
  }
  expect(caught, `expected rejection with ${code}`).toBeInstanceOf(LatticegateError);
  const error = caught as LatticegateError;
  expect(error.code, error.message).toBe(code);
  if (kind !== undefined) expect(error.kind).toBe(kind);
  expect(error.message.length).toBeGreaterThan(10);
  expectSafeAdvice(error.message);
  return error;
}
