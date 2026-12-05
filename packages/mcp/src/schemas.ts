/**
 * Input schemas shared by the tools. Every input object is strict: a field
 * the tool does not know is an error, never ignored, so that an option an
 * assistant expected to have an effect cannot be skipped silently.
 *
 * @module
 */

import type { ProfileName } from "latticegate";
import * as z from "zod";

/**
 * A strict object schema whose "unknown field" error names the fields the
 * tool accepts.
 */
export function strict<Shape extends z.ZodRawShape>(shape: Shape) {
  const fields = Object.keys(shape);
  // Field names are echoed only when they look like names, so that a value
  // pasted as a key (a private key, a token) is never repeated back.
  const shown = (key: string) =>
    /^[A-Za-z_$][A-Za-z0-9_$-]{0,31}$/.test(key) ? JSON.stringify(key) : "(a field whose name is not shown)";
  return z.strictObject(shape, {
    error: (issue) =>
      issue.code === "unrecognized_keys"
        ? `unknown field(s) ${issue.keys.map(shown).join(", ")}: this tool accepts only ${
            fields.length === 0 ? "no fields" : fields.join(", ")
          }; unknown fields are rejected so that nothing you meant is silently ignored`
        : undefined,
  });
}

/** The built-in profiles (a test checks that this is exactly `policy.profiles`). */
export const PROFILE_NAMES = [
  "pq-web",
  "compat",
  "nist-default",
  "cnsa2-strict",
  "cnsa2-transitional",
  "eu-hybrid",
] as const satisfies readonly ProfileName[];

export const profile = z
  .enum(PROFILE_NAMES)
  .describe(
    'A built-in policy profile: "pq-web" (ordinary web products, the default), "compat" (first migration step, tolerates classical algorithms on NIST IR 8547\'s schedule), "nist-default", "cnsa2-strict", "cnsa2-transitional" or "eu-hybrid".',
  );

export const date = z
  .string()
  .regex(/^\d{4}-\d{2}-\d{2}$/, 'date must be "YYYY-MM-DD", for example "2031-01-01"')
  .describe("The day to decide for, YYYY-MM-DD. Default: today (UTC). Ask about a future date to plan a migration.");

export const SIGNATURE_ALGORITHMS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const;

export const signatureAlgorithm = z
  .enum(SIGNATURE_ALGORITHMS)
  .describe('An ML-DSA parameter set: "ML-DSA-65" (the default), "ML-DSA-44" or "ML-DSA-87" (CNSA 2.0).');

/** The longest token the tools accept: four times the verifier's default limit. */
export const MAX_TOKEN_CHARS = 65_536;

export const token = z
  .string()
  .min(1, "token is empty; pass the compact JWT (header.payload.signature)")
  .max(MAX_TOKEN_CHARS, `token is longer than ${MAX_TOKEN_CHARS} characters; that is not a JWT`)
  .describe("The compact JWT: three base64url parts separated by dots, without a 'Bearer ' prefix.");
