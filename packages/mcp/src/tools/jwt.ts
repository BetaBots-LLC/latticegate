/** jwt_inspect and jwt_verify. @module */

import type { CallToolResult, McpServer } from "@modelcontextprotocol/server";
import { jwt, LatticegateError, mldsa, policy, type VerifyOptions } from "latticegate";
import * as z from "zod";
import { describedErrorSchema, describeError, displayJson, errorLines, failure, failureFrom, ok } from "../result.js";
import { SIGNATURE_ALGORITHMS, strict, token } from "../schemas.js";

const UNVERIFIED = "UNVERIFIED | ";
const COOKIE_FLOOR = 4096;
/** `session=` plus `; Path=/; Secure; HttpOnly; SameSite=Lax`, as policy.tokenBudget assumes. */
const COOKIE_OVERHEAD = "session=".length + "; Path=/; Secure; HttpOnly; SameSite=Lax".length;
const PRIVATE_MEMBERS = ["priv", "d", "p", "q", "dp", "dq", "qi", "oth", "k"];

/**
 * A copy of `value` in which every JWK-shaped object (one with `kty`) has
 * its private members replaced, so that a private key embedded in a token
 * is never repeated in a tool result.
 */
export function redactPrivateKeys(value: unknown, depth = 0): unknown {
  if (depth > 32) return "[nested too deeply]";
  if (Array.isArray(value)) return value.map((item) => redactPrivateKeys(item, depth + 1));
  if (typeof value !== "object" || value === null) return value;
  const isJwk = Object.hasOwn(value, "kty");
  return Object.fromEntries(
    Object.entries(value).map(([key, member]) => [
      key,
      isJwk && PRIVATE_MEMBERS.includes(key)
        ? "[redacted: private key material]"
        : redactPrivateKeys(member, depth + 1),
    ]),
  );
}

/** Strict base64url (RFC 4648, Section 5) without padding, or `undefined`. */
function base64url(part: string): Uint8Array | undefined {
  if (!/^[A-Za-z0-9_-]*$/.test(part) || part.length % 4 === 1) return undefined;
  const bytes = new Uint8Array(Buffer.from(part, "base64url"));
  // Canonical: re-encoding gives the same text (no non-zero trailing bits).
  return Buffer.from(bytes).toString("base64url") === part ? bytes : undefined;
}

function jsonObject(part: string): Record<string, unknown> | undefined {
  const bytes = base64url(part);
  if (bytes === undefined) return undefined;
  try {
    const value: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    return typeof value === "object" && value !== null && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : undefined;
  } catch {
    return undefined;
  }
}

function describeCharacter(char: string): string {
  const code = char.codePointAt(0) ?? 0;
  const hex = `U+${code.toString(16).toUpperCase().padStart(4, "0")}`;
  if (code < 0x20 || code === 0x7f) return `${hex}, a control character`;
  if (char === " ") return `${hex}, a space`;
  if (code > 0x7e) return `${hex}, a non-ASCII character`;
  return `${hex} ${JSON.stringify(char)}`;
}

interface AlgorithmFacts {
  readonly algorithm: string | null;
  readonly postQuantum: boolean;
  readonly quantum: "resistant" | "vulnerable" | "hybrid" | "symmetric" | "unsigned" | "unknown";
  readonly acceptedByLatticegateNpm: boolean;
  readonly note: string;
}

async function algorithmFacts(alg: unknown): Promise<AlgorithmFacts> {
  if (typeof alg !== "string") {
    return {
      algorithm: null,
      postQuantum: false,
      quantum: "unknown",
      acceptedByLatticegateNpm: false,
      note: "the header has no alg string; no verifier accepts this token",
    };
  }
  if ((SIGNATURE_ALGORITHMS as readonly string[]).includes(alg)) {
    return {
      algorithm: alg,
      postQuantum: true,
      quantum: "resistant",
      acceptedByLatticegateNpm: true,
      note: `${alg} is a post-quantum ML-DSA signature (FIPS 204, RFC 9964)`,
    };
  }
  if (alg.toLowerCase() === "none") {
    return {
      algorithm: alg,
      postQuantum: false,
      quantum: "unsigned",
      acceptedByLatticegateNpm: false,
      note: 'alg "none" means the token is not signed at all; it is never accepted',
    };
  }
  if (/^HS(256|384|512)$/.test(alg)) {
    return {
      algorithm: alg,
      postQuantum: false,
      quantum: "symmetric",
      acceptedByLatticegateNpm: false,
      note: `${alg} is an HMAC (shared secret), not a public-key signature; latticegate never accepts it`,
    };
  }
  try {
    const decision = await policy.check("compat", alg, "verify");
    const vulnerable = decision.quantum === "vulnerable";
    return {
      algorithm: alg,
      postQuantum: decision.quantum !== "vulnerable",
      quantum: decision.quantum,
      acceptedByLatticegateNpm: false,
      note: vulnerable
        ? `${alg} is a classical algorithm: quantum-vulnerable. The npm package cannot verify it; during a migration use the Rust migration verifier (recipe migration-verify)`
        : `${alg} is not an algorithm the npm package verifies`,
    };
  } catch {
    return {
      algorithm: alg,
      postQuantum: false,
      quantum: "unknown",
      acceptedByLatticegateNpm: false,
      note: "latticegate does not know this algorithm name",
    };
  }
}

/** Whether a typ header is "at+jwt", the type the middleware requires by default (compared case-insensitively). */
function isAccessToken(typ: unknown): boolean {
  return typeof typ === "string" && typ.toLowerCase() === "at+jwt";
}

function typWarning(typ: unknown): string {
  const shown = typeof typ === "string" ? JSON.stringify(typ.slice(0, 40)) : "missing";
  return `typ is ${shown}: the middleware (requireAuth, createAuthenticator, latticegate-tower's AuthLayer) requires "at+jwt" by default and would answer 401; issue access tokens with createIssuer, or jwt.sign(claims, key, { type: "at+jwt" })`;
}

function time(value: unknown): { seconds: number; iso: string } | null {
  if (typeof value !== "number" || !Number.isSafeInteger(value)) return null;
  const date = new Date(value * 1000);
  return Number.isNaN(date.getTime()) ? null : { seconds: value, iso: date.toISOString() };
}

const timeSchema = z.object({ seconds: z.number(), iso: z.string() }).nullable();

const MAX_KEYS_TEXT = 262_144;

/** The issuer's public keys as tools take them (never fetched: the server makes no network requests). */
export const keysSchema = z
  .union([
    z.string().min(2).max(MAX_KEYS_TEXT),
    z.record(z.string().max(64), z.unknown()),
    z
      .array(z.record(z.string().max(64), z.unknown()))
      .min(1)
      .max(64),
  ])
  .describe(
    "The issuer's public JWK, an array of public JWKs, or its JWK Set; an object or JSON text. Never a private JWK.",
  );

export function registerJwtTools(server: McpServer): void {
  server.registerTool(
    "jwt_inspect",
    {
      title: "Decode a JWT without verifying it",
      description: [
        "Decodes a JWT's header and claims WITHOUT verifying its signature, and reports facts about it: its size and whether it fits a 4,096-byte browser cookie, its algorithm and whether that algorithm is post-quantum or quantum-vulnerable, whether the npm package can verify it, the signature length against the algorithm's, and its times. Every line of the text output starts with UNVERIFIED: nothing it shows may be trusted or used for an authorization decision. To check a token, call jwt_verify.",
        "Input: { token: the compact JWT (header.payload.signature), without a 'Bearer ' prefix, at most 65,536 characters }.",
        "Returns: verified (always false), warning, header and claims (private key members of any embedded JWK are redacted), algorithm facts, sizes, times (iat, nbf, exp, and whether exp is in the past), and warnings about risky header members.",
      ].join("\n"),
      inputSchema: strict({ token }),
      outputSchema: z.object({
        verified: z.literal(false),
        warning: z.string(),
        header: z.record(z.string(), z.unknown()),
        claims: z.record(z.string(), z.unknown()),
        algorithm: z.object({
          algorithm: z.string().nullable(),
          postQuantum: z.boolean(),
          quantum: z.string(),
          acceptedByLatticegateNpm: z.boolean(),
          note: z.string(),
        }),
        sizes: z.object({
          tokenBytes: z.number(),
          headerJsonBytes: z.number(),
          claimsJsonBytes: z.number(),
          signatureBytes: z.number(),
          expectedSignatureBytes: z.number().nullable(),
          fitsBrowserCookie: z.boolean(),
        }),
        times: z.object({
          iat: timeSchema,
          nbf: timeSchema,
          exp: timeSchema,
          expiredNow: z.boolean().nullable(),
          checkedAt: z.string(),
        }),
        warnings: z.array(z.string()),
      }),
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    async ({ token: input }): Promise<CallToolResult> => {
      const refuse = (message: string) =>
        failure(`${UNVERIFIED}${message}`, { verified: false, error: { code: "malformed-input", message } });
      if (/^bearer\s/i.test(input)) {
        return refuse("the token starts with 'Bearer '; pass only the token after the scheme");
      }
      const bad = [...input].findIndex((char) => !/[A-Za-z0-9_.-]/.test(char));
      if (bad >= 0) {
        const char = [...input][bad] ?? "";
        return refuse(
          `the token contains ${describeCharacter(char)} at character ${bad + 1}; a compact JWT is base64url text and dots only. Remove surrounding quotes, whitespace and line breaks`,
        );
      }
      const parts = input.split(".");
      if (parts.length === 5) {
        return refuse(
          "this has five parts: it is an encrypted JWE, not a signed JWT; it cannot be decoded without the key",
        );
      }
      if (parts.length !== 3) {
        return refuse(`a JWT has three parts separated by dots (header.payload.signature); this has ${parts.length}`);
      }
      const [headerPart = "", payloadPart = "", signaturePart = ""] = parts;
      const header = jsonObject(headerPart);
      if (header === undefined)
        return refuse("the header (first part) is not canonical base64url-encoded JSON object text");
      const claims = jsonObject(payloadPart);
      if (claims === undefined)
        return refuse("the claims (second part) are not canonical base64url-encoded JSON object text");
      const signature = base64url(signaturePart);
      if (signature === undefined) return refuse("the signature (third part) is not canonical base64url");

      const facts = await algorithmFacts(header.alg);
      const expected =
        facts.algorithm !== null && (SIGNATURE_ALGORITHMS as readonly string[]).includes(facts.algorithm)
          ? mldsa.sizes[facts.algorithm as (typeof SIGNATURE_ALGORITHMS)[number]].signature
          : null;
      const now = Math.floor(Date.now() / 1000);
      const times = {
        iat: time(claims.iat),
        nbf: time(claims.nbf),
        exp: time(claims.exp),
        expiredNow: time(claims.exp) === null ? null : (claims.exp as number) <= now,
        checkedAt: new Date(now * 1000).toISOString(),
      };
      const warnings: string[] = [];
      for (const member of ["jwk", "jku", "x5u", "x5c"]) {
        if (Object.hasOwn(header, member)) {
          warnings.push(
            `the header carries ${member}: a key named or embedded in a token must never be used to verify it (latticegate never does)`,
          );
        }
      }
      if (Object.hasOwn(header, "crit"))
        warnings.push("the header has crit: latticegate rejects tokens with critical extensions");
      if (header.b64 === false) warnings.push('the header sets "b64": false: unencoded payloads are not supported');
      if (header.kid === undefined) warnings.push("no kid header: a verifier with several keys cannot choose one");
      if (!isAccessToken(header.typ)) warnings.push(typWarning(header.typ));
      for (const claim of ["iss", "aud", "exp"]) {
        if (claims[claim] === undefined) warnings.push(`no ${claim} claim: latticegate's verifier requires ${claim}`);
      }
      for (const claim of ["iat", "nbf", "exp"]) {
        const value = claims[claim];
        if (typeof value === "number" && value > 100_000_000_000) {
          warnings.push(`${claim} looks like milliseconds; JWT times are seconds since 1970`);
        }
      }
      if (expected !== null && signature.length !== expected) {
        warnings.push(
          `the signature is ${signature.length} bytes; ${facts.algorithm} signatures are ${expected} bytes`,
        );
      }
      const tokenBytes = input.length;
      const fitsBrowserCookie = tokenBytes + COOKIE_OVERHEAD <= COOKIE_FLOOR;
      const shownHeader = redactPrivateKeys(header) as Record<string, unknown>;
      const shownClaims = redactPrivateKeys(claims) as Record<string, unknown>;
      const structured = {
        verified: false as const,
        warning:
          "Decoded WITHOUT verifying the signature. Nothing here is trustworthy until jwt_verify (or jwt.verify) accepts this token.",
        header: shownHeader,
        claims: shownClaims,
        algorithm: facts,
        sizes: {
          tokenBytes,
          headerJsonBytes: base64url(headerPart)?.length ?? 0,
          claimsJsonBytes: base64url(payloadPart)?.length ?? 0,
          signatureBytes: signature.length,
          expectedSignatureBytes: expected,
          fitsBrowserCookie,
        },
        times,
        warnings,
      };
      const lines = [
        "Decoded WITHOUT verifying the signature. Nothing below is trustworthy until jwt_verify (or jwt.verify) accepts this token.",
        `algorithm: ${facts.algorithm ?? "(none)"}: ${facts.note}`,
        `quantum: ${facts.quantum}; post-quantum: ${facts.postQuantum}; verifiable by the latticegate npm package: ${facts.acceptedByLatticegateNpm}`,
        `size: ${tokenBytes} bytes (signature ${signature.length} bytes${expected === null ? "" : `, expected ${expected}`}); ${
          fitsBrowserCookie
            ? "fits a 4,096-byte browser cookie"
            : "does NOT fit a 4,096-byte browser cookie: keep it on the server or send it in Authorization: Bearer"
        }`,
        `times: iat ${times.iat?.iso ?? "-"}, nbf ${times.nbf?.iso ?? "-"}, exp ${times.exp?.iso ?? "-"}${
          times.expiredNow === null ? "" : times.expiredNow ? " (expired now)" : " (not expired now)"
        }`,
        ...warnings.map((w) => `warning: ${w}`),
        "header:",
        ...displayJson(shownHeader).split("\n"),
        "claims:",
        ...displayJson(shownClaims).split("\n"),
      ];
      return ok(lines.map((line) => `${UNVERIFIED}${line}`).join("\n"), structured);
    },
  );

  server.registerTool(
    "jwt_verify",
    {
      title: "Verify a post-quantum JWT",
      description: [
        "Verifies an ML-DSA JWT with the latticegate npm package (jwt.verify): signature, algorithm allow-list, issuer, audience, expiry, not-before and issued-at, with the checks in the documented order. Use it to find out why a token is rejected and what to change. It verifies ML-DSA tokens only; classical tokens (ES256, RS256) are rejected.",
        'Input: { token: the compact JWT; keys: the issuer\'s public JWK, an array of public JWKs, or a JWK Set ({"keys":[...]}), as an object or JSON text (never a private JWK); algorithms: the allow-list, for example ["ML-DSA-65"]; issuer: the exact iss your issuer uses; audience: the aud value(s) naming the verifying service, OR anyAudience: true; typ?: require this typ header (for example "at+jwt"); clockTolerance?: seconds of clock skew, 0 to 600 (default 60); currentDate?: an ISO 8601 date-time to verify as of (default now) }.',
        "Returns: valid true with algorithm, postQuantum, issuer, keyId, header and claims; or valid false with error { code, kind, message, means, fix, possibleForgery, docs } from docs/errors.md. Only ERR_JWT_SIGNATURE_INVALID means possible forgery. Problems with the call itself (a private JWK as key, missing audience, unknown option) are returned as tool errors with the same error object.",
      ].join("\n"),
      inputSchema: strict({
        token,
        keys: keysSchema,
        algorithms: z
          .array(z.enum(SIGNATURE_ALGORITHMS))
          .min(1)
          .max(3)
          .describe('The algorithms you accept, from your configuration, for example ["ML-DSA-65"].'),
        issuer: z.string().min(1).max(2048).describe("The exact iss value your identity provider uses."),
        audience: z
          .union([z.string().min(1).max(2048), z.array(z.string().min(1).max(2048)).min(1).max(32)])
          .optional()
          .describe("The aud value(s) that name the verifying service. Required unless anyAudience is true."),
        anyAudience: z
          .boolean()
          .optional()
          .describe("true only if the issuer issues tokens for the verifying service alone. Excludes audience."),
        typ: z.string().min(1).max(64).optional().describe('Require this typ header, for example "at+jwt".'),
        clockTolerance: z
          .number()
          .int("clockTolerance is a whole number of seconds")
          .min(0)
          .max(600, "clockTolerance is in seconds (not milliseconds) and at most 600")
          .optional()
          .describe("Clock skew allowed for exp, nbf and iat, in seconds. Default 60."),
        currentDate: z
          .string()
          .max(64)
          .optional()
          .describe('Verify as of this time, ISO 8601, for example "2026-12-05T12:00:00Z". Default: now.'),
      }),
      outputSchema: z.object({
        valid: z.boolean(),
        algorithm: z.string().optional(),
        postQuantum: z.boolean().optional(),
        issuer: z.string().optional(),
        keyId: z.string().nullable().optional(),
        header: z.record(z.string(), z.unknown()).optional(),
        claims: z.record(z.string(), z.unknown()).optional(),
        error: describedErrorSchema.optional(),
      }),
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    async (input): Promise<CallToolResult> => {
      let currentDate: Date | undefined;
      if (input.currentDate !== undefined) {
        currentDate = new Date(input.currentDate);
        if (Number.isNaN(currentDate.getTime())) {
          const message = 'currentDate must be an ISO 8601 date-time, for example "2026-12-05T12:00:00Z"';
          return failure(`jwt_verify failed: ${message}`, {
            valid: false,
            error: {
              code: "ERR_INVALID_ARGUMENT",
              kind: "argument",
              message,
              means: null,
              fix: null,
              possibleForgery: false,
              docs: null,
            },
          });
        }
      }
      const options = {
        algorithms: input.algorithms,
        issuer: input.issuer,
        ...(input.audience !== undefined && { audience: input.audience }),
        ...(input.anyAudience !== undefined && { anyAudience: input.anyAudience }),
        ...(input.typ !== undefined && { typ: input.typ }),
        ...(input.clockTolerance !== undefined && { clockTolerance: input.clockTolerance }),
        ...(currentDate !== undefined && { currentDate }),
      } as VerifyOptions;
      try {
        const verified = await jwt.verify(input.token, input.keys as Parameters<typeof jwt.verify>[1], options);
        const header = redactPrivateKeys(verified.header) as Record<string, unknown>;
        const claims = redactPrivateKeys(verified.claims) as Record<string, unknown>;
        const structured = {
          valid: true,
          algorithm: verified.algorithm,
          postQuantum: verified.postQuantum,
          issuer: verified.issuer,
          keyId: verified.keyId,
          header,
          claims,
        };
        const lines = [
          `VALID: the signature verifies and every check passed (algorithm ${verified.algorithm}, post-quantum: ${verified.postQuantum}).`,
          ...(isAccessToken(verified.header.typ) ? [] : [`note: ${typWarning(verified.header.typ)}`]),
          `issuer: ${JSON.stringify(verified.issuer)}; key ID: ${JSON.stringify(verified.keyId)}`,
          "Checked: allow-list, issuer, key, signature, exp, nbf, iat, audience. Check other claims (sub, scope, roles) in your own code.",
          "claims:",
          displayJson(claims),
        ];
        return ok(lines.join("\n"), structured);
      } catch (error) {
        if (error instanceof LatticegateError && ["malformed", "policy", "signature"].includes(error.kind)) {
          const described = describeError(error);
          const lines = [
            `REJECTED: the token is ${error.kind === "signature" ? "not authentic" : "not acceptable"} under these options.`,
            ...errorLines(described),
          ];
          return ok(lines.join("\n"), { valid: false, error: described });
        }
        if (error instanceof LatticegateError) {
          const described = describeError(error);
          return failure(
            [
              "jwt_verify could not check the token: the call itself is wrong (this is not a verdict on the token).",
              ...errorLines(described),
            ].join("\n"),
            { valid: false, error: described },
          );
        }
        return failureFrom(error, "jwt_verify");
      }
    },
  );
}
