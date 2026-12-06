/**
 * Typed, validated claims: the `claims` option of `jwt.verify`,
 * `createAuthenticator` and every `requireAuth` takes a schema that
 * implements Standard Schema (https://standardschema.dev), which zod,
 * valibot and arktype implement, and nothing else is needed: the interface
 * is copied here, as the specification recommends, so there is no
 * dependency on any schema library.
 *
 * The schema runs after every check of the token has passed, on a copy of
 * its claims. It cannot weaken a check or invent a fact: the claims listed
 * in {@link PROTECTED_CLAIMS} are always the token's own. For them a schema
 * may require and narrow (refuse tokens), never supply or change: an output
 * that changes one or adds one the token lacks (a `.default`, a `.catch`, a
 * coercion) is refused as a configuration error (ERR_CONFIGURATION,
 * answered 500), and an output that leaves one out gets it back from the
 * token. Every other claim is what the schema's output says. A schema that
 * has not answered within {@link SCHEMA_TIMEOUT_MS} is a configuration
 * error too.
 *
 * Internal: the types are exported by `latticegate` and `latticegate/auth`.
 *
 * @module
 */

import { configurationError, LatticegateError } from "./errors.js";
import type { JwtClaims } from "./jwt.js";

/**
 * The Standard Schema interface, version 1, as published by the Standard
 * Schema project. zod (3.24 and later), valibot (1.0 and later) and arktype
 * (2.0 and later) schemas implement it.
 */
export interface StandardSchemaV1<Input = unknown, Output = Input> {
  /** The Standard Schema properties. */
  readonly "~standard": StandardSchemaV1.Props<Input, Output>;
}

export declare namespace StandardSchemaV1 {
  /** The Standard Schema properties. */
  export interface Props<Input = unknown, Output = Input> {
    /** The version number of the standard. */
    readonly version: 1;
    /** The vendor name of the schema library. */
    readonly vendor: string;
    /** Validates unknown input values. */
    readonly validate: (
      value: unknown,
      options?: StandardSchemaV1.Options | undefined,
    ) => Result<Output> | Promise<Result<Output>>;
    /** Inferred types associated with the schema. */
    readonly types?: Types<Input, Output> | undefined;
  }
  /** The result of `validate`. */
  export type Result<Output> = SuccessResult<Output> | FailureResult;
  /** A successful validation. */
  export interface SuccessResult<Output> {
    /** The typed output value. */
    readonly value: Output;
    /** A falsy value for `issues` indicates success. */
    readonly issues?: undefined;
  }
  /** Options of `validate`. */
  export interface Options {
    /** Explicit support for additional vendor-specific parameters, if needed. */
    readonly libraryOptions?: Record<string, unknown> | undefined;
  }
  /** A failed validation. */
  export interface FailureResult {
    /** The issues of failed validation. */
    readonly issues: ReadonlyArray<Issue>;
  }
  /** One issue of a failed validation. */
  export interface Issue {
    /** The error message of the issue. */
    readonly message: string;
    /** The path of the issue, if any. */
    readonly path?: ReadonlyArray<PropertyKey | PathSegment> | undefined;
  }
  /** A segment of an issue's path. */
  export interface PathSegment {
    /** The key representing a path segment. */
    readonly key: PropertyKey;
  }
  /** The input and output types of a schema. */
  export interface Types<Input = unknown, Output = Input> {
    /** The input type of the schema. */
    readonly input: Input;
    /** The output type of the schema. */
    readonly output: Output;
  }
  /** The output type of a schema. */
  export type InferOutput<Schema extends StandardSchemaV1> = NonNullable<Schema["~standard"]["types"]>["output"];
}

/** A Standard Schema of a token's claims, such as `z.object({ orgId: z.string() })`. */
export type ClaimsSchema<Output = unknown> = StandardSchemaV1<unknown, Output>;

/**
 * The claims every verified token has, whatever the schema says: `iss` and
 * `exp` are required by the verifier, `aud` by every verifier that names an
 * audience. A schema's output type is added to these.
 */
export interface VerifiedClaims {
  /** The issuer: the `issuer` option. */
  iss: string;
  /** The subject, usually the user ID. */
  sub?: string;
  /** The audience the token was accepted for. */
  aud?: string | readonly string[];
  /** Expiry, seconds since 1970. */
  exp: number;
  /** Not before. */
  nbf?: number;
  /** Issued at. */
  iat?: number;
  /** Token ID. */
  jti?: string;
}

/** The claims of a token verified with a claims schema: the verified claims and the schema's output. */
export type TypedClaims<Output> = { [K in keyof (VerifiedClaims & Output)]: (VerifiedClaims & Output)[K] };

/**
 * The claims type a verification returns: {@link TypedClaims} of the
 * schema's output when a schema is given, `JwtClaims` otherwise.
 */
export type ClaimsOf<S> = S extends StandardSchemaV1 ? TypedClaims<StandardSchemaV1.InferOutput<S>> : JwtClaims;

/**
 * Claims a schema may require and narrow but never supply or change: the
 * registered claims of RFC 7519 (Section 4.1); `scope`, `client_id`, `act`
 * and `may_act` (RFC 8693, Section 4; RFC 9068, Section 2.2); the
 * authentication facts `auth_time`, `acr` and `amr` (RFC 9068, Section
 * 2.2.1) and the authorisation facts `roles`, `groups` and `entitlements`
 * (Section 2.2.3.1); `azp` and `sid` (OpenID Connect); `cnf` (RFC 7800);
 * and the claims this package writes (`latticegate_upstream` from
 * `latticegate/exchange`, `latticegate_test_token` from
 * `latticegate/testing`). An application should see exactly what the token
 * says about who authenticated, how, and what they may do.
 */
export const PROTECTED_CLAIMS: readonly string[] = Object.freeze([
  "iss",
  "sub",
  "aud",
  "exp",
  "nbf",
  "iat",
  "jti",
  "scope",
  "client_id",
  "act",
  "may_act",
  "auth_time",
  "acr",
  "amr",
  "roles",
  "groups",
  "entitlements",
  "azp",
  "sid",
  "cnf",
  "latticegate_upstream",
  "latticegate_test_token",
]);

/** How long an asynchronous schema may take before the request is answered 500 (ERR_CONFIGURATION). */
export const SCHEMA_TIMEOUT_MS = 5000;

/** A claims schema checked once: its vendor name and its `validate`, read at creation. */
export interface CheckedSchema {
  readonly vendor: string;
  /** The schema's `validate`, bound to the properties object it came from, read once. */
  readonly validate: (value: unknown) => unknown;
}

/**
 * Checks the `claims` option when the verifier is created (or `jwt.verify`
 * is called) and reads its Standard Schema properties, `validate` included,
 * once: a change to the schema object later changes nothing. `undefined`
 * when no schema was given.
 */
export function claimsSchemaOption(value: unknown, name: string): CheckedSchema | undefined {
  if (value === undefined) return undefined;
  const how =
    "pass a Standard Schema of the claims, such as z.object({ orgId: z.string() }) (zod 3.24+), " +
    "v.object({ ... }) (valibot 1+) or type({ ... }) (arktype 2+)";
  if ((typeof value !== "object" && typeof value !== "function") || value === null) {
    configurationError(`${name} must be a schema; ${how}`);
  }
  const props = (value as { "~standard"?: unknown })["~standard"];
  if (typeof props !== "object" || props === null) {
    configurationError(
      `${name} has no "~standard" property, so it is not a Standard Schema; ${how}. ` +
        "zod before 3.24 and valibot before 1.0 do not implement it: upgrade them",
    );
  }
  const { version, vendor, validate } = props as { version?: unknown; vendor?: unknown; validate?: unknown };
  if (version !== 1 || typeof validate !== "function") {
    configurationError(
      `${name} implements Standard Schema version ${JSON.stringify(version)}, not 1, or has no validate function; ${how}`,
    );
  }
  const bound = validate as (this: unknown, value: unknown) => unknown;
  return Object.freeze({
    vendor: typeof vendor === "string" ? printable(vendor, MAX_VENDOR) : "unknown",
    validate: (input: unknown) => bound.call(props, input),
  });
}

/** Thrown inside {@link applyClaimsSchema} for a token the schema refused; never leaves it. */
const REFUSED = Symbol("refused");

/**
 * Runs `schema` on a copy of `claims` (the verified claims of a token) and
 * returns the claims to hand out: the schema's output with every protected
 * claim exactly as the token has it. A token whose claims the schema
 * refuses is rejected with `ERR_JWT_CLAIMS_REJECTED`, naming the paths of
 * the issues (never the values or the schema's messages, which may quote
 * them). Everything else that goes wrong is the schema's fault and
 * `ERR_CONFIGURATION`: it throws (also from a getter of its result), takes
 * longer than {@link SCHEMA_TIMEOUT_MS}, returns something that is not a
 * result, an output that is not an object, or one that changes or supplies
 * a protected claim.
 */
export async function applyClaimsSchema(schema: CheckedSchema, claims: JwtClaims): Promise<JwtClaims> {
  let paths: string | undefined;
  let output: unknown;
  try {
    // Asynchronous schemas (async refinements) are awaited like synchronous ones, within a time limit.
    const result = await withinTimeLimit(schema.validate(structuredClone(claims)), schema.vendor);
    if (typeof result !== "object" || result === null) throw REFUSED;
    // Every read of the result is here, guarded: a getter that throws is the schema's fault.
    const issues = (result as { issues?: unknown }).issues;
    if (issues) paths = describePaths(issues);
    else output = (result as { value?: unknown }).value;
  } catch (error) {
    if (error instanceof LatticegateError) throw error;
    throw new LatticegateError(
      "ERR_CONFIGURATION",
      error === REFUSED
        ? `the claims schema (${schema.vendor}) returned no Standard Schema result; is it a schema?`
        : `the claims schema (${schema.vendor}) threw instead of returning issues; fix the schema so that it reports ` +
            "claims it refuses as issues (a refinement that throws, or an asynchronous one that rejects, ends here)",
      "configuration",
      error === REFUSED ? undefined : { cause: error },
    );
  }
  if (paths !== undefined) {
    throw new LatticegateError(
      "ERR_JWT_CLAIMS_REJECTED",
      `the token's claims do not match the claims schema (${schema.vendor}) at ${paths}; ` +
        "the issuer must put these claims in its tokens as the schema describes them, or the schema must accept tokens without them",
      "policy",
    );
  }
  if (typeof output !== "object" || output === null || Array.isArray(output)) {
    configurationError(
      `the claims schema (${schema.vendor}) must describe the claims object, such as z.object({ ... }); its output was ${
        Array.isArray(output) ? "an array" : output === null ? "null" : typeof output
      }`,
    );
  }
  let typed: Record<string, unknown>;
  try {
    // One plain copy of the output: what is compared below is what is handed out.
    typed = JSON.parse(JSON.stringify(output)) as Record<string, unknown>;
  } catch (error) {
    throw new LatticegateError(
      "ERR_CONFIGURATION",
      `the claims schema (${schema.vendor}) returned an output that cannot be written as JSON; claims are JSON`,
      "configuration",
      { cause: error },
    );
  }
  if (typeof typed !== "object" || typed === null || Array.isArray(typed)) {
    configurationError(
      `the claims schema (${schema.vendor}) must describe the claims object; its JSON form is not one`,
    );
  }
  for (const name of PROTECTED_CLAIMS) {
    const fromToken = Object.hasOwn(claims, name) ? claims[name] : undefined;
    const fromSchema = Object.hasOwn(typed, name) ? typed[name] : undefined;
    if (fromSchema !== undefined && !sameJson(fromSchema, fromToken)) {
      configurationError(
        `the claims schema (${schema.vendor}) ${fromToken === undefined ? "adds" : "changes"} the ${name} claim, which ` +
          "only the token decides (a schema may require and narrow it, not transform it or give it a default); " +
          `put a transformed value under another name, such as .transform((c) => ({ ...c, userId: c.sub.toLowerCase() }))`,
      );
    }
    if (fromToken === undefined) delete typed[name];
    else typed[name] = fromToken;
  }
  return typed as JwtClaims;
}

/** `value`, or a configuration error if it is a promise that has not settled within {@link SCHEMA_TIMEOUT_MS}. */
async function withinTimeLimit(value: unknown, vendor: string): Promise<unknown> {
  if (typeof (value as { then?: unknown } | null)?.then !== "function") return value;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const limit = new Promise<never>((_, reject) => {
    timer = setTimeout(
      () =>
        reject(
          new LatticegateError(
            "ERR_CONFIGURATION",
            `the claims schema (${vendor}) did not answer within ${SCHEMA_TIMEOUT_MS / 1000} seconds; an asynchronous ` +
              "refinement that waits on something (a database, a network call) must answer faster, or move out of the schema",
            "configuration",
          ),
        ),
      SCHEMA_TIMEOUT_MS,
    );
  });
  try {
    return await Promise.race([value, limit]);
  } finally {
    clearTimeout(timer);
  }
}

/** Equality of two JSON values, ignoring the order of object members. */
function sameJson(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (typeof a !== "object" || typeof b !== "object" || a === null || b === null) return false;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  if (Array.isArray(a) && Array.isArray(b)) {
    return a.length === b.length && a.every((value, index) => sameJson(value, b[index]));
  }
  if (Object.getPrototypeOf(a) !== Object.prototype && Object.getPrototypeOf(a) !== null) return false;
  const keysA = Object.keys(a);
  const keysB = Object.keys(b);
  return (
    keysA.length === keysB.length &&
    keysA.every(
      (key) =>
        Object.hasOwn(b, key) && sameJson((a as Record<string, unknown>)[key], (b as Record<string, unknown>)[key]),
    )
  );
}

const MAX_PATHS = 5;
const MAX_SEGMENT = 64;
const MAX_VENDOR = 32;

/** The paths of the issues, for a log line: `orgId, roles.0`; never a value or a message. */
function describePaths(issues: unknown): string {
  // Not an array (or not iterable): the schema refused, without saying where.
  if (!Array.isArray(issues)) return "(the claims)";
  const paths: string[] = [];
  for (const issue of issues) {
    const path = typeof issue === "object" && issue !== null ? (issue as StandardSchemaV1.Issue).path : undefined;
    const text =
      Array.isArray(path) && path.length > 0
        ? path.map((segment) => describeSegment(segment)).join(".")
        : "(the claims)";
    if (!paths.includes(text)) paths.push(text);
  }
  if (paths.length === 0) return "(the claims)";
  const shown = paths.slice(0, MAX_PATHS).join(", ");
  return paths.length > MAX_PATHS ? `${shown} and ${paths.length - MAX_PATHS} more` : shown;
}

function describeSegment(segment: unknown): string {
  const key = typeof segment === "object" && segment !== null ? (segment as StandardSchemaV1.PathSegment).key : segment;
  if (typeof key === "number") return String(key);
  if (typeof key !== "string") return "[symbol]";
  // A key can come from the token (a record schema): visible ASCII only, short.
  return printable(key, MAX_SEGMENT);
}

/**
 * `text` with every character outside visible ASCII and the space escaped
 * (`\u{202e}`), cut at `max` characters: no control character, line
 * separator or bidirectional override reaches a message or a log.
 */
function printable(text: string, max: number): string {
  let out = "";
  for (const char of text) {
    const code = char.codePointAt(0) ?? 0;
    const piece = code >= 0x20 && code <= 0x7e && code !== 0x5c ? char : `\\u{${code.toString(16)}}`;
    if (out.length + piece.length > max) return `${out}…`;
    out += piece;
  }
  return out;
}
