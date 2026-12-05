/**
 * Policy profiles: named, versioned rules for which algorithms may be used
 * for what, and until when, each with its published source. And token
 * size budgets: will a post-quantum token fit your cookies, headers and
 * proxies?
 *
 * The profiles are the latticegate project's reading of published guidance
 * (NIST, NSA, BSI, ANSSI). Adopting one does not make a product compliant
 * with, approved under, or certified against any of those documents.
 *
 * @module
 */

import { invalidArgument, LatticegateError } from "./errors.js";
import { algorithms as mldsaAlgorithms } from "./mldsa.js";
import { algorithms as mlkemAlgorithms } from "./mlkem.js";
import { civilDate, integer, json, knownOptions, nearest, oneOf, run, text } from "./util.js";
import { policyCheck, policyProfile, policyTokenBudget } from "./wasm/latticegate.js";

/** The built-in profiles. See `docs/profiles.md` in the repository. */
export type ProfileName = "cnsa2-strict" | "cnsa2-transitional" | "nist-default" | "eu-hybrid" | "pq-web" | "compat";

/** Every built-in profile. `pq-web` is the default for ordinary web products. */
export const profiles: readonly ProfileName[] = Object.freeze([
  "cnsa2-strict",
  "cnsa2-transitional",
  "nist-default",
  "eu-hybrid",
  "pq-web",
  "compat",
]);

/** A built-in profile by name, or a custom profile as TOML text (schema 1). */
export type Profile = ProfileName | { readonly toml: string };

/** What an algorithm is used for. */
export type PolicyUse = "sign" | "verify" | "key-establishment";

/** A source a rule relies on. */
export interface BasisEntry {
  readonly id: string;
  readonly source: string;
  readonly url: string;
  readonly note: string;
}

/** Why an algorithm is denied or deprecated. */
export type PolicyReason =
  | "not-listed"
  | "wrong-kind"
  | "quantum-vulnerable"
  | "deprecated"
  | "disallowed"
  | "verify-only"
  | "prehash-not-permitted"
  | "composite-not-permitted"
  | "rsa-modulus-too-small"
  | "tls-version-too-low"
  | "no-key-establishment-for-version";

/** The answer of {@link check}. */
export interface PolicyDecision {
  readonly profile: string;
  /** The canonical name of the algorithm. */
  readonly algorithm: string;
  readonly use: PolicyUse;
  /** The date decided for, YYYY-MM-DD. */
  readonly date: string;
  /** `allowed`; `deprecated` (still accepted, with a warning, until `until`); or `denied`. */
  readonly decision: "allowed" | "deprecated" | "denied";
  /** `true` for `allowed` and `deprecated`. */
  readonly permitted: boolean;
  readonly reason: PolicyReason | null;
  readonly reasonText: string | null;
  /** For `deprecated`: the last day it is accepted. */
  readonly until: string | null;
  /** Whether a quantum computer breaks it: `vulnerable`, `resistant` or `hybrid`. */
  readonly quantum: "vulnerable" | "resistant" | "hybrid";
  /** The published sources behind the rule. */
  readonly basis: readonly BasisEntry[];
  /** One line for logs. */
  readonly message: string;
}

/** Options for policy queries. */
export interface PolicyOptions {
  /** The date to decide for (a Date or "YYYY-MM-DD"). Default: today, UTC. Ask about the future to plan. */
  readonly date?: Date | string;
}

function profileJson(profile: Profile): string {
  if (typeof profile === "string") {
    return JSON.stringify({ name: profile });
  }
  if (typeof profile === "object" && profile !== null && typeof profile.toml === "string") {
    return JSON.stringify({ toml: profile.toml });
  }
  return invalidArgument('profile must be a built-in profile name (such as "pq-web") or { toml: "..." }');
}

/**
 * May `algorithm` be used for `use` under `profile`? Decisions carry the
 * reason and the published source, and every query takes a date, so you
 * can ask what breaks in 2031 today.
 *
 * @example
 * ```ts
 * const d = await policy.check("nist-default", "ES256", "verify", { date: "2031-06-01" });
 * // d.decision === "deprecated", d.until === "2035-12-31"
 * ```
 */
export async function check(
  profile: Profile,
  algorithm: string,
  use: PolicyUse,
  options?: PolicyOptions,
): Promise<PolicyDecision> {
  const spec = profileJson(profile);
  const name = text(algorithm, "algorithm");
  const role = oneOf(use, ["sign", "verify", "key-establishment"] as const, "use");
  knownOptions(options, ["date"], "options");
  const date = civilDate(options?.date);
  try {
    return await run(() => JSON.parse(policyCheck(spec, name, role, date)) as PolicyDecision);
  } catch (error) {
    throw await withSuggestion(error, name);
  }
}

let knownNames: Promise<readonly string[]> | undefined;

/**
 * Algorithm names to suggest from: the ML-DSA and ML-KEM names and every
 * algorithm a built-in profile lists. (The registry itself only suggests a
 * name that differs in letter case.)
 */
function algorithmNames(): Promise<readonly string[]> {
  knownNames ??= (async () => {
    const names = new Set<string>([...mldsaAlgorithms, ...mlkemAlgorithms]);
    for (const name of profiles) {
      const summary = await describe(name);
      for (const algorithm of [
        ...summary.signatures.allowed,
        ...summary.signatures.transitional.flatMap((group) => group.algorithms),
        ...summary.keyEstablishment.allowed,
        ...summary.keyEstablishment.transitional.flatMap((group) => group.algorithms),
      ]) {
        names.add(algorithm);
      }
    }
    return [...names];
  })().catch((error: unknown) => {
    knownNames = undefined;
    throw error;
  });
  return knownNames;
}

/** `error`, with a did-you-mean added when it is an unknown algorithm name without one. */
async function withSuggestion(error: unknown, name: string): Promise<unknown> {
  if (
    !(error instanceof LatticegateError) ||
    error.code !== "ERR_UNKNOWN_ALGORITHM" ||
    /did you mean/i.test(error.message)
  ) {
    return error;
  }
  const names = await algorithmNames().catch(() => [] as readonly string[]);
  const squash = (value: string) => value.toLowerCase().replace(/[^a-z0-9]/g, "");
  // Same letters and digits ("mldsa65", "ES-256"), else at most two edits ("RS257").
  const suggestion = names.find((candidate) => squash(candidate) === squash(name)) ?? nearest(name, names);
  if (suggestion === undefined) return error;
  return new LatticegateError(
    error.code,
    `${error.message} (did you mean ${JSON.stringify(suggestion)}? names are exact, as JOSE alg values are)`,
    error.kind,
    { cause: error },
  );
}

/** A token to size up for {@link tokenBudget}. */
export interface TokenDescription {
  /** The claims you will sign (measured as JSON). `iat` and `exp` are added if absent, as `jwt.sign` does. */
  readonly claims?: Record<string, unknown>;
  /** Or the payload size in bytes directly. */
  readonly payloadBytes?: number;
  /** How the token travels. Default `"bearer"` (`Authorization: Bearer`). */
  readonly transport?: "bearer" | "dpop" | "cookie";
  /** Cookie name, for `transport: "cookie"`. Default `"session"`. */
  readonly cookieName?: string;
  /** Cookie attributes, for `transport: "cookie"`. Default `"; Path=/; Secure; HttpOnly; SameSite=Lax"`. */
  readonly cookieAttributes?: string;
  /** The header's `kid`: a string, or `false` for none. Default: a 43-character thumbprint, as `jwk.generate` makes. */
  readonly kid?: string | false;
  /** The header's `typ`, or `false` for none. Default `"JWT"`. */
  readonly typ?: string | false;
  /** Bytes of the request's other header lines, for limits on all headers. Default 0. */
  readonly otherHeaderBytes?: number;
  /** Bytes of the request line, for limits that include it. Default 0. */
  readonly requestLineBytes?: number;
  /** DPoP proof payload size, for `transport: "dpop"`. Default 172. */
  readonly dpopProofPayloadBytes?: number;
  /** RSA modulus assumed for RSA algorithms the profile accepts. Default 4096. */
  readonly rsaModulusBits?: number;
}

/** A size check against one documented limit. */
export interface SizeCheck {
  readonly component: string;
  /** `error`: the request or cookie is rejected or dropped. `info`: only slower. */
  readonly severity: "error" | "info";
  readonly limitBytes: number | null;
  readonly measuredBytes: number;
  readonly excessBytes: number;
  /** The algorithm that produces the worst case. */
  readonly algorithm: string;
  readonly exceeded: boolean;
  readonly explanation: string;
  /** The vendor documentation or the profile source. */
  readonly url: string | null;
  readonly source:
    | { readonly type: "limit"; readonly id: string }
    | { readonly type: "profile"; readonly rule: string };
}

/** The answer of {@link tokenBudget}. */
export interface TokenBudget {
  readonly profile: string;
  readonly date: string;
  /** `true` if no limit with severity `error` is exceeded. */
  readonly fits: boolean;
  /** The largest token the profile allows. */
  readonly worst: {
    readonly algorithm: string;
    readonly tokenBytes: number;
    readonly proofBytes: number | null;
  } | null;
  /** Sizes for every JWS algorithm the profile accepts, largest first. */
  readonly sizes: readonly {
    readonly algorithm: string;
    readonly tokenBytes: number;
    readonly proofBytes: number | null;
    readonly headerLines: readonly { readonly name: string; readonly valueBytes: number }[];
  }[];
  /** The exceeded limits, most severe first. */
  readonly findings: readonly SizeCheck[];
  /** Every limit that applies to the transport. */
  readonly checks: readonly SizeCheck[];
}

const encoder = new TextEncoder();
const utf8Length = (value: string): number => encoder.encode(value).length;
const PLACEHOLDER_KID = "x".repeat(43);
const TOKEN_FIELDS = [
  "claims",
  "payloadBytes",
  "transport",
  "cookieName",
  "cookieAttributes",
  "kid",
  "typ",
  "otherHeaderBytes",
  "requestLineBytes",
  "dpopProofPayloadBytes",
  "rsaModulusBits",
] as const;

/**
 * The worst-case size of a token under `profile`, checked against the
 * documented limits of browsers' cookies, nginx, Apache, Node.js, proxies
 * and CDNs, and against the profile's own maximum token size.
 *
 * @example
 * ```ts
 * const budget = await policy.tokenBudget("pq-web", {
 *   claims: { iss: "https://id.example.com", sub: "user-123", aud: "orders-api" },
 *   transport: "cookie",
 * });
 * budget.fits; // false: an ML-DSA-65 JWT does not fit a 4096-byte cookie
 * ```
 */
export async function tokenBudget(
  profile: Profile,
  token: TokenDescription,
  options?: PolicyOptions,
): Promise<TokenBudget> {
  const spec = profileJson(profile);
  if (typeof token !== "object" || token === null) {
    invalidArgument("token must describe the token, for example { claims, transport }");
  }
  knownOptions(token, TOKEN_FIELDS, "token");
  for (const field of ["cookieName", "cookieAttributes"] as const) {
    if (token[field] !== undefined && typeof token[field] !== "string") {
      invalidArgument(`token.${field} must be a string`);
    }
  }
  for (const field of ["kid", "typ"] as const) {
    if (token[field] !== undefined && token[field] !== false && typeof token[field] !== "string") {
      invalidArgument(`token.${field} must be a string, or false for none`);
    }
  }
  let payloadBytes: number;
  if (token.claims !== undefined) {
    if (token.payloadBytes !== undefined) {
      invalidArgument("give claims or payloadBytes, not both");
    }
    const claims: Record<string, unknown> = { ...token.claims };
    if (claims.exp === undefined) {
      const now = Math.floor(Date.now() / 1000);
      claims.iat ??= now;
      claims.exp = now;
    }
    payloadBytes = utf8Length(json(claims, "token.claims"));
  } else if (token.payloadBytes !== undefined) {
    payloadBytes = byteCount(token.payloadBytes, "token.payloadBytes");
  } else {
    return invalidArgument("give claims or payloadBytes");
  }
  const transport = oneOf(token.transport ?? "bearer", ["bearer", "dpop", "cookie"] as const, "token.transport");
  const header: Record<string, string> = { alg: "" };
  const kid = token.kid === undefined ? PLACEHOLDER_KID : token.kid;
  if (kid !== false) header.kid = kid;
  const typ = token.typ === undefined ? "JWT" : token.typ;
  if (typ !== false) header.typ = typ;
  const headerExtraBytes = utf8Length(JSON.stringify(header)) - utf8Length('{"alg":""}');
  const optional = (value: number | undefined, name: string) =>
    value === undefined ? undefined : byteCount(value, name);
  const description = JSON.stringify({
    payloadBytes,
    transport,
    headerExtraBytes,
    cookieNameBytes: transport === "cookie" ? utf8Length(token.cookieName ?? "session") : undefined,
    cookieAttributeBytes:
      transport === "cookie"
        ? utf8Length(token.cookieAttributes ?? "; Path=/; Secure; HttpOnly; SameSite=Lax")
        : undefined,
    dpopProofPayloadBytes: optional(token.dpopProofPayloadBytes, "token.dpopProofPayloadBytes"),
    requestLineBytes: optional(token.requestLineBytes, "token.requestLineBytes"),
    otherHeaderBytes: optional(token.otherHeaderBytes, "token.otherHeaderBytes"),
    rsaModulusBits:
      token.rsaModulusBits === undefined ? undefined : modulusBits(token.rsaModulusBits, "token.rsaModulusBits"),
  });
  knownOptions(options, ["date"], "options");
  const date = civilDate(options?.date);
  return run(() => JSON.parse(policyTokenBudget(spec, description, date)) as TokenBudget);
}

/** The largest byte count {@link tokenBudget} takes: 1 MiB, far above any header or cookie limit. */
const MAX_BYTES = 1_048_576;

/** A whole number of bytes from 0 to {@link MAX_BYTES}. */
function byteCount(value: unknown, name: string): number {
  const n = integer(value, name);
  if (n < 0 || n > MAX_BYTES) {
    invalidArgument(`${name} must be a whole number of bytes from 0 to ${MAX_BYTES} (1 MiB), got ${n}`);
  }
  return n;
}

/** A whole number of bits for an RSA modulus; the profile then applies its own minimum and maximum. */
function modulusBits(value: unknown, name: string): number {
  const n = integer(value, name);
  if (n < 1 || n > 65_536) {
    invalidArgument(`${name} must be a whole number of bits such as 2048, 3072 or 4096, got ${n}`);
  }
  return n;
}

/** A summary of a profile. */
export interface ProfileSummary {
  readonly name: string;
  readonly title: string;
  readonly status: string;
  readonly revised: string;
  readonly audience: string;
  readonly description: string;
  readonly builtin: boolean;
  readonly signatures: {
    readonly allowed: readonly string[];
    readonly default: string;
    readonly transitional: readonly TransitionalGroup[];
  };
  readonly keyEstablishment: {
    readonly allowed: readonly string[];
    readonly transitional: readonly TransitionalGroup[];
  };
  readonly tokens: {
    readonly maxTokenBytes: number;
    readonly cookie: string;
    readonly maxLifetimeSeconds: number | null;
  };
  readonly tls: { readonly minVersion: string };
}

/** Quantum-vulnerable algorithms a profile tolerates for a while. */
export interface TransitionalGroup {
  readonly algorithms: readonly string[];
  readonly deprecatedAfter: string;
  readonly disallowedAfter: string;
  readonly use: "sign-and-verify" | "verify-only";
  readonly note: string;
}

/** What a profile allows, its dates and its token rules. */
export async function describe(profile: Profile): Promise<ProfileSummary> {
  const spec = profileJson(profile);
  return run(() => JSON.parse(policyProfile(spec)) as ProfileSummary);
}
