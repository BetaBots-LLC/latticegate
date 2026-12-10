/**
 * Post-quantum JSON Web Tokens: ML-DSA signatures as standardized in
 * RFC 9964 (`"alg": "ML-DSA-65"` and friends).
 *
 * {@link sign} issues a token with a short default lifetime;
 * {@link verify} checks it against an explicit list of algorithms, the
 * issuer and the audience you name. There is no unsafe default to forget:
 * `algorithms`, `issuer` and `audience` are required.
 *
 * @module
 */

import { applyClaimsSchema, type ClaimsOf, type ClaimsSchema, claimsSchemaOption } from "./claims.js";
import { invalidArgument, LatticegateError } from "./errors.js";
import type { JwkSet, JwsAlgorithm, PrivateJwk, PublicJwk } from "./jwk.js";
import { onRuntimePath, signSplit, verifyInCore, verifySplit } from "./jwt-split.js";
import {
  acceptsTestTokens,
  CLASSICAL_KEYS_REFUSED,
  isClassicalKeySource,
  type KeySnapshot,
  keySourceOf,
  type RemoteJwkSet,
  TEST_TOKEN_CLAIM,
} from "./keysource.js";
import { epochSeconds, integer, json, jsonText, knownOptions, text } from "./util.js";

/** JWT claims (RFC 7519, Section 4.1). Times are seconds since 1970-01-01. */
export interface JwtClaims {
  /** Issuer. Verifiers require it. */
  iss?: string;
  /** Subject, usually the user ID. */
  sub?: string;
  /** Audience: the service(s) the token is for. Verifiers require it. */
  aud?: string | readonly string[];
  /** Expiry. Set for you from `expiresIn` when absent. */
  exp?: number;
  /** Not before. */
  nbf?: number;
  /** Issued at. Set for you when absent. */
  iat?: number;
  /** Token ID, for replay detection and revocation. */
  jti?: string;
  [claim: string]: unknown;
}

/** The protected header of a verified token. */
export interface JwtHeader {
  readonly alg: JwsAlgorithm;
  readonly kid?: string;
  readonly typ?: string;
  readonly [member: string]: unknown;
}

/** Options for {@link sign}. */
export interface SignOptions {
  /**
   * Lifetime in seconds when the claims have no `exp`. Default 300 (five
   * minutes); at most 86400. For longer sessions, issue refresh tokens.
   */
  readonly expiresIn?: number;
  /** The `typ` header, for example `"at+jwt"` for OAuth access tokens (RFC 9068). Default `"JWT"`. */
  readonly type?: string;
  /** The time used for `iat`. Default: now. */
  readonly currentDate?: Date;
}

interface VerifyOptionsBase {
  /**
   * The algorithms you accept. Required, with no default: an allow-list
   * you wrote is what stops algorithm-confusion attacks (RFC 8725,
   * Section 3.1). For new deployments: `["ML-DSA-65"]`.
   */
  readonly algorithms: readonly JwsAlgorithm[];
  /** The `iss` your identity provider puts in its tokens. Required. */
  readonly issuer: string;
  /** Clock-skew allowance in seconds for `exp`, `nbf` and `iat`. Default 60, at most 600. */
  readonly clockTolerance?: number;
  /** Longest token accepted, in bytes, checked before any work. Default 16384. */
  readonly maxTokenLength?: number;
  /** Require this `typ` header (compared case-insensitively), for example `"at+jwt"`. */
  readonly typ?: string;
  /** The time to check `exp`, `nbf` and `iat` against. Default: now. */
  readonly currentDate?: Date;
  /**
   * A Standard Schema of the claims (zod, valibot, arktype, ...), run after
   * every other check has passed. Tokens whose claims it refuses are
   * rejected with `ERR_JWT_CLAIMS_REJECTED`; the result's `claims` then have
   * the schema's output type. For the claims the token decides (`iss`,
   * `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`, `scope`, `client_id`, `act`,
   * `may_act`, `auth_time`, `acr`, `amr`, `roles`, `groups`,
   * `entitlements`, `azp`, `sid`, `cnf`, `latticegate_upstream`,
   * `latticegate_test_token`) a schema may require and narrow, never supply
   * or change: an output that changes or adds one is refused with
   * `ERR_CONFIGURATION`, one that leaves one out gets it back from the
   * token. An asynchronous schema has 5 seconds.
   */
  readonly claims?: ClaimsSchema;
}

/**
 * Options for {@link verify}. Name the `audience` (this service), or, only
 * if the issuer issues tokens for this service alone, set
 * `anyAudience: true`.
 */
export type VerifyOptions = VerifyOptionsBase &
  (
    | { readonly audience: string | readonly string[]; readonly anyAudience?: false }
    | { readonly anyAudience: true; readonly audience?: undefined }
  );

/** What {@link verify} returns. */
export interface VerifiedJwt<C = JwtClaims> {
  /** The claims, after every check passed. */
  readonly claims: C;
  /** The protected header. */
  readonly header: JwtHeader;
  /** The algorithm that verified the signature. */
  readonly algorithm: JwsAlgorithm;
  /** `true`: this build verifies post-quantum (ML-DSA) tokens only. */
  readonly postQuantum: boolean;
  /** The trusted issuer. */
  readonly issuer: string;
  /** The ID of the key that verified the token. */
  readonly keyId: string | null;
}

/**
 * Keys {@link verify} accepts: a public JWK, several, or a JWK Set (objects
 * or JSON text), or a remote JWK Set from `createRemoteJwkSet`
 * (`latticegate/jwks`), which is fetched, cached and refreshed for you.
 */
export type VerificationKeys = PublicJwk | readonly PublicJwk[] | JwkSet | string | RemoteJwkSet;

/**
 * Signs `claims` as a JWT with hedged ML-DSA.
 *
 * Adds `iat` (now) and `exp` (`iat` + `expiresIn`, default five minutes)
 * unless the claims set `exp`. The header is
 * `{"alg","kid","typ":"JWT"}`, with `alg` and `kid` from the key.
 *
 * @param claims Include `iss` and `aud`: verifiers require both.
 * @param privateKey A private JWK from {@link jwk.generate} (object or JSON text).
 *
 * @example
 * ```ts
 * const token = await jwt.sign(
 *   { iss: "https://id.example.com", sub: "user-123", aud: "orders-api" },
 *   privateKey,
 * );
 * ```
 */
export async function sign(claims: JwtClaims, privateKey: PrivateJwk | string, options?: SignOptions): Promise<string> {
  if (typeof claims !== "object" || claims === null || Array.isArray(claims)) {
    invalidArgument("claims must be an object, for example { iss, sub, aud }");
  }
  knownOptions(options, SIGN_OPTIONS, "options", "ERR_INVALID_ARGUMENT", SIGN_HINTS);
  if (options !== undefined) options = { ...options }; // one read of each option
  const claimsJson = json(claims, "claims");
  const key = jsonText(privateKey, "privateKey");
  const now = epochSeconds(options?.currentDate, "options.currentDate");
  const expiresIn =
    options?.expiresIn === undefined ? undefined : BigInt(integer(options.expiresIn, "options.expiresIn"));
  const type = options?.type === undefined ? undefined : text(options.type, "options.type");
  // On the runtime path the core checks the JWK without its seed and builds the bytes to sign; the
  // runtime checks the seed's public key and signs; the core assembles the token (decision record 0014).
  return signSplit(key, claimsJson, now, expiresIn, type);
}

const SIGN_OPTIONS = ["expiresIn", "type", "currentDate"] as const;
const SIGN_HINTS: Readonly<Record<string, string>> = {
  typ: "the typ header is set with the type option",
  algorithm: "the algorithm is the key's alg; generate the key with jwk.generate(algorithm)",
  alg: "the algorithm is the key's alg; generate the key with jwk.generate(algorithm)",
  kid: "the kid is the key's kid; set it with jwk.fromKeyPair(pair, { kid })",
  keyid: "the kid is the key's kid; set it with jwk.fromKeyPair(pair, { kid })",
  keyId: "the kid is the key's kid; set it with jwk.fromKeyPair(pair, { kid })",
  issuer: "put iss in the claims",
  audience: "put aud in the claims",
  subject: "put sub in the claims",
  notBefore: "put nbf (seconds since 1970) in the claims",
};

const VERIFY_OPTIONS = [
  "algorithms",
  "issuer",
  "audience",
  "anyAudience",
  "clockTolerance",
  "maxTokenLength",
  "typ",
  "currentDate",
  "claims",
] as const;

/**
 * What to do instead of options that other JWT libraries (the `jose` npm
 * package, jsonwebtoken) take and this one does not implement.
 */
const VERIFY_HINTS: Readonly<Record<string, string>> = {
  subject:
    "jwt.verify does not check sub; compare claims.sub yourself after it resolves, or put the subject check in your authorization code",
  maxTokenAge:
    "jwt.verify does not limit the age of a token beyond exp; issue short-lived tokens (jwt.sign's expiresIn, default 300 s) or compare claims.iat yourself",
  requiredClaims:
    "exp, iss and aud are always required; for any other claim, pass a schema of the claims: claims: z.object({ ... })",
  schema: "did you mean claims (a Standard Schema of the claims, such as z.object({ ... }))?",
  claimsSchema: "did you mean claims (a Standard Schema of the claims, such as z.object({ ... }))?",
  algorithm: 'did you mean algorithms (an array, for example ["ML-DSA-65"])?',
  alg: 'did you mean algorithms (an array, for example ["ML-DSA-65"])?',
  iss: "did you mean issuer?",
  aud: "did you mean audience?",
  audiences: "did you mean audience (a string or an array of strings)?",
  clockSkew: "did you mean clockTolerance (seconds)?",
  leeway: "did you mean clockTolerance (seconds)?",
  currentTime: "did you mean currentDate (a Date)?",
  now: "did you mean currentDate (a Date)?",
  type: "did you mean typ (the required typ header)?",
  ignoreExpiration:
    "expired tokens are always rejected: the client must get a new token. If clocks disagree, synchronize them; clockTolerance (seconds, default 60, at most 600) only covers small skew",
  complete: "jwt.verify always returns the header and the claims",
};

/**
 * Verifies a JWT and returns its claims. Rejects with a
 * {@link LatticegateError} whose `code` names the first check that failed
 * (`ERR_JWT_EXPIRED`, `ERR_JWT_SIGNATURE_INVALID`, ...).
 *
 * Checks, in order: length; compact form; header (`alg` in `algorithms`,
 * `crit`, `b64`, `typ`); claims JSON; `iss` equals `issuer`; key selection
 * by `alg` and `kid` among the keys you passed (keys embedded in the
 * token are never used); signature; `exp` (required), `nbf`, `iat` and
 * `aud`; a test token (`ERR_JWT_TEST_TOKEN`, unless the keys are those of a
 * test issuer's `authenticatorOptions()`); last, the `claims` schema if one is
 * given (`ERR_JWT_CLAIMS_REJECTED`).
 *
 * @param publicKeys The issuer's public JWK, an array of them, its JWK Set,
 *   or a remote JWK Set (`createRemoteJwkSet` from `latticegate/jwks`). With
 *   a remote set, a token whose key is not in the cached set makes the set
 *   be fetched again (at most once per cool-down) before the token is
 *   refused; a set that cannot be fetched rejects with
 *   `ERR_JWKS_UNAVAILABLE` or `ERR_JWKS_INVALID`, never with a token error.
 *
 * @example
 * ```ts
 * const { claims } = await jwt.verify(token, publicKey, {
 *   algorithms: ["ML-DSA-65"],
 *   issuer: "https://id.example.com",
 *   audience: "orders-api",
 * });
 * ```
 */
export async function verify<S extends ClaimsSchema>(
  token: string,
  publicKeys: VerificationKeys,
  options: VerifyOptions & { readonly claims: S },
): Promise<VerifiedJwt<ClaimsOf<S>>>;
export async function verify<C extends JwtClaims = JwtClaims>(
  token: string,
  publicKeys: VerificationKeys,
  options: VerifyOptions,
): Promise<VerifiedJwt<C>>;
export async function verify(
  token: string,
  publicKeys: VerificationKeys,
  options: VerifyOptions,
): Promise<VerifiedJwt<JwtClaims>> {
  if (typeof token !== "string") {
    invalidArgument("token must be a string (the compact JWT, without a 'Bearer ' prefix)");
  }
  if (token.startsWith("Bearer ") || token.startsWith("bearer ")) {
    invalidArgument("token starts with 'Bearer '; pass only the token after the scheme");
  }
  if (typeof options !== "object" || options === null) {
    invalidArgument("options are required: { algorithms, issuer, audience }");
  }
  knownOptions(options, VERIFY_OPTIONS, "options", "ERR_CONFIGURATION", VERIFY_HINTS);
  options = { ...options }; // one read of each option
  if (options.algorithms !== undefined && !Array.isArray(options.algorithms)) {
    invalidArgument('options.algorithms must be an array, for example ["ML-DSA-65"]');
  }
  const schema = claimsSchemaOption(options.claims, "options.claims");
  if (isClassicalKeySource(publicKeys)) {
    throw new LatticegateError("ERR_CONFIGURATION", `publicKeys ${CLASSICAL_KEYS_REFUSED}`, "configuration");
  }
  const source = keySourceOf(publicKeys);
  if (
    source === undefined &&
    typeof publicKeys === "object" &&
    publicKeys !== null &&
    typeof (publicKeys as { current?: unknown }).current === "function"
  ) {
    invalidArgument(
      "publicKeys looks like a remote JWK Set from another copy of latticegate: two copies are installed (check with " +
        "npm ls latticegate). Create it with createRemoteJwkSet from the same copy as this jwt.verify, or deduplicate the package",
    );
  }
  const keys = source === undefined ? jsonText(publicKeys, "publicKeys") : undefined;
  const audience =
    options.audience === undefined
      ? undefined
      : typeof options.audience === "string"
        ? [options.audience]
        : Array.isArray(options.audience)
          ? [...options.audience]
          : invalidArgument("options.audience must be a string or an array of strings");
  const optionsJson = json(
    {
      algorithms: options.algorithms === undefined ? undefined : [...options.algorithms],
      issuer: options.issuer,
      audience,
      anyAudience: options.anyAudience === true,
      clockTolerance:
        options.clockTolerance === undefined ? undefined : integer(options.clockTolerance, "options.clockTolerance"),
      maxTokenLength:
        options.maxTokenLength === undefined ? undefined : integer(options.maxTokenLength, "options.maxTokenLength"),
      typ:
        options.typ === undefined || typeof options.typ === "string"
          ? options.typ
          : invalidArgument('options.typ must be a string, for example "at+jwt"'),
      now: Number(epochSeconds(options.currentDate, "options.currentDate")),
    },
    "options",
  );
  // The length first, before a remote set is asked for keys: a token no verifier reads cannot make it fetch
  // (latticegate-tower, Go and Python answer it so too). The core checks it again, with every key source.
  const maxTokenLength = options.maxTokenLength ?? DEFAULT_MAX_TOKEN_LENGTH;
  if (source !== undefined && Number.isSafeInteger(maxTokenLength) && maxTokenLength > 0) {
    const length = utf8Length(token);
    if (length > maxTokenLength) {
      throw new LatticegateError(
        "ERR_JWT_TOO_LARGE",
        `token is ${length} bytes, more than the ${maxTokenLength}-byte limit; the issuer must issue smaller tokens ` +
          "(fewer or shorter claims). Raise the maxTokenLength option only if this service's configuration is the " +
          "mistake (its issuer's tokens are meant to be this large)",
        "malformed",
      );
    }
  }
  const allowed = options.algorithms;
  const verifyWith = async (keyText: string): Promise<VerifiedJwt> =>
    (await onRuntimePath(allowed))
      ? verifySplit(token, keyText, optionsJson)
      : verifyInCore(token, keyText, optionsJson);
  const verified = await verifyWithKeys(source, keys, verifyWith);
  // After every other check, so that only a token a trusted key really signed is reported as a test token.
  if (Object.hasOwn(verified.claims, TEST_TOKEN_CLAIM) && !acceptsTestTokens(publicKeys)) {
    throw new LatticegateError(
      "ERR_JWT_TEST_TOKEN",
      `the token carries ${TEST_TOKEN_CLAIM}: a test issuer (latticegate/testing) made it, and a test token reached a real ` +
        "verifier, which never accepts one. A test issuer is wired into code that verifies real requests, or its key is " +
        "trusted there: remove it. In tests, build the verifier from the test issuer's authenticatorOptions()",
      "policy",
    );
  }
  if (schema === undefined) return verified;
  // Last: the schema sees only a token that passed every other check.
  return { ...verified, claims: await applyClaimsSchema(schema, verified.claims) };
}

/** The longest token verified by default, in bytes (Rust's `DEFAULT_MAX_TOKEN_LEN`). */
const DEFAULT_MAX_TOKEN_LENGTH = 16_384;

/** The length of `text` in UTF-8, as the core counts it. */
function utf8Length(text: string): number {
  return new TextEncoder().encode(text).length;
}

async function verifyWithKeys(
  source: ReturnType<typeof keySourceOf>,
  keys: string | undefined,
  verifyWith: (keyText: string) => Promise<VerifiedJwt>,
): Promise<VerifiedJwt> {
  if (source === undefined) {
    return verifyWith(keys as string);
  }
  const snapshot = await source.current();
  try {
    return await verifyWith(snapshot.text);
  } catch (error) {
    if (!(error instanceof LatticegateError) || error.code !== "ERR_JWT_KEY_NOT_FOUND") throw error;
    // The issuer may have rotated its key: ask for the set again. The key
    // source decides whether a fetch is allowed now (one per cool-down).
    let fresh: KeySnapshot;
    try {
      fresh = await source.refresh(snapshot);
    } catch {
      throw error;
    }
    if (fresh === snapshot) throw error;
    return verifyWith(fresh.text);
  }
}
