/**
 * Protect an HTTP API with post-quantum bearer tokens, in any framework.
 *
 * ```ts
 * import { createAuthenticator } from "latticegate/auth";
 *
 * const auth = createAuthenticator({
 *   issuer: "https://id.example.com",
 *   audience: "orders-api",
 *   jwksUri: "https://id.example.com/.well-known/jwks.json",
 * });
 *
 * try {
 *   const { claims } = await auth.authenticate(request);
 * } catch (error) {
 *   const { status, headers, body } = auth.failure(error);
 *   return Response.json(body, { status, headers });
 * }
 * ```
 *
 * The framework adapters (`latticegate/hono`, `latticegate/express`,
 * `latticegate/fastify`, `latticegate/tanstack-start`) are a few lines over
 * this.
 *
 * What it checks, in order: exactly one `Authorization: Bearer` header
 * (RFC 6750, Section 2.1: header only, never a query parameter; scheme
 * case-insensitive; one `b64token`, no whitespace inside); then
 * `jwt.verify` with your issuer, audience, algorithms and `typ`; then the
 * `claims` schema, if you gave one; then the required scopes. How each
 * failure is answered is in {@link AuthFailure}.
 *
 * @module
 */

import "#platform";
import { applyClaimsSchema, type ClaimsOf, type ClaimsSchema, claimsSchemaOption } from "./claims.js";
import { configurationError, LatticegateError } from "./errors.js";
import { bearerToken, privateMember, type RequestLike } from "./http.js";
import type { JwkSet, JwsAlgorithm } from "./jwk.js";
import { createRemoteJwkSet } from "./jwks.js";
import { type JwtClaims, type VerificationKeys, type VerifiedJwt, verify } from "./jwt.js";
import { CLASSICAL_KEYS_REFUSED, isClassicalKeySource, keySourceOf, type RemoteJwkSet } from "./keysource.js";
import { algorithms as mldsaAlgorithms } from "./mldsa.js";
import { check, describe, type Profile, profiles } from "./policy.js";
import { headerAlgorithm, type TelemetryOptions, verificationTelemetry } from "./telemetry.js";
import { knownOptions } from "./util.js";

export type { ClaimsOf, ClaimsSchema, StandardSchemaV1, TypedClaims, VerifiedClaims } from "./claims.js";
export type { RequestLike } from "./http.js";
export type { RemoteJwkSet } from "./keysource.js";
export type {
  TelemetryAttributes,
  TelemetryCounter,
  TelemetryHistogram,
  TelemetryInstrumentOptions,
  TelemetryMeter,
  TelemetryOptions,
  TelemetrySpan,
  TelemetryTracer,
} from "./telemetry.js";

interface AuthenticatorOptionsBase<S> {
  /** The `iss` your tokens carry. Required. */
  readonly issuer: string;
  /**
   * The issuer's public keys: a public JWK, several, a JWK Set (objects or
   * JSON text), or a remote set from `createRemoteJwkSet`. Give this or
   * `jwksUri`.
   */
  readonly keys?: VerificationKeys;
  /** Shorthand for `keys: createRemoteJwkSet(jwksUri)` with its defaults. Give this or `keys`. */
  readonly jwksUri?: string;
  /**
   * The algorithms to accept. Give this or `profile`, or neither: then the
   * post-quantum algorithms the `pq-web` profile allows for verification
   * today (`["ML-DSA-44", "ML-DSA-65"]`).
   */
  readonly algorithms?: readonly JwsAlgorithm[];
  /**
   * Accept the ML-DSA algorithms this policy profile allows for verification
   * on the current date (UTC), for example `"cnsa2-strict"` for ML-DSA-87
   * only. Re-evaluated each day.
   */
  readonly profile?: Profile;
  /** The required `typ` header (compared case-insensitively). Default `"at+jwt"` (RFC 9068 access tokens). */
  readonly typ?: string;
  /** Clock-skew allowance in seconds. Default 60, at most 600. */
  readonly clockTolerance?: number;
  /**
   * Scopes the token must grant, all of them, from its space-separated
   * `scope` claim (RFC 9068, Section 2.2.3; RFC 8693, Section 4.2).
   * Missing ones are answered with 403 `insufficient_scope`.
   */
  readonly scopes?: readonly string[];
  /**
   * Called with every failure (as a `LatticegateError` with its `code`) and
   * the request, before it is answered. Log here: responses never say why a
   * token was refused. With `jwksUri`, also called with `request` undefined
   * when a refetch of the JWK Set fails or is refused while the cached set is
   * still in use (no request fails then, so nothing else would report it).
   * Exceptions it throws are ignored.
   */
  readonly onError?: (error: LatticegateError, request: RequestLike | undefined) => void;
  /**
   * A Standard Schema of the claims (zod, valibot, arktype, ...), such as
   * `z.object({ orgId: z.string() })`. It runs after every check of the
   * token has passed and before the scopes are checked; a token whose claims
   * it refuses is answered 401 `invalid_token` (`ERR_JWT_CLAIMS_REJECTED`,
   * with the paths of the issues, to `onError`). The verified token's
   * `claims` then have the schema's output type. For the claims the token
   * decides (the registered claims, `scope`, `client_id`, `act`, `may_act`,
   * `auth_time`, `acr`, `amr`, `roles`, `groups`, `entitlements`, `azp`,
   * `sid`, `cnf`, `latticegate_upstream`, `latticegate_test_token`) it may
   * require and narrow, never supply or change. Asynchronous schemas are
   * awaited, for at most 5 seconds (then ERR_CONFIGURATION, 500).
   */
  readonly claims?: S;
  /**
   * OpenTelemetry instruments, from `@opentelemetry/api` (which this package
   * does not depend on): `{ meter: metrics.getMeter("latticegate"), tracer:
   * trace.getTracer("latticegate") }`, either or both. Records the counter
   * `latticegate.verifications` and the histogram
   * `latticegate.verification.duration` with the meter, a span
   * `latticegate.verify` per request with the tracer, and, with `jwksUri`,
   * the JWK Set fetches (`latticegate.jwks.fetches`, span
   * `latticegate.jwks.fetch`). Attributes take values from closed sets only
   * (outcome, the algorithm's name and class, the error code), never the
   * token, a claim, a key or a message:
   * https://latticegate.dev/docs/reference/telemetry. Without it nothing is
   * recorded. Whatever the meter, tracer or an exporter throws is ignored.
   */
  readonly telemetry?: TelemetryOptions;
}

/**
 * Options for {@link createAuthenticator}: `issuer`, the keys (`keys` or
 * `jwksUri`), and `audience` (this API's name), or `anyAudience: true`
 * only if the issuer issues tokens for this API alone.
 */
export type AuthenticatorOptions<S extends ClaimsSchema | undefined = undefined> = AuthenticatorOptionsBase<S> &
  (
    | { readonly audience: string | readonly string[]; readonly anyAudience?: false }
    | { readonly anyAudience: true; readonly audience?: undefined }
  );

/** A verified request: the token's claims and header, and its scopes. */
export interface AuthResult<C = JwtClaims> extends VerifiedJwt<C> {
  /** The token's scopes, from its `scope` claim. */
  readonly scopes: readonly string[];
}

/**
 * How to answer a failed authentication. The body never says why; the
 * reason goes to `onError`.
 *
 * The same table as the Rust layer `latticegate-tower` (RFC 6750,
 * Section 3.1):
 *
 * | Status | `WWW-Authenticate` | When |
 * | --- | --- | --- |
 * | 401 | `Bearer` | No Authorization header, or another scheme |
 * | 400 | `Bearer error="invalid_request"` | A malformed Authorization header: more than one, no token, whitespace or a character outside `b64token` in the token, bytes that are not visible ASCII |
 * | 401 | `Bearer error="invalid_token"` | A token that fails verification: malformed, forged, expired, another issuer, audience, key or `typ`, a classical algorithm |
 * | 403 | `Bearer error="insufficient_scope", scope="…"` | A valid token without a required scope; `scope` lists every required scope |
 * | 503 | none; `Retry-After: <seconds until the next fetch attempt>` | The issuer's JWK Set cannot be fetched or used |
 * | 500 | none | Anything else (a bug or a broken configuration) |
 */
export interface AuthFailure {
  readonly status: 400 | 401 | 403 | 500 | 503;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: { readonly error: string; readonly message: string };
}

/** What {@link createAuthenticator} returns. `C` is the claims type: the `claims` schema's output, or `JwtClaims`. */
export interface Authenticator<C = JwtClaims> {
  /**
   * Authenticates a request (a Fetch `Request` or `Headers`, a Node.js
   * request, or a header object). Resolves to the verified token or rejects
   * with a `LatticegateError`; pass that to {@link failure}.
   */
  authenticate(request: RequestLike): Promise<AuthResult<C>>;
  /** The HTTP answer for an error `authenticate` rejected with. */
  failure(error: unknown): AuthFailure;
  /**
   * Resolves once the configuration is known to work: the policy profile is
   * loaded, and static keys fit the algorithms it allows. Rejects with
   * `ERR_CONFIGURATION` (or `ERR_PROFILE_INVALID`) otherwise. Optional: call
   * it at start-up to fail there instead of answering 500 to every request.
   * A failure found when the authenticator is created is also passed to
   * `onError` with `request` undefined.
   */
  ready(): Promise<void>;
}

const OPTIONS = [
  "issuer",
  "audience",
  "anyAudience",
  "keys",
  "jwksUri",
  "algorithms",
  "profile",
  "typ",
  "clockTolerance",
  "scopes",
  "onError",
  "claims",
  "telemetry",
] as const;
/** For an option that would say which paths need a token: that is the routing's job, never a comparison of paths here. */
const SCOPE_HINT =
  "every request the middleware is given must carry a valid token: put it on the routes to protect with the " +
  'framework\'s own routing (app.use("/api", auth), a route group, a guard). In latticegate/sveltekit and ' +
  'latticegate/astro, requireAuth(options).under("/api")';
const HINTS: Readonly<Record<string, string>> = {
  iss: "did you mean issuer?",
  aud: "did you mean audience?",
  jwks: "did you mean jwksUri (a URL) or keys (the keys themselves)?",
  jwksUrl: "did you mean jwksUri?",
  jwks_uri: "did you mean jwksUri?",
  publicKey: "did you mean keys?",
  secret: "HMAC tokens are never accepted; pass the issuer's public ML-DSA keys as keys, or jwksUri",
  algorithm: 'did you mean algorithms (an array, for example ["ML-DSA-65"])?',
  scope: "did you mean scopes (an array of required scopes)?",
  requiredScopes: "did you mean scopes?",
  type: "did you mean typ?",
  credentialsRequired: "every request must carry a valid token; leave public routes out of the middleware instead",
  optional: "every request must carry a valid token; leave public routes out of the middleware instead",
  getToken: "tokens are read from the Authorization header only (RFC 6750); never from the URL, cookies or the body",
  paths: SCOPE_HINT,
  path: SCOPE_HINT,
  only: SCOPE_HINT,
  exclude: SCOPE_HINT,
  unless: SCOPE_HINT,
  publicPaths: SCOPE_HINT,
  subject:
    "check claims.sub yourself after authentication, or describe it in the claims schema (claims: z.object({ ... }))",
  requiredClaims: "describe the claims you require with a schema: claims: z.object({ ... }) (any Standard Schema)",
  schema: "did you mean claims (a Standard Schema of the claims, such as z.object({ ... }))?",
  claimsSchema: "did you mean claims (a Standard Schema of the claims, such as z.object({ ... }))?",
  validate: "did you mean claims (a Standard Schema of the claims, such as z.object({ ... }))?",
  meter: 'the Meter goes in telemetry: { meter: metrics.getMeter("latticegate") }',
  tracer: 'the Tracer goes in telemetry: { tracer: trace.getTracer("latticegate") }',
  metrics: "did you mean telemetry (an OpenTelemetry Meter and Tracer: { meter, tracer })?",
  openTelemetry: "did you mean telemetry (an OpenTelemetry Meter and Tracer: { meter, tracer })?",
};

const DEFAULT_PROFILE = "pq-web";
const SCOPE_TOKEN = /^[\x21\x23-\x5b\x5d-\x7e]+$/; // RFC 6749, Section 3.3

/**
 * Creates an authenticator. Checks the options at once and throws
 * `ERR_CONFIGURATION` naming what to change.
 */
export function createAuthenticator<S extends ClaimsSchema | undefined = undefined>(
  options: AuthenticatorOptions<S>,
): Authenticator<ClaimsOf<S>> {
  if (typeof options !== "object" || options === null) {
    configurationError("createAuthenticator needs { issuer, audience, jwksUri or keys }");
  }
  knownOptions(options, OPTIONS, "options", "ERR_CONFIGURATION", HINTS);
  // One read of each option: a getter or a Proxy cannot answer differently later.
  options = { ...options };
  if (typeof options.issuer !== "string" || options.issuer === "") {
    configurationError('options.issuer is required: the iss of your tokens, such as "https://id.example.com"');
  }
  const issuer = options.issuer;
  if (options.anyAudience !== undefined && typeof options.anyAudience !== "boolean") {
    configurationError("options.anyAudience must be true or false");
  }
  const anyAudience = options.anyAudience === true;
  let audience: string[] | undefined;
  if (options.audience !== undefined) {
    const a = options.audience;
    audience = typeof a === "string" ? [a] : Array.isArray(a) ? [...a] : [];
    if (audience.length === 0 || audience.some((value) => typeof value !== "string" || value === "")) {
      configurationError(
        'options.audience must be this API\'s name (a non-empty string or array), such as "orders-api"',
      );
    }
  }
  if (anyAudience && audience !== undefined) {
    configurationError("options.audience and anyAudience: true exclude each other; name the audience");
  }
  if (!anyAudience && audience === undefined) {
    configurationError(
      'options.audience is required: the aud value that names this API, such as "orders-api" (or anyAudience: true, ' +
        "only if the issuer issues tokens for this API alone)",
    );
  }
  const onError = options.onError;
  if (onError !== undefined && typeof onError !== "function") configurationError("options.onError must be a function");
  const report = (error: LatticegateError, request: RequestLike | undefined): void => {
    if (onError === undefined) return;
    try {
      const result = onError(error, request) as unknown;
      if (result instanceof Promise) result.catch(() => undefined);
    } catch {
      // A logging hook must not change how the request is answered.
    }
  };
  // Checked before the keys, so that a remote set made from jwksUri gets a telemetry option already checked.
  const telemetry = verificationTelemetry(options.telemetry, "options.telemetry");
  const { keys, staticAlgorithms } = keysOption(
    options.keys,
    options.jwksUri,
    (error) => report(error, undefined),
    telemetry === undefined ? undefined : options.telemetry,
  );
  const remote = keySourceOf(keys) === undefined ? undefined : (keys as RemoteJwkSet);
  if (options.algorithms !== undefined && options.profile !== undefined) {
    configurationError("give options.algorithms or options.profile, not both");
  }
  let fixedAlgorithms: JwsAlgorithm[] | undefined;
  if (options.algorithms !== undefined) {
    const list = options.algorithms;
    if (!Array.isArray(list) || list.length === 0 || list.some((a) => !mldsaAlgorithms.includes(a))) {
      configurationError(
        `options.algorithms must be a non-empty array of ${mldsaAlgorithms.map((a) => JSON.stringify(a)).join(", ")}; ` +
          "classical algorithms (RS256, ES256, EdDSA), HMAC and none are never accepted here",
      );
    }
    fixedAlgorithms = [...list];
    // Static keys that no allowed algorithm fits would refuse every token: say so now.
    checkKeysFit(staticAlgorithms, fixedAlgorithms, "options.algorithms");
  }
  // A custom profile object is read again at each day's evaluation (it is
  // configuration data, re-evaluated daily); everything else is copied now.
  const profile = options.profile ?? DEFAULT_PROFILE;
  if (typeof profile === "string" && !profiles.includes(profile)) {
    configurationError(
      `options.profile ${JSON.stringify(profile)} is not a built-in profile; use one of ${profiles.join(", ")}`,
    );
  }
  if (
    typeof profile !== "string" &&
    (typeof profile !== "object" || profile === null || typeof profile.toml !== "string")
  ) {
    configurationError('options.profile must be a built-in profile name or { toml: "..." }');
  }
  const typ = options.typ ?? "at+jwt";
  if (typeof typ !== "string" || typ === "")
    configurationError('options.typ must be a non-empty string such as "at+jwt"');
  const clockTolerance = options.clockTolerance;
  if (
    clockTolerance !== undefined &&
    (!Number.isSafeInteger(clockTolerance) || clockTolerance < 0 || clockTolerance > 600)
  ) {
    configurationError("options.clockTolerance must be whole seconds between 0 and 600");
  }
  const scopes = options.scopes === undefined ? [] : [...options.scopes];
  if (!Array.isArray(options.scopes ?? []) || scopes.some((s) => typeof s !== "string" || !SCOPE_TOKEN.test(s))) {
    configurationError('options.scopes must be an array of scope names without spaces, such as ["orders:read"]');
  }
  // Read now: a change to the schema object later changes nothing here.
  const schema = claimsSchemaOption(options.claims, "options.claims");
  // The policy decision depends on the date: evaluate it once per UTC day.
  // A failed evaluation is never kept: the next request evaluates again, so a
  // transient failure (the WebAssembly module failing to load once) does not
  // refuse every request until midnight.
  let decided: { readonly day: string; readonly algorithms: Promise<JwsAlgorithm[]> } | undefined;
  const acceptedAlgorithms = (): Promise<JwsAlgorithm[]> => {
    if (fixedAlgorithms !== undefined) return Promise.resolve(fixedAlgorithms);
    const day = new Date().toISOString().slice(0, 10);
    if (decided?.day !== day) {
      const entry = {
        day,
        algorithms: profileAlgorithms(profile, day).then((algorithms) => {
          checkKeysFit(staticAlgorithms, algorithms, `the ${typeof profile === "string" ? profile : "custom"} profile`);
          return algorithms;
        }),
      };
      decided = entry;
      entry.algorithms.catch(() => {
        if (decided === entry) decided = undefined;
      });
    }
    return decided.algorithms;
  };
  // Start now, so that the policy module is loaded and a broken custom
  // profile is found before the first request needs it; that request then
  // gets the error (ERR_PROFILE_INVALID, a configuration error, answered 500).
  // A failure here is reported to onError at once (request undefined), and to
  // ready() and the first request.
  acceptedAlgorithms().catch((error: unknown) => report(normalize(error), undefined));

  return Object.freeze({
    async authenticate(request: RequestLike): Promise<AuthResult<ClaimsOf<S>>> {
      const observe = telemetry?.();
      let token: string | undefined;
      try {
        token = bearerToken(request);
        const verified = await verify(token, keys, {
          algorithms: await acceptedAlgorithms(),
          issuer,
          ...(anyAudience ? { anyAudience: true as const } : { audience: audience as string[] }),
          typ,
          ...(clockTolerance === undefined ? {} : { clockTolerance }),
        });
        // A valid token whose claims the schema refuses is not valid for this API (401), checked before scopes (403).
        const claims = schema === undefined ? verified.claims : await applyClaimsSchema(schema, verified.claims);
        const granted = grantedScopes(claims.scope, scopes.length > 0);
        const missing = scopes.filter((scope) => !granted.includes(scope));
        if (missing.length > 0) {
          throw new LatticegateError(
            "ERR_INSUFFICIENT_SCOPE",
            `the token does not grant ${missing.map((s) => JSON.stringify(s)).join(", ")} (it grants ${granted.length === 0 ? "no scope" : granted.map((s) => JSON.stringify(s)).join(", ")}); the issuer must put the scope in the token's scope claim`,
            "policy",
          );
        }
        observe?.({ outcome: "accepted", alg: verified.header.alg });
        return Object.freeze({ ...verified, claims, scopes: Object.freeze(granted) }) as AuthResult<ClaimsOf<S>>;
      } catch (error) {
        const failure = normalize(error);
        report(failure, request);
        if (observe !== undefined) {
          const { status } = describeFailure(failure, 1, scopes);
          const outcome = status === 503 ? "unavailable" : status === 500 ? "error" : "refused";
          observe({ outcome, alg: headerAlgorithm(token), code: failure.code });
        }
        throw failure;
      }
    },

    failure(error: unknown): AuthFailure {
      const source = keySourceOf(remote);
      return describeFailure(error, source === undefined ? 30 : source.retryAfter(), scopes);
    },

    async ready(): Promise<void> {
      try {
        await acceptedAlgorithms();
      } catch (error) {
        throw normalize(error);
      }
    },
  });
}

/**
 * Throws `ERR_CONFIGURATION` if static keys were given and none of them is for
 * one of `algorithms`: every token would then be refused.
 */
function checkKeysFit(keyAlgorithms: readonly string[] | undefined, algorithms: readonly string[], source: string) {
  if (keyAlgorithms === undefined || keyAlgorithms.length === 0) return;
  if (keyAlgorithms.some((algorithm) => algorithms.includes(algorithm))) return;
  configurationError(
    `options.keys are for ${[...new Set(keyAlgorithms)].join(", ")}, but ${source} accepts only ${algorithms.join(", ")}, ` +
      "so every token would be refused. Use the issuer's keys of an accepted algorithm (make the issuer sign with one). " +
      "Change algorithms or the profile only if this service's configuration is the mistake",
  );
}

function keysOption(
  keys: unknown,
  jwksUri: unknown,
  onRefreshError: (error: LatticegateError) => void,
  telemetry: TelemetryOptions | undefined,
): { readonly keys: VerificationKeys; readonly staticAlgorithms: readonly string[] | undefined } {
  if (keys !== undefined && jwksUri !== undefined) {
    configurationError("give options.keys or options.jwksUri, not both");
  }
  if (jwksUri !== undefined) {
    if (typeof jwksUri !== "string") configurationError("options.jwksUri must be a URL string");
    return {
      keys: createRemoteJwkSet(jwksUri, { onError: onRefreshError, ...(telemetry === undefined ? {} : { telemetry }) }),
      staticAlgorithms: undefined,
    };
  }
  if (keys === undefined || keys === null) {
    configurationError(
      "options.jwksUri (the issuer's JWK Set URL) or options.keys (its public keys) is required; the keys come from your configuration, never from the token",
    );
  }
  if (isClassicalKeySource(keys)) configurationError(`options.keys ${CLASSICAL_KEYS_REFUSED}`);
  if (keySourceOf(keys) !== undefined) return { keys: keys as RemoteJwkSet, staticAlgorithms: undefined };
  if (typeof (keys as { current?: unknown }).current === "function") {
    configurationError(
      "options.keys looks like a remote JWK Set from another copy of latticegate: two copies are installed " +
        "(check with npm ls latticegate). Create it with createRemoteJwkSet from the same copy as createAuthenticator, " +
        "or deduplicate the package",
    );
  }
  let parsed: unknown = keys;
  if (typeof keys === "string") {
    try {
      parsed = JSON.parse(keys);
    } catch {
      configurationError(
        "options.keys is a string but not JSON; pass a public JWK, a JWK Set, or use jwksUri for a URL",
      );
    }
  }
  const list: readonly unknown[] = Array.isArray(parsed)
    ? parsed
    : typeof parsed === "object" && parsed !== null && Array.isArray((parsed as { keys?: unknown }).keys)
      ? (parsed as JwkSet).keys
      : [parsed];
  for (const [index, key] of list.entries()) {
    const secret = privateMember(key);
    if (secret !== undefined) {
      configurationError(
        `options.keys${list.length > 1 ? `[${index}]` : ""} contains private key material (${secret}); verifiers take public keys only: pass await jwk.toPublic(key)`,
      );
    }
    if (typeof key !== "object" || key === null) {
      configurationError(
        "options.keys must be public JWKs (objects), a JWK Set, or a remote set from createRemoteJwkSet",
      );
    }
  }
  const staticAlgorithms = list
    .map((key) => (key as { alg?: unknown }).alg)
    .filter((alg): alg is string => typeof alg === "string");
  // The keys as text, taken now: changing the caller's objects later must not change what is trusted.
  let text: string;
  try {
    text = typeof keys === "string" ? keys : JSON.stringify(keys);
  } catch {
    return configurationError("options.keys cannot be written as JSON; pass public JWKs, a JWK Set or its JSON text");
  }
  return { keys: text, staticAlgorithms };
}

/** The ML-DSA algorithms `profile` allows for verification on `day`. */
async function profileAlgorithms(profile: Profile, day: string): Promise<JwsAlgorithm[]> {
  const summary = await describe(profile);
  // policy.check is the authority: an algorithm the profile does not list is "denied" ("not-listed").
  const accepted: JwsAlgorithm[] = [];
  for (const algorithm of mldsaAlgorithms) {
    if ((await check(profile, algorithm, "verify", { date: day })).permitted) accepted.push(algorithm);
  }
  if (accepted.length === 0) {
    throw new LatticegateError(
      "ERR_CONFIGURATION",
      `profile ${summary.name} allows no ML-DSA algorithm for verification on ${day}; this package verifies ML-DSA tokens only. This service's configuration is the mistake: choose a profile that allows ML-DSA, or set algorithms`,
      "configuration",
    );
  }
  return accepted;
}

function grantedScopes(claim: unknown, required: boolean): string[] {
  if (claim === undefined) return [];
  if (typeof claim === "string") return claim.split(" ").filter((scope) => scope !== "");
  if (!required) return [];
  // As latticegate-tower: a scope claim of the wrong type is an invalid token, not a missing scope.
  throw new LatticegateError(
    "ERR_JWT_INVALID_CLAIM",
    `the token's scope claim is ${Array.isArray(claim) ? "an array" : typeof claim}; it must be one string of space-separated scopes (RFC 9068, Section 2.2.3)`,
    "malformed",
  );
}

function normalize(error: unknown): LatticegateError {
  if (error instanceof LatticegateError) return error;
  return new LatticegateError(
    "ERR_INTERNAL",
    `authentication failed unexpectedly: ${error instanceof Error ? error.message : String(error)}`,
    "internal",
    { cause: error },
  );
}

const NO_STORE = { "cache-control": "no-store" } as const;

/** Maps an authentication error to its HTTP answer. */
function describeFailure(error: unknown, retryAfter: number, scopes: readonly string[]): AuthFailure {
  const code = error instanceof LatticegateError ? error.code : undefined;
  const kind = error instanceof LatticegateError ? error.kind : undefined;
  if (code === "ERR_BEARER_MISSING") {
    return failure(401, { "www-authenticate": "Bearer" }, "unauthorized", "Authentication required.");
  }
  if (code === "ERR_BEARER_MULTIPLE" || code === "ERR_BEARER_MALFORMED") {
    return failure(400, { "www-authenticate": 'Bearer error="invalid_request"' }, "invalid_request", "Bad request.");
  }
  if (code === "ERR_INSUFFICIENT_SCOPE") {
    // RFC 6750, Section 3: the scope attribute names the scopes needed. Scope
    // tokens (RFC 6749, Section 3.3) cannot hold a quote, a backslash, a space,
    // CR, LF or non-ASCII; they were checked when the options were, and are
    // checked again here: an attribute that could inject anything is left out.
    const safe = scopes.length > 0 && scopes.every((scope) => SCOPE_TOKEN.test(scope));
    const scope = safe ? `, scope="${scopes.join(" ")}"` : "";
    return failure(
      403,
      { "www-authenticate": `Bearer error="insufficient_scope"${scope}` },
      "insufficient_scope",
      "The access token does not allow this request.",
    );
  }
  if (kind === "unavailable") {
    return failure(
      503,
      { "retry-after": String(Math.max(1, Math.ceil(retryAfter))) },
      "temporarily_unavailable",
      "Try again later.",
    );
  }
  if (kind === "malformed" || kind === "policy" || kind === "signature") {
    return failure(
      401,
      { "www-authenticate": 'Bearer error="invalid_token"' },
      "invalid_token",
      "The access token is not valid.",
    );
  }
  return failure(500, {}, "server_error", "Internal error.");
}

function failure(
  status: AuthFailure["status"],
  headers: Record<string, string>,
  error: string,
  message: string,
): AuthFailure {
  return Object.freeze({
    status,
    headers: Object.freeze({ ...NO_STORE, ...headers }),
    body: Object.freeze({ error, message }),
  });
}
