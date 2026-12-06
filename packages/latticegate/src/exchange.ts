/**
 * Keep your identity provider; make everything behind it post-quantum.
 *
 * Hosted identity providers (Clerk, Auth0, Supabase Auth, Okta, Entra) sign
 * their access tokens with RS256 or ES256, and their customers cannot
 * change that. An exchange verifies the provider's token once, at your edge,
 * and mints a short-lived ML-DSA access token for one of your services (an
 * OAuth 2.0 token exchange, RFC 8693). Every service behind the edge then
 * verifies post-quantum tokens only, with `requireAuth`.
 *
 * ```ts
 * import { clerk, createTokenExchange } from "latticegate/exchange";
 *
 * const tokens = createTokenExchange({
 *   upstream: clerk({ frontendApi: "https://clerk.example.com", authorizedParties: ["https://app.example.com"] }),
 *   issuer: "https://edge.example.com",
 *   key: process.env.EXCHANGE_PRIVATE_JWK,
 *   audiences: ["orders-api"],
 * });
 * const { accessToken } = await tokens.exchange(clerkSessionToken, { audience: "orders-api" });
 * ```
 *
 * **What stays classical.** The provider's login and its token are still
 * RS256 or ES256: someone who can forge the provider's signature (with a
 * quantum computer, or the provider's key) gets a token the exchange will
 * exchange. The exchange moves everything behind it to post-quantum
 * signatures and is the one place to change when the provider signs with
 * ML-DSA. Every minted token says where it came from in its
 * `latticegate_upstream` claim.
 *
 * @module
 */

import "#platform";
import {
  CLAIM_RULES,
  CLASSICAL_ALGORITHMS,
  type ClassicalAlgorithm,
  type ClassicalPolicy,
  type ClassicalSnapshot,
  createClassicalKeySet,
  mediaType,
  quote,
  verifyClassical,
} from "./classical.js";
import { configurationError, invalidArgument, LatticegateError } from "./errors.js";
import { base64url, type HeaderRecord, missingKeyMessage, type RequestLike, webCrypto } from "./http.js";
import { createIssuer, type Issuer } from "./issuer.js";
import type { JwkSet, PrivateJwk, PublicJwk } from "./jwk.js";
import { checkUrl, type KeyCache } from "./keycache.js";
import { TEST_TOKEN_CLAIM } from "./keysource.js";
import { json, knownOptions } from "./util.js";

export type { ClaimRule, ClassicalAlgorithm } from "./classical.js";

/**
 * What the exchange does with each registered claim that restricts or
 * qualifies a provider's token: `checked`, `refused` (a token with it is not
 * exchanged, because the restriction cannot be enforced or carried),
 * `carried` (validated, into the minted token) or `ignored` (not copied). The
 * README prints this table.
 */
export const RESTRICTING_CLAIMS = CLAIM_RULES;
export type { RequestLike } from "./http.js";

// ------------------------------------------------------------------ constants

/** The `grant_type` of a token exchange (RFC 8693, Section 2.1). */
export const TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange";
/** The token type of an OAuth access token (RFC 8693, Section 3): what the exchange issues. */
export const ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";
/** The token type of a JWT (RFC 8693, Section 3); accepted as a `subject_token_type`. */
export const JWT_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:jwt";
/**
 * The claim every minted token carries: `{ "iss": <the provider's iss>,
 * "alg": <the provider token's alg> }`. Every `alg` it can hold is classical
 * and quantum-vulnerable, so a verifier can tell a token whose origin was a
 * provider's RS256 or ES256 signature from one an ML-DSA issuer signed
 * directly. A private claim name (RFC 7519, Section 4.3), prefixed with the
 * project's name. It is not `act` (RFC 8693, Section 4.1), which says who acts
 * for the subject: when the provider's token has an `act` (an impersonation,
 * an agent), the minted token carries `act` with the actor's `sub` too.
 */
export const UPSTREAM_CLAIM = "latticegate_upstream";
/** The largest token-exchange request body read, in bytes (a 16 KiB provider token and the other parameters fit). */
export const MAX_EXCHANGE_BODY = 32_768;
/** How long the handler waits for a request body, in milliseconds, before answering 400. */
export const EXCHANGE_BODY_TIMEOUT_MS = 10_000;
/** The largest JSON of the claims `mapClaims` adds, in bytes. */
export const MAX_MAPPED_CLAIMS_BYTES = 4096;

/**
 * Claims the exchange sets itself, which `mapClaims` may not return: the
 * registered claims that decide who a token is for and how long it lives, the
 * RFC 8693 delegation and confirmation claims (`act`, `may_act`, `cnf`: the
 * exchange sets `act` itself from a validated actor), the granted `scope`,
 * names of header parameters, {@link UPSTREAM_CLAIM}, and the test-token
 * marker of `latticegate/testing` (`latticegate_test_token`), which every real
 * verifier refuses: copying user-editable data into it would get a user's
 * tokens refused everywhere.
 */
export const OWNED_CLAIMS: readonly string[] = Object.freeze([
  "iss",
  "sub",
  "aud",
  "exp",
  "iat",
  "nbf",
  "jti",
  "scope",
  "act",
  "may_act",
  "cnf",
  "typ",
  "alg",
  "kid",
  UPSTREAM_CLAIM,
  TEST_TOKEN_CLAIM,
]);

// ------------------------------------------------------------------ presets

/** A provider description made by {@link clerk}, {@link auth0}, {@link supabase} or {@link oidc}. */
export interface Upstream {
  /** The preset that made it. */
  readonly provider: "clerk" | "auth0" | "supabase" | "oidc";
  /** The exact `iss` of the provider's tokens. */
  readonly issuer: string;
  /** Where the provider's public keys are fetched. */
  readonly jwksUri: string;
  /** The algorithms accepted from the provider. All are classical and quantum-vulnerable. */
  readonly algorithms: readonly ClassicalAlgorithm[];
  /** Which tokens are accepted, in words. */
  readonly accepts: string;
}

/** The claims of a verified provider token, as {@link TokenExchangeOptions.mapClaims} and `scopes` receive them. */
export interface UpstreamClaims {
  readonly iss: string;
  readonly sub: string;
  readonly exp: number;
  readonly [claim: string]: unknown;
}

interface UpstreamRules {
  readonly policy: Omit<ClassicalPolicy, "clockTolerance">;
  readonly emptyHint: string;
  /** Refuses tokens of another kind than the preset accepts, with ERR_EXCHANGE_TOKEN_KIND. */
  readonly check: (claims: Readonly<Record<string, unknown>>) => void;
}

/** The rules behind each description; a description not made by a preset has none and is refused. */
const rules = new WeakMap<Upstream, UpstreamRules>();

function upstream(description: Upstream, details: UpstreamRules): Upstream {
  const frozen = Object.freeze({ ...description, algorithms: Object.freeze([...description.algorithms]) });
  rules.set(frozen, details);
  return frozen;
}

/** A boolean option: absent (false), true or false. */
function flag(value: unknown, name: string): boolean {
  if (value !== undefined && typeof value !== "boolean") configurationError(`options.${name} must be true or false`);
  return value === true;
}

function kind(message: string): never {
  throw new LatticegateError("ERR_EXCHANGE_TOKEN_KIND", message, "policy");
}

/** An `https:` origin (or `http:` on a loopback host, for local development), without path, query or fragment. */
function originOption(value: unknown, name: string, example: string): URL {
  const url = checkUrl(value, false, `options.${name}`);
  if (url.pathname !== "/" || url.search !== "" || String(value).includes("#")) {
    configurationError(
      `options.${name} must be an origin, such as ${JSON.stringify(example)}, without a path or query`,
    );
  }
  return url;
}

/** Options for {@link clerk}. */
export interface ClerkOptions {
  /**
   * Your instance's Frontend API URL, which is also the `iss` of its session
   * tokens: `"https://clerk.example.com"` in production,
   * `"https://<name>.clerk.accounts.dev"` in development (Clerk Dashboard,
   * API keys page). The JWK Set is fetched from `<frontendApi>/.well-known/jwks.json`.
   */
  readonly frontendApi: string;
  /**
   * The origins of your app that may request session tokens, such as
   * `["https://app.example.com"]`. Required: a token's `azp` (the `Origin`
   * of the request that obtained it) must be one of them, and a token without
   * `azp` is refused.
   */
  readonly authorizedParties: readonly string[];
}

/**
 * Clerk session tokens: RS256, `iss` your Frontend API URL, `azp` one of
 * `authorizedParties`, with a session (`sid`) that is active. Refused:
 * JWT-template tokens (no `sid`), pending sessions (`sts` other than
 * `"active"`), tokens without `azp`.
 *
 * Sources (checked 2026-12-05): https://clerk.com/docs/guides/sessions/session-tokens
 * (claims `azp`, `iss`, `sid`, `sts`, `v`), https://clerk.com/docs/guides/sessions/manual-jwt-verification
 * (RS256, the JWKS URL, the `azp` check), https://clerk.com/docs/guides/sessions/jwt-templates
 * (template tokens carry no `sid`).
 */
export function clerk(options: ClerkOptions): Upstream {
  if (typeof options !== "object" || options === null) {
    configurationError("clerk() needs { frontendApi, authorizedParties }");
  }
  knownOptions(options, ["frontendApi", "authorizedParties"], "options", "ERR_CONFIGURATION", {
    publishableKey: "pass your Frontend API URL as frontendApi (Clerk Dashboard, API keys); the exchange needs no key",
    secretKey: "the exchange needs no Clerk secret: it verifies session tokens with Clerk's public keys",
    jwtKey: "the keys are fetched from <frontendApi>/.well-known/jwks.json; pass frontendApi",
    issuer: "the issuer is your Frontend API URL: pass it as frontendApi",
    audience: "Clerk session tokens carry no aud; name your app's origins in authorizedParties (matched against azp)",
    azp: "did you mean authorizedParties (an array of origins)?",
  });
  // https://clerk.com/docs/guides/sessions/session-tokens: iss is "The Frontend API URL of your instance",
  // e.g. https://clerk.your-site.com (production) or https://your-site.clerk.accounts.dev (development).
  const origin = originOption(options.frontendApi, "frontendApi", "https://clerk.example.com").origin;
  const parties = options.authorizedParties;
  if (!Array.isArray(parties) || parties.length === 0) {
    configurationError(
      'options.authorizedParties is required: the origins of your app, such as ["https://app.example.com"]. ' +
        "Clerk puts the Origin of the request that obtained a session token in its azp claim; tokens requested by any other origin are refused",
    );
  }
  for (const [index, party] of parties.entries()) {
    let parsed: URL | undefined;
    try {
      parsed = typeof party === "string" ? new URL(party) : undefined;
    } catch {
      parsed = undefined;
    }
    if (parsed === undefined || parsed.origin !== party) {
      configurationError(
        `options.authorizedParties[${index}] must be an origin such as "https://app.example.com" (scheme, host and port; no path, no trailing slash): it is compared exactly with the azp claim`,
      );
    }
  }
  return upstream(
    {
      provider: "clerk",
      issuer: origin,
      // https://clerk.com/docs/guides/sessions/manual-jwt-verification: the JWKS URL "is your Frontend API URL followed by /.well-known/jwks.json".
      jwksUri: `${origin}/.well-known/jwks.json`,
      // Same page: verify with "algorithms: ['RS256']".
      algorithms: ["RS256"],
      accepts: "Clerk session tokens (RS256) with an active session, requested from one of authorizedParties",
    },
    {
      policy: {
        issuer: origin,
        algorithms: ["RS256"],
        // Clerk does not document the typ header of session tokens; a token without one, or with "JWT", is accepted.
        types: ["jwt"],
        typeOptional: true,
        audience: { claim: "azp", values: Object.freeze([...parties]) },
        provider: "Clerk",
      },
      emptyHint: "Check frontendApi: it must be your instance's Frontend API URL (Clerk Dashboard, API keys)",
      check(claims) {
        // https://clerk.com/docs/guides/sessions/jwt-templates: sid is "only included in session-bound tokens, not in custom JWTs".
        if (typeof claims.sid !== "string" || claims.sid === "") {
          kind(
            "the Clerk token has no sid: it is not a session token (a JWT-template token, for example). Exchange the session token: getToken() without a template",
          );
        }
        // https://clerk.com/docs/guides/sessions/manual-jwt-verification: a session whose user has not finished
        // required tasks carries sts "pending"; Clerk suggests rejecting such requests.
        if (claims.sts !== undefined && claims.sts !== "active") {
          kind(
            `the Clerk session's status is ${quote(claims.sts)}, not active: the user has not finished what Clerk requires (choosing an organization, for example). Exchange the token once the session is active`,
          );
        }
      },
    },
  );
}

/** Options for {@link auth0}. */
export interface Auth0Options {
  /**
   * Your tenant's domain, such as `"example.us.auth0.com"`, or your custom
   * domain if tokens are issued on it. The issuer is `https://<domain>/`
   * (with the trailing slash) and the keys come from
   * `https://<domain>/.well-known/jwks.json`.
   */
  readonly domain: string;
  /**
   * The Identifier of your API in Auth0 (Applications > APIs), such as
   * `"https://api.example.com"`: the `aud` of the access tokens the
   * exchange accepts. Compared exactly: Auth0 tells `https://api.example.com`
   * and `https://api.example.com/` apart.
   */
  readonly audience: string;
  /**
   * Exchange machine-to-machine tokens too (client-credentials grants:
   * `gty` `"client-credentials"`, or a `sub` ending in `@clients`). Default
   * `false`: the exchange mints tokens for people who signed in at Auth0, and
   * a machine's token is another kind of subject, which a service may take
   * for a user. Auth0's RFC 9068 profile has no `gty`, and agent-linked
   * clients have no `@clients` suffix; those machine tokens cannot be told
   * apart and are exchanged as users' tokens.
   */
  readonly allowClientCredentials?: boolean;
}

/**
 * Auth0 access tokens for your API: RS256, `iss` `https://<domain>/`, `aud`
 * containing `audience`, `typ` `"JWT"` (the Auth0 token profile) or
 * `"at+jwt"` (the RFC 9068 profile). ID tokens are refused (their `aud` is a
 * client ID), and so are HS256 tokens and tokens for other APIs.
 *
 * Sources (checked 2026-12-05): https://auth0.com/docs/secure/tokens/access-tokens/access-token-profiles
 * (`typ`, `iss` with a trailing slash, `aud` as a string or an array),
 * https://auth0.com/docs/get-started/auth0-overview/set-up-apis (Identifier, HS256/RS256/PS256),
 * https://auth0.com/docs/customize/custom-domains/multiple-custom-domains/sdk-configuration (JWKS URL).
 */
export function auth0(options: Auth0Options): Upstream {
  if (typeof options !== "object" || options === null) configurationError("auth0() needs { domain, audience }");
  knownOptions(options, ["domain", "audience", "allowClientCredentials"], "options", "ERR_CONFIGURATION", {
    issuer: "pass the tenant's domain as domain; the issuer is https://<domain>/",
    issuerBaseURL: 'pass the domain only, such as domain: "example.us.auth0.com"',
    clientId:
      "the exchange accepts access tokens for your API, whose aud is the API Identifier (audience), not ID tokens for a client",
    clientSecret: "the exchange needs no client secret: it verifies tokens with the tenant's public keys",
    jwksUri: "the keys come from https://<domain>/.well-known/jwks.json",
  });
  const domain = options.domain;
  let host: string | undefined;
  if (typeof domain === "string" && domain !== "" && !domain.includes("/") && !domain.includes("@")) {
    try {
      const url = new URL(`https://${domain}`);
      if (url.host === domain.toLowerCase() && url.pathname === "/") host = url.host;
    } catch {
      host = undefined;
    }
  }
  if (host === undefined) {
    configurationError(
      'options.domain must be your tenant\'s domain, such as "example.us.auth0.com" (or your custom domain), without https:// or a path',
    );
  }
  if (typeof options.audience !== "string" || options.audience === "") {
    configurationError(
      'options.audience is required: the Identifier of your API in Auth0 (Applications > APIs), such as "https://api.example.com"',
    );
  }
  const allowClientCredentials = flag(options.allowClientCredentials, "allowClientCredentials");
  // https://auth0.com/docs/secure/tokens/access-tokens/access-token-profiles: iss is "Tenant domain: https://tenant.auth0.com/".
  const issuer = `https://${host}/`;
  return upstream(
    {
      provider: "auth0",
      issuer,
      jwksUri: `https://${host}/.well-known/jwks.json`,
      algorithms: ["RS256"],
      accepts: `Auth0 access tokens (RS256) whose aud includes ${JSON.stringify(options.audience)}; not ID tokens`,
    },
    {
      policy: {
        issuer,
        algorithms: ["RS256"],
        // Same page: the Auth0 profile's typ is "JWT", the RFC 9068 profile's "at+jwt".
        types: ["jwt", "at+jwt"],
        typeOptional: false,
        audience: { claim: "aud", values: Object.freeze([options.audience]) },
        provider: "Auth0",
        hmacHint:
          "Set the API's JSON Web Token signing algorithm to RS256 in the Auth0 dashboard (Applications > APIs > your API > Settings)",
      },
      emptyHint: "Check domain: it must be the domain your tokens are issued on",
      check(claims) {
        // https://auth0.com/docs/secure/tokens/access-tokens/access-token-profiles: gty "client-credentials"
        // (Auth0 profile only); the sub of a machine-to-machine token is "<client id>@clients".
        const machine =
          claims.gty === "client-credentials" || (typeof claims.sub === "string" && claims.sub.endsWith("@clients"));
        if (machine && !allowClientCredentials) {
          kind(
            "the Auth0 token is a machine-to-machine token (client credentials), not a signed-in user's, and machine subjects are not exchanged (a service could take a machine for a user); send a signed-in user's access token. Only if this service's configuration is the mistake and your services are built for machine subjects, set allowClientCredentials: true in auth0()",
          );
        }
      },
    },
  );
}

/** Options for {@link supabase}. */
export interface SupabaseOptions {
  /**
   * Your project's URL, such as `"https://abcdefghijklmnopqrst.supabase.co"`
   * (`SUPABASE_URL`). The issuer is `<projectUrl>/auth/v1` and the keys come
   * from `<projectUrl>/auth/v1/.well-known/jwks.json`.
   */
  readonly projectUrl: string;
  /**
   * Exchange the tokens of anonymous users too (`is_anonymous: true`, from
   * `signInAnonymously`). Default `false`: anyone can start an anonymous
   * session when the project allows them, so a service would get a token
   * for a subject nobody vouched for.
   */
  readonly allowAnonymous?: boolean;
}

const SUPABASE_ASYMMETRIC =
  "The project still signs with the legacy shared JWT secret (HS256): switch it to asymmetric JWT signing keys " +
  "(ES256 recommended) in the Supabase dashboard (Project Settings > JWT Keys); the exchange never accepts HS256";

/**
 * Supabase Auth access tokens of signed-in users: ES256 or RS256 from the
 * project's asymmetric signing keys, `iss` `<projectUrl>/auth/v1`, `aud`
 * `"authenticated"`, with a `session_id`. Refused: projects still on the
 * shared HS256 secret (with an error that says to switch to asymmetric
 * signing keys), API keys (`anon`, `service_role`), tokens Supabase's OAuth
 * server issued to third-party clients (`client_id`), EdDSA (which Supabase
 * lists as coming soon).
 *
 * Sources (checked 2026-12-05): https://supabase.com/docs/guides/auth/signing-keys
 * (ES256, RS256, EdDSA "coming soon", HS256), https://supabase.com/docs/guides/auth/jwts
 * (the JWKS URL; no keys while the project uses HS256), https://supabase.com/docs/guides/auth/jwt-fields
 * (`iss`, `aud`, `role`, `session_id`), https://supabase.com/docs/guides/auth/oauth-server/oauth-flows
 * (`client_id` in OAuth access tokens).
 */
export function supabase(options: SupabaseOptions): Upstream {
  if (typeof options !== "object" || options === null) configurationError("supabase() needs { projectUrl }");
  knownOptions(options, ["projectUrl", "allowAnonymous"], "options", "ERR_CONFIGURATION", {
    url: "did you mean projectUrl (SUPABASE_URL)?",
    supabaseUrl: "did you mean projectUrl (SUPABASE_URL)?",
    anonKey: "the exchange needs no API key: it verifies access tokens with the project's public signing keys",
    jwtSecret:
      "the exchange never accepts tokens signed with the shared JWT secret (HS256); switch the project to asymmetric JWT signing keys",
    audience: 'the audience of user access tokens is "authenticated"',
  });
  const origin = originOption(options.projectUrl, "projectUrl", "https://abcdefghijklmnopqrst.supabase.co").origin;
  const allowAnonymous = flag(options.allowAnonymous, "allowAnonymous");
  // https://supabase.com/docs/guides/auth/jwt-fields: iss "https://project-ref.supabase.co/auth/v1".
  const issuer = `${origin}/auth/v1`;
  return upstream(
    {
      provider: "supabase",
      issuer,
      // https://supabase.com/docs/guides/auth/jwts: GET https://project-id.supabase.co/auth/v1/.well-known/jwks.json
      jwksUri: `${issuer}/.well-known/jwks.json`,
      // https://supabase.com/docs/guides/auth/signing-keys: ES256 (recommended), RS256; EdDSA "Coming soon".
      algorithms: ["ES256", "RS256"],
      accepts: 'Supabase Auth access tokens of signed-in users (aud "authenticated"), ES256 or RS256',
    },
    {
      policy: {
        issuer,
        algorithms: ["ES256", "RS256"],
        types: ["jwt"],
        typeOptional: true,
        audience: { claim: "aud", values: Object.freeze(["authenticated"]) },
        provider: "Supabase",
        hmacHint: SUPABASE_ASYMMETRIC,
      },
      // https://supabase.com/docs/guides/auth/jwts: the endpoint "does not return any keys if you are not using asymmetric JWT signing keys".
      emptyHint: SUPABASE_ASYMMETRIC,
      check(claims) {
        if (typeof claims.session_id !== "string" || claims.session_id === "") {
          kind(
            "the Supabase token has no session_id: it is not a signed-in user's access token (an API key such as anon or service_role, for example)",
          );
        }
        if (typeof claims.role !== "string" || claims.role === "anon" || claims.role === "service_role") {
          kind(`the Supabase token's role is ${quote(claims.role)}: only signed-in users' tokens are exchanged`);
        }
        if (claims.client_id !== undefined) {
          kind(
            "the Supabase token was issued by Supabase's OAuth server to a third-party client (it has client_id): only your own app's session tokens are exchanged",
          );
        }
        // https://supabase.com/docs/guides/auth/jwt-fields: is_anonymous, "Whether the user is anonymous".
        if (claims.is_anonymous !== undefined && claims.is_anonymous !== false && !allowAnonymous) {
          kind(
            "the Supabase token belongs to an anonymous user (is_anonymous), and anonymous subjects are not exchanged (anyone can start an anonymous session); send the token of a signed-in user. Only if this service's configuration is the mistake and your services are built for anonymous subjects, set allowAnonymous: true in supabase()",
          );
        }
      },
    },
  );
}

/** Options for {@link oidc}. */
export interface OidcOptions {
  /** The exact `iss` of the provider's tokens (its OpenID Connect `issuer`). */
  readonly issuer: string;
  /** The provider's JWK Set URL (its OpenID Connect `jwks_uri`). https only (http for loopback hosts). */
  readonly jwksUri: string;
  /** The algorithms the provider signs access tokens with: some of `"RS256"`, `"ES256"`, `"EdDSA"`. Required. */
  readonly algorithms: readonly ClassicalAlgorithm[];
  /** Your API's identifier in the provider: the access tokens' `aud` must contain it (or one of them). */
  readonly audience: string | readonly string[];
  /**
   * The `typ` header the provider's access tokens carry (compared
   * case-insensitively, `application/` prefix ignored). Default `"at+jwt"`
   * (RFC 9068 access tokens): it is what tells an access token from an ID
   * token of the same provider, whose `aud` may be the same value.
   */
  readonly typ?: string;
  /**
   * Also accept tokens with no `typ` or `typ: "JWT"`, for providers whose
   * access tokens are untyped (Microsoft Entra, Keycloak and others). Default
   * `false`. Their ID tokens are untyped too: then make sure `audience` is
   * your API's identifier and never a client ID, because only `aud` and the
   * ID-token claims (`nonce`, `at_hash`, `c_hash`, `s_hash`, always refused)
   * still tell the two apart.
   */
  readonly allowUntypedTokens?: boolean;
}

/**
 * Any OpenID Connect or OAuth provider that signs JWT access tokens with
 * RS256, ES256 or EdDSA (Okta, Microsoft Entra, Keycloak, ...): tokens of
 * `issuer` whose `aud` contains `audience`, with `typ` `at+jwt` (or, with
 * `allowUntypedTokens`, none or `JWT`). Providers whose only JWTs are ID
 * tokens cannot be used: ID tokens are never exchanged. Google is one: "user
 * access tokens" are opaque (https://docs.cloud.google.com/docs/authentication/token-types,
 * checked 2026-12-05). EdDSA only where the runtime's WebCrypto has Ed25519
 * (`ready()` checks).
 */
export function oidc(options: OidcOptions): Upstream {
  if (typeof options !== "object" || options === null) {
    configurationError("oidc() needs { issuer, jwksUri, algorithms, audience }");
  }
  knownOptions(
    options,
    ["issuer", "jwksUri", "algorithms", "audience", "typ", "allowUntypedTokens"],
    "options",
    "ERR_CONFIGURATION",
    {
      jwks_uri: "did you mean jwksUri?",
      iss: "did you mean issuer?",
      aud: "did you mean audience?",
      algorithm: 'did you mean algorithms (an array, for example ["RS256"])?',
      discovery: "discovery is not used: copy issuer and jwks_uri from the provider's .well-known/openid-configuration",
    },
  );
  if (typeof options.issuer !== "string" || options.issuer === "") {
    configurationError("options.issuer must be the exact iss of the provider's tokens");
  }
  const jwksUri = checkUrl(options.jwksUri, false, "options.jwksUri").href;
  const algorithms = options.algorithms;
  if (
    !Array.isArray(algorithms) ||
    algorithms.length === 0 ||
    algorithms.some((a) => !(CLASSICAL_ALGORITHMS as readonly unknown[]).includes(a))
  ) {
    configurationError(
      'options.algorithms must be a non-empty array of "RS256", "ES256" and "EdDSA": the algorithms the provider signs with. ' +
        "HMAC (HS256 and the others) and none are never accepted; PS256 is not implemented",
    );
  }
  const audience = typeof options.audience === "string" ? [options.audience] : options.audience;
  if (!Array.isArray(audience) || audience.length === 0 || audience.some((a) => typeof a !== "string" || a === "")) {
    configurationError("options.audience is required: your API's identifier in the provider (a string or an array)");
  }
  if (options.typ !== undefined && (typeof options.typ !== "string" || options.typ === "")) {
    configurationError('options.typ must be a non-empty string such as "at+jwt"');
  }
  const untyped = flag(options.allowUntypedTokens, "allowUntypedTokens");
  const typed = mediaType(options.typ ?? "at+jwt");
  const unique = [...new Set(algorithms)];
  return upstream(
    {
      provider: "oidc",
      issuer: options.issuer,
      jwksUri,
      algorithms: unique,
      accepts: `JWT access tokens of ${JSON.stringify(options.issuer)} (${unique.join(", ")}) whose aud includes ${audience.map((a) => JSON.stringify(a)).join(" or ")}, typ ${JSON.stringify(typed)}${untyped ? ", JWT or none" : ""}; never ID tokens`,
    },
    {
      policy: {
        issuer: options.issuer,
        algorithms: unique,
        types: untyped ? [...new Set([typed, "jwt"])] : [typed],
        typeOptional: untyped,
        audience: { claim: "aud", values: Object.freeze([...audience]) },
        provider: "OIDC",
      },
      emptyHint: "Check jwksUri: it must be the provider's jwks_uri",
      check() {},
    },
  );
}

// ------------------------------------------------------------------ the exchange

/** Options for {@link createTokenExchange}. */
export interface TokenExchangeOptions {
  /** The identity provider whose tokens are exchanged: `clerk(...)`, `auth0(...)`, `supabase(...)` or `oidc(...)`. */
  readonly upstream: Upstream;
  /**
   * The `iss` of the tokens the exchange mints, such as
   * `"https://edge.example.com"`: what your services name as `issuer` in
   * `requireAuth`. Must differ from the provider's issuer.
   */
  readonly issuer: string;
  /**
   * The ML-DSA signing key of the minted tokens: a private JWK from
   * `jwk.generate()`, as an object or its JSON text
   * (`process.env.EXCHANGE_PRIVATE_JWK`). Keep it in a secret manager.
   */
  readonly key: PrivateJwk | string | undefined;
  /**
   * The services a caller may request a token for, such as
   * `["orders-api", "billing-api"]`. Each minted token is for exactly one of
   * them (its `aud`); the caller names it with `audience`, which may be left
   * out when there is only one.
   */
  readonly audiences: readonly string[];
  /** Lifetime of minted tokens in seconds; never past the provider token's `exp`. Default 300, at most 86400. */
  readonly expiresIn?: number;
  /**
   * The scopes a caller may be granted: an array (the same for everyone), or
   * a function of the provider token's claims (per subject, for example from
   * an Auth0 token's `scope`). Default: none. A request for a scope outside
   * them is refused (`invalid_scope`); nothing is granted that was not
   * requested.
   */
  readonly scopes?: readonly string[] | ((claims: UpstreamClaims) => readonly string[] | Promise<readonly string[]>);
  /**
   * Claims to add to the minted token, from the provider token's claims.
   * Default: none (the token carries `sub` and nothing else of the
   * provider's). May not return {@link OWNED_CLAIMS}; the JSON of what it
   * returns is at most 4096 bytes. If it throws, the exchange is refused
   * (`ERR_EXCHANGE_DENIED`): throw to refuse a subject.
   */
  readonly mapClaims?: (claims: UpstreamClaims) => Record<string, unknown> | Promise<Record<string, unknown>>;
  /** Seconds of clock skew allowed when checking the provider token's `exp`, `nbf` and `iat`. Default 60, at most 600. */
  readonly clockTolerance?: number;
  /**
   * What to do with a provider token in which someone acts for the subject
   * (its `act` claim, RFC 8693, Section 4.1: an impersonation by an
   * administrator, an agent session). `"carry"` (default): the minted token
   * gets `act: { sub: <the actor's sub> }`, so it tells the truth about who
   * is acting and a service can refuse it or record it. `"refuse"`: such
   * tokens are not exchanged (`ERR_EXCHANGE_TOKEN_KIND`), for services that
   * do not read `act`.
   */
  readonly actors?: "carry" | "refuse";
  /**
   * Called once per accepted exchange, after every check and before the token
   * is signed, with `{ id, issuer, subject, actor, audience, expiresAt }`:
   * `id` identifies the provider's token (from its issuer and `jti`, or `sid`
   * and `iat`, or a SHA-256 of its signed part) and is the same for every
   * spelling of it; `expiresAt` is the provider token's `exp`, how long to
   * remember it. Throw (or reject) to refuse the exchange
   * (`ERR_EXCHANGE_DENIED`), for example when `id` was seen before: a
   * provider's token can otherwise be exchanged any number of times until it
   * expires.
   */
  readonly onExchange?: (event: ExchangeEvent) => void | Promise<void>;
  /** Public JWKs of earlier signing keys, published so their tokens keep verifying (as `createIssuer`). */
  readonly previousKeys?: readonly (PublicJwk | string)[];
  /** Public JWKs of the next signing key, published ahead of time (as `createIssuer`). */
  readonly nextKeys?: readonly (PublicJwk | string)[];
  /**
   * Called with every refusal (a `LatticegateError` with its `code`) and the
   * request, before it is answered; the response never says why. Also called
   * with `request` undefined for a start-up failure, and when a refetch of the
   * provider's keys fails while the cached set is still in use. Exceptions it
   * throws are ignored.
   */
  readonly onError?: (error: LatticegateError, request: RequestLike | undefined) => void;
  /** The `fetch` for the provider's JWK Set. Default: `globalThis.fetch`. For tests. */
  readonly fetch?: (input: string, init: RequestInit) => Promise<Response>;
  /** The clock, in milliseconds since 1970 like `Date.now`. For tests. */
  readonly now?: () => number;
}

/** What {@link TokenExchangeOptions.onExchange} receives. */
export interface ExchangeEvent {
  /** A stable identifier of the provider's token, for a replay check. */
  readonly id: string;
  /** The provider's issuer. */
  readonly issuer: string;
  /** The provider token's `sub`, which the minted token carries. */
  readonly subject: string;
  /** The `sub` of the party acting for the subject (`act`), if any. */
  readonly actor: string | undefined;
  /** The audience requested. */
  readonly audience: string;
  /** The provider token's `exp`, in seconds since 1970: no need to remember `id` after it. */
  readonly expiresAt: number;
}

/** Options for {@link TokenExchange.exchange}. */
export interface ExchangeOptions {
  /** The service the token is for: one of `audiences`. May be left out when there is only one. */
  readonly audience?: string;
  /** The scopes requested, space-separated (RFC 6749, Section 3.3). Default: none. */
  readonly scope?: string;
}

/** A minted token and what an RFC 8693 response says about it. */
export interface ExchangedToken {
  /** The ML-DSA access token (`typ` `at+jwt`). Send it as `Authorization: Bearer`; never give it to page JavaScript. */
  readonly accessToken: string;
  readonly tokenType: "Bearer";
  readonly issuedTokenType: typeof ACCESS_TOKEN_TYPE;
  /** Seconds until it expires: at most `expiresIn`, and never past the provider token's `exp`. */
  readonly expiresIn: number;
  /** Its `exp`, in seconds since 1970. */
  readonly expiresAt: number;
  /** Its `aud`. */
  readonly audience: string;
  /** The granted scopes, space-separated, or undefined for none. */
  readonly scope: string | undefined;
  /** Its `sub`: the provider token's. */
  readonly subject: string;
  /** Its `act.sub`: who acts for the subject, from the provider token's `act`; undefined if no one does. */
  readonly actor: string | undefined;
  /** Where it came from: the provider's issuer and the classical algorithm that signed the provider's token. */
  readonly upstream: { readonly issuer: string; readonly algorithm: ClassicalAlgorithm };
}

/** An RFC 6749 (Section 5.2) error answer, as {@link TokenExchange.failure} gives it. */
export interface ExchangeFailure {
  readonly status: 400 | 405 | 500 | 503;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: {
    readonly error:
      | "invalid_request"
      | "invalid_target"
      | "invalid_scope"
      | "unsupported_grant_type"
      | "temporarily_unavailable"
      | "server_error";
    readonly error_description: string;
  };
}

/** The parts of a Node.js `IncomingMessage` that {@link TokenExchange.nodeHandler} reads. */
export interface NodeRequestLike extends AsyncIterable<Uint8Array | string> {
  readonly method?: string | undefined;
  readonly headers: HeaderRecord;
  readonly headersDistinct?: { readonly [name: string]: readonly string[] | undefined };
  readonly readableEnded?: boolean;
}

/** The parts of a Node.js `ServerResponse` that {@link TokenExchange.nodeHandler} writes. */
export interface NodeResponseLike {
  statusCode: number;
  readonly headersSent?: boolean;
  readonly writableEnded?: boolean;
  readonly destroyed?: boolean;
  setHeader(name: string, value: string): unknown;
  end(body?: Uint8Array): unknown;
}

/** Whether nothing has answered on `res` yet and it can still be written. */
function writable(res: NodeResponseLike): boolean {
  return res.headersSent !== true && res.writableEnded !== true && res.destroyed !== true;
}

/** What {@link createTokenExchange} returns. */
export interface TokenExchange {
  /** The `iss` of minted tokens. */
  readonly issuer: string;
  /** The audiences a caller may request. */
  readonly audiences: readonly string[];
  /** The provider whose tokens are exchanged. */
  readonly upstream: Upstream;
  /**
   * Verifies the provider's token and mints an ML-DSA access token for
   * `audience` with the requested `scope`. Rejects with a
   * `LatticegateError`: `ERR_JWT_*` (the provider token), `ERR_JWKS_*` (the
   * provider's keys cannot be fetched), `ERR_EXCHANGE_*` (audience, scope,
   * token kind, `mapClaims`). Pass it to {@link failure} for the HTTP answer.
   */
  exchange(subjectToken: string, options?: ExchangeOptions): Promise<ExchangedToken>;
  /**
   * The RFC 8693 token endpoint as a Fetch handler: `POST`,
   * `application/x-www-form-urlencoded`, `grant_type`
   * `urn:ietf:params:oauth:grant-type:token-exchange`. Never rejects for
   * anything a client sends (only for an argument that is not a Request).
   */
  handler(request: Request): Promise<Response>;
  /**
   * {@link handler} for Node.js `(req, res)` servers: Express, Fastify
   * (`request.raw`, `reply.raw`), `node:http`. Never rejects; writes nothing
   * when something else has answered already or the client is gone.
   */
  nodeHandler(req: NodeRequestLike, res: NodeResponseLike): Promise<void>;
  /** The RFC 6749 answer for an error `exchange` rejected with. */
  failure(error: unknown): ExchangeFailure;
  /** The public JWK Set of the minted tokens: serve it where your services' `jwksUri` points. */
  jwks(): Promise<JwkSet>;
  /** {@link jwks} as a `Response` with the headers of `jwksHeaders` (`latticegate/issuer`). */
  jwksResponse(): Promise<Response>;
  /**
   * Resolves once the signing key is known to be usable (and, for EdDSA, that
   * this runtime's WebCrypto has Ed25519). Rejects with `ERR_CONFIGURATION`
   * otherwise. Await it at start-up.
   */
  ready(): Promise<void>;
}

const OPTIONS = [
  "upstream",
  "issuer",
  "key",
  "audiences",
  "expiresIn",
  "scopes",
  "mapClaims",
  "clockTolerance",
  "actors",
  "onExchange",
  "previousKeys",
  "nextKeys",
  "onError",
  "fetch",
  "now",
] as const;
const HINTS: Readonly<Record<string, string>> = {
  audience: "did you mean audiences (the services a caller may request a token for, an array)?",
  aud: "did you mean audiences?",
  iss: "did you mean issuer?",
  provider: "did you mean upstream (clerk(...), auth0(...), supabase(...) or oidc(...))?",
  algorithms:
    "the provider's algorithms are part of the upstream preset (oidc() takes algorithms); minted tokens are ML-DSA, from the key",
  jwksUri: "the provider's JWK Set URL comes from the upstream preset",
  secret: "the option is key (an ML-DSA private JWK); nothing here signs with a shared secret",
  privateKey: "the option is key (the private JWK, an object or its JSON text)",
  scope: "did you mean scopes (the scopes a caller may be granted)?",
  claims: "did you mean mapClaims?",
  type: "minted tokens are access tokens with typ at+jwt",
  maxAge: "the provider's keys are cached as createRemoteJwkSet does (300 s)",
};
const EXCHANGE_OPTIONS = ["audience", "scope"] as const;
const SCOPE_LIMIT = 4096;

const isScopeChar = (c: number) => c === 0x21 || (c >= 0x23 && c <= 0x5b) || (c >= 0x5d && c <= 0x7e);

/** `scope = scope-token *( SP scope-token )` (RFC 6749, Section 3.3), in one pass; duplicates removed. */
function parseScope(value: string): string[] | undefined {
  if (value.length > SCOPE_LIMIT) return undefined;
  const out: string[] = [];
  let start = 0;
  for (let i = 0; i <= value.length; i++) {
    if (i === value.length || value.charCodeAt(i) === 0x20) {
      if (i === start) return undefined;
      const token = value.slice(start, i);
      if (!out.includes(token)) out.push(token);
      start = i + 1;
    } else if (!isScopeChar(value.charCodeAt(i))) {
      return undefined;
    }
  }
  return out;
}

function scopeList(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) return undefined;
  const out: string[] = [];
  for (const scope of value) {
    if (typeof scope !== "string" || parseScope(scope)?.length !== 1) return undefined;
    if (!out.includes(scope)) out.push(scope);
  }
  return out;
}

function exchangeError(
  code: "ERR_EXCHANGE_REQUEST" | "ERR_EXCHANGE_GRANT_TYPE" | "ERR_EXCHANGE_TARGET" | "ERR_EXCHANGE_SCOPE",
  message: string,
): LatticegateError {
  return new LatticegateError(
    code,
    message,
    code === "ERR_EXCHANGE_TARGET" || code === "ERR_EXCHANGE_SCOPE" ? "policy" : "request",
  );
}

/** A test key for the Ed25519 check of `ready()`: RFC 8037, Appendix A.2. */
const ED25519_PROBE = { kty: "OKP", crv: "Ed25519", x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" };

/**
 * Creates a token exchange. Checks the options at once and throws
 * `ERR_CONFIGURATION` naming what to change; the signing key is checked
 * asynchronously (`ready()`). Fetches nothing until the first exchange.
 */
export function createTokenExchange(options: TokenExchangeOptions): TokenExchange {
  if (typeof options !== "object" || options === null) {
    configurationError("createTokenExchange needs { upstream, issuer, key, audiences }");
  }
  knownOptions(options, OPTIONS, "options", "ERR_CONFIGURATION", HINTS);
  const provider = options.upstream;
  const upstreamRules = typeof provider === "object" && provider !== null ? rules.get(provider) : undefined;
  if (upstreamRules === undefined) {
    configurationError(
      "options.upstream must be made by clerk(...), auth0(...), supabase(...) or oidc(...) from latticegate/exchange; a hand-written description is refused, so that no provider rule can be left out",
    );
  }
  if (typeof options.issuer !== "string" || options.issuer === "") {
    configurationError(
      'options.issuer is required: the iss of the tokens the exchange mints, such as "https://edge.example.com", which your services name in requireAuth',
    );
  }
  const issuer = options.issuer;
  if (issuer === provider.issuer) {
    configurationError(
      "options.issuer must differ from the provider's issuer: minted ML-DSA tokens would claim to come from the provider",
    );
  }
  if (options.key === undefined || options.key === "") {
    configurationError(missingKeyMessage("the exchange's private ML-DSA JWK", "EXCHANGE_PRIVATE_JWK"));
  }
  if (typeof options.key !== "string" && (typeof options.key !== "object" || options.key === null)) {
    configurationError("options.key must be a private JWK object or its JSON text");
  }
  // Every option is copied now: changing the caller's objects later changes nothing here.
  const keyText = typeof options.key === "string" ? options.key : json(options.key, "options.key");
  const previousKeys = copyKeys(options.previousKeys, "previousKeys");
  const nextKeys = copyKeys(options.nextKeys, "nextKeys");
  const audiences: readonly string[] = Array.isArray(options.audiences)
    ? Object.freeze([...options.audiences])
    : (options.audiences as never);
  if (
    !Array.isArray(audiences) ||
    audiences.length === 0 ||
    audiences.some((a) => typeof a !== "string" || a === "") ||
    new Set(audiences).size !== audiences.length
  ) {
    configurationError(
      'options.audiences is required: the services a caller may request a token for, such as ["orders-api"] (non-empty strings, each once)',
    );
  }
  const expiresIn = options.expiresIn ?? 300;
  if (typeof expiresIn !== "number" || !Number.isSafeInteger(expiresIn) || expiresIn < 1 || expiresIn > 86_400) {
    configurationError(`options.expiresIn must be whole seconds between 1 and 86400, got ${String(expiresIn)}`);
  }
  const clockTolerance = options.clockTolerance ?? 60;
  if (
    typeof clockTolerance !== "number" ||
    !Number.isSafeInteger(clockTolerance) ||
    clockTolerance < 0 ||
    clockTolerance > 600
  ) {
    configurationError("options.clockTolerance must be whole seconds between 0 and 600");
  }
  const scopesOption = options.scopes;
  let fixedScopes: string[] | undefined;
  if (scopesOption === undefined) {
    fixedScopes = [];
  } else if (typeof scopesOption !== "function") {
    fixedScopes = scopeList(scopesOption);
    if (fixedScopes === undefined) {
      configurationError(
        'options.scopes must be an array of scope names (RFC 6749, Section 3.3: no spaces, quotes or backslashes), such as ["orders:read"], or a function of the provider token\'s claims that returns one',
      );
    }
  }
  const mapClaims = options.mapClaims;
  if (mapClaims !== undefined && typeof mapClaims !== "function") {
    configurationError("options.mapClaims must be a function of the provider token's claims that returns an object");
  }
  const actors = options.actors ?? "carry";
  if (actors !== "carry" && actors !== "refuse") {
    configurationError('options.actors must be "carry" (the default: the minted token says who acts) or "refuse"');
  }
  const onExchange = options.onExchange;
  for (const name of ["onError", "fetch", "now", "onExchange"] as const) {
    if (options[name] !== undefined && typeof options[name] !== "function") {
      configurationError(`options.${name} must be a function`);
    }
  }
  const onError = options.onError;
  const report = (error: LatticegateError, request: RequestLike | undefined): void => {
    if (onError === undefined) return;
    try {
      const result = onError(error, request) as unknown;
      if (result instanceof Promise) result.catch(() => undefined);
    } catch {
      // A logging hook must not change the answer.
    }
  };
  const clock = options.now ?? (() => Date.now());
  const fetchOption = options.fetch;
  const keys: KeyCache<ClassicalSnapshot> = createClassicalKeySet(
    provider.jwksUri,
    {
      ...(fetchOption === undefined ? {} : { fetch: fetchOption }),
      ...(options.now === undefined ? {} : { now: options.now }),
      onError: (error) => report(error, undefined),
    },
    provider.algorithms,
    upstreamRules.emptyHint,
  );
  const policy: ClassicalPolicy = { ...upstreamRules.policy, clockTolerance };

  // One issuer per audience, sharing the key: createIssuer makes an issuer for
  // one audience, so every minted token has exactly one aud, the requested one.
  const issuers: Promise<Map<string, Issuer>> = (async () => {
    const made = new Map<string, Issuer>();
    for (const audience of audiences) {
      made.set(
        audience,
        await createIssuer({
          issuer,
          key: keyText,
          audience,
          expiresIn,
          ...(previousKeys === undefined ? {} : { previousKeys }),
          ...(nextKeys === undefined ? {} : { nextKeys }),
        }),
      );
    }
    return made;
  })();
  const started = (async () => {
    await issuers;
    if (provider.algorithms.includes("EdDSA")) {
      try {
        await webCrypto().subtle.importKey("jwk", ED25519_PROBE, { name: "Ed25519" }, false, ["verify"]);
      } catch (error) {
        throw new LatticegateError(
          "ERR_CONFIGURATION",
          "the upstream accepts EdDSA, but this runtime's WebCrypto cannot import Ed25519 keys; run the exchange where crypto.subtle has Ed25519, or leave EdDSA out of oidc({ algorithms }) if the provider does not sign with it",
          "configuration",
          { cause: error },
        );
      }
    }
  })();
  started.catch((error: unknown) => report(normalize(error), undefined));

  const run = async (subjectToken: unknown, exchangeOptions: unknown): Promise<ExchangedToken> => {
    knownOptions(exchangeOptions, EXCHANGE_OPTIONS, "options", "ERR_INVALID_ARGUMENT", {
      audiences: "request one audience per token: options.audience",
      resource: "name the service with options.audience",
      scopes: "did you mean scope (one space-separated string)?",
      expiresIn: "the lifetime is the exchange's expiresIn option",
    });
    const requested = exchangeOptions as ExchangeOptions | undefined;
    const audience = requested?.audience ?? (audiences.length === 1 ? audiences[0] : undefined);
    if (audience === undefined) {
      throw exchangeError(
        "ERR_EXCHANGE_TARGET",
        `no audience was requested, and this exchange mints for ${audiences.map((a) => JSON.stringify(a)).join(", ")}: name one`,
      );
    }
    if (typeof audience !== "string" || !audiences.includes(audience)) {
      throw exchangeError(
        "ERR_EXCHANGE_TARGET",
        `the requested audience ${quote(audience)} is not one of the exchange's audiences (${audiences.map((a) => JSON.stringify(a)).join(", ")}); add it to audiences if callers may reach that service`,
      );
    }
    let scopes: string[] = [];
    if (requested?.scope !== undefined) {
      const parsed = typeof requested.scope === "string" ? parseScope(requested.scope) : undefined;
      if (parsed === undefined) {
        throw exchangeError(
          "ERR_EXCHANGE_SCOPE",
          "the requested scope is not a list of scope names separated by single spaces (RFC 6749, Section 3.3)",
        );
      }
      scopes = parsed;
    }
    if (typeof subjectToken !== "string") {
      invalidArgument("subjectToken must be a string: the provider's token, without a 'Bearer ' prefix");
    }
    await started;
    const nowSeconds = Math.floor(clock() / 1000);
    const verified = await verifyClassical(subjectToken, keys, policy, nowSeconds);
    upstreamRules.check(verified.claims);
    if (verified.actor !== undefined && actors === "refuse") {
      throw new LatticegateError(
        "ERR_EXCHANGE_TOKEN_KIND",
        `in the ${policy.provider} token someone acts for the subject (act.sub ${quote(verified.actor)}: an impersonation or an agent session), and this exchange has actors: "refuse"`,
        "policy",
      );
    }
    const claims = verified.claims as UpstreamClaims;
    if (scopes.length > 0) {
      let allowed = fixedScopes;
      if (allowed === undefined) {
        let returned: unknown;
        try {
          returned = await (scopesOption as (claims: UpstreamClaims) => Promise<readonly string[]>)(claims);
        } catch (error) {
          throw denied("scopes", error);
        }
        allowed = scopeList(plainCopy(returned));
        if (allowed === undefined) {
          throw denied(
            "scopes",
            new Error("it returned something other than an array of scope names (RFC 6749, Section 3.3)"),
          );
        }
      }
      const permitted = allowed;
      const refused = scopes.filter((scope) => !permitted.includes(scope));
      if (refused.length > 0) {
        throw exchangeError(
          "ERR_EXCHANGE_SCOPE",
          `the requested scope ${refused.map(quote).join(", ")} is not one the exchange may grant this subject (${permitted.length === 0 ? "none" : permitted.map((s) => JSON.stringify(s)).join(", ")}); nothing was granted`,
        );
      }
    }
    let extra: Record<string, unknown> = {};
    if (mapClaims !== undefined) {
      let mapped: unknown;
      try {
        mapped = await mapClaims(claims);
      } catch (error) {
        throw denied("mapClaims", error);
      }
      extra = mappedClaims(mapped);
    }
    const lifetime = Math.min(expiresIn, Math.floor(verified.expiresAt) - nowSeconds);
    if (lifetime < 1) {
      throw new LatticegateError(
        "ERR_JWT_EXPIRED",
        `the ${policy.provider} token expires in less than a second; a minted token never outlives it. The client must get a fresh token from the provider`,
        "policy",
      );
    }
    if (onExchange !== undefined) {
      const event: ExchangeEvent = Object.freeze({
        id: await tokenId(provider.issuer, claims, subjectToken),
        issuer: provider.issuer,
        subject: verified.subject,
        actor: verified.actor,
        audience,
        expiresAt: verified.expiresAt,
      });
      try {
        await onExchange(event);
      } catch (error) {
        throw denied("onExchange", error);
      }
    }
    const signer = (await issuers).get(audience) as Issuer;
    const accessToken = await signer.sign(
      {
        ...extra,
        sub: verified.subject,
        ...(verified.actor === undefined ? {} : { act: { sub: verified.actor } }),
        ...(scopes.length > 0 ? { scope: scopes.join(" ") } : {}),
        [UPSTREAM_CLAIM]: { iss: provider.issuer, alg: verified.algorithm },
      },
      { expiresIn: lifetime, currentDate: new Date(nowSeconds * 1000) },
    );
    return Object.freeze({
      accessToken,
      tokenType: "Bearer",
      issuedTokenType: ACCESS_TOKEN_TYPE,
      expiresIn: lifetime,
      expiresAt: nowSeconds + lifetime,
      audience,
      scope: scopes.length > 0 ? scopes.join(" ") : undefined,
      subject: verified.subject,
      actor: verified.actor,
      upstream: Object.freeze({ issuer: provider.issuer, algorithm: verified.algorithm }),
    });
  };

  const exchange = async (subjectToken: string, exchangeOptions?: ExchangeOptions): Promise<ExchangedToken> => {
    try {
      return await run(subjectToken, exchangeOptions);
    } catch (error) {
      const failure = normalize(error);
      report(failure, undefined);
      throw failure;
    }
  };

  const failure = (error: unknown): ExchangeFailure => oauthFailure(error, keys.retryAfter());

  const serve = async (input: HttpInput, request: RequestLike | undefined): Promise<Response> => {
    try {
      if (input.method !== "POST") {
        const error = exchangeError(
          "ERR_EXCHANGE_REQUEST",
          `the token endpoint takes POST only (RFC 6749, Section 3.2), got ${quote(input.method)}`,
        );
        report(error, request);
        return answer({ ...oauthFailure(error, 1), status: 405, headers: { ...NO_STORE, allow: "POST" } });
      }
      const params = await readForm(input);
      const subjectToken = params.get("subject_token");
      const result = await run(subjectToken, {
        ...(params.has("audience") ? { audience: params.get("audience") } : {}),
        ...(params.has("scope") ? { scope: params.get("scope") } : {}),
      });
      return answer({
        status: 200,
        headers: NO_STORE,
        body: {
          access_token: result.accessToken,
          issued_token_type: result.issuedTokenType,
          token_type: result.tokenType,
          expires_in: result.expiresIn,
          ...(result.scope === undefined ? {} : { scope: result.scope }),
        },
      });
    } catch (error) {
      const refused = normalize(error);
      report(refused, request);
      return answer(failure(refused));
    }
  };

  return Object.freeze({
    issuer,
    audiences: Object.freeze([...audiences]),
    upstream: provider,
    exchange,
    failure,
    async handler(request: Request): Promise<Response> {
      if (
        typeof request !== "object" ||
        request === null ||
        typeof request.method !== "string" ||
        typeof request.headers?.get !== "function"
      ) {
        invalidArgument("handler takes a Fetch API Request; for Node.js (req, res) servers use nodeHandler");
      }
      return serve({ method: request.method, headers: request.headers, body: request.body }, request);
    },
    async nodeHandler(req: NodeRequestLike, res: NodeResponseLike): Promise<void> {
      // Never rejects: under Express 4 an unhandled rejection here would end the process.
      try {
        let response: Response;
        const consumed = (req as { _body?: unknown })._body === true || req.readableEnded === true;
        if (consumed) {
          const error = new LatticegateError(
            "ERR_CONFIGURATION",
            "the request body was already read by a body parser (express.urlencoded, express.json, ...) before the token-exchange handler; mount nodeHandler before the body parsers, or keep them off its path",
            "configuration",
          );
          report(error, req as unknown as RequestLike);
          response = answer(failure(error));
        } else {
          let headers: Headers | undefined;
          try {
            headers = nodeHeaders(req);
          } catch {
            headers = undefined;
          }
          response =
            headers === undefined
              ? answer(
                  failure(exchangeError("ERR_EXCHANGE_REQUEST", "the request headers are not valid HTTP field values")),
                )
              : await serve(
                  {
                    method: req.method ?? "GET",
                    headers,
                    body: req.method === "GET" || req.method === "HEAD" ? null : nodeBody(req),
                  },
                  req as unknown as RequestLike,
                );
        }
        const body = new Uint8Array(await response.arrayBuffer());
        // Something else may have answered meanwhile (a timeout middleware), or the client may be gone.
        if (!writable(res)) return;
        res.statusCode = response.status;
        response.headers.forEach((value, name) => {
          res.setHeader(name, value);
        });
        res.end(body);
      } catch (error) {
        report(normalize(error), req as unknown as RequestLike);
        try {
          if (writable(res)) {
            res.statusCode = 500;
            res.end();
          }
        } catch {
          // The response cannot be written: nothing more to do.
        }
      }
    },
    async jwks(): Promise<JwkSet> {
      return firstIssuer(issuers).then((first) => first.jwks());
    },
    async jwksResponse(): Promise<Response> {
      return firstIssuer(issuers).then((first) => first.jwksResponse());
    },
    async ready(): Promise<void> {
      try {
        await started;
      } catch (error) {
        throw normalize(error);
      }
    },
  });
}

async function firstIssuer(issuers: Promise<Map<string, Issuer>>): Promise<Issuer> {
  const map = await issuers;
  return map.values().next().value as Issuer;
}

/**
 * What `mapClaims` returned, serialised first and checked as the plain copy:
 * an object with a `toJSON` method or a Proxy cannot show one set of names to
 * the check and serialise another.
 */
function mappedClaims(value: unknown): Record<string, unknown> {
  if (
    typeof value !== "object" ||
    value === null ||
    Array.isArray(value) ||
    (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null)
  ) {
    configurationError("options.mapClaims must return a plain object of claims, such as { org: claims.org_id }");
  }
  let text: string;
  try {
    text = json(value, "the claims mapClaims returned");
  } catch (error) {
    throw new LatticegateError(
      "ERR_CONFIGURATION",
      `options.mapClaims returned claims that cannot be written as JSON: ${error instanceof Error ? error.message : String(error)}`,
      "configuration",
      { cause: error },
    );
  }
  const copy = JSON.parse(text) as unknown;
  if (typeof copy !== "object" || copy === null || Array.isArray(copy)) {
    configurationError("options.mapClaims must return a plain object of claims (its JSON is not an object)");
  }
  for (const name of Object.keys(copy)) {
    if (OWNED_CLAIMS.includes(name)) {
      configurationError(
        `options.mapClaims returned ${JSON.stringify(name)}, which the exchange sets itself (${OWNED_CLAIMS.join(", ")}): ` +
          "iss, aud and the times come from the exchange's options, sub and act from the provider token, scope from the scopes policy. Return other claims only",
      );
    }
  }
  if (new TextEncoder().encode(text).length > MAX_MAPPED_CLAIMS_BYTES) {
    configurationError(
      `options.mapClaims returned more than ${MAX_MAPPED_CLAIMS_BYTES} bytes of claims; ML-DSA tokens are large already: keep only what services need`,
    );
  }
  return copy as Record<string, unknown>;
}

/** A JSON round trip of `value`, or undefined if it has no JSON form: what a function returned, as plain data. */
function plainCopy(value: unknown): unknown {
  try {
    const text = JSON.stringify(value);
    return text === undefined ? undefined : JSON.parse(text);
  } catch {
    return undefined;
  }
}

/** A copy of a previousKeys or nextKeys option, taken at creation: each entry as JSON text. */
function copyKeys(value: unknown, name: string): string[] | undefined {
  if (value === undefined) return undefined;
  if (!Array.isArray(value)) configurationError(`options.${name} must be an array of public JWKs`);
  return value.map((entry, index) => (typeof entry === "string" ? entry : json(entry, `options.${name}[${index}]`)));
}

const textEncoder = new TextEncoder();

/**
 * A stable identifier of a provider token, for a replay check: from its
 * issuer and `jti`, or from its `sid` and `iat`, or a SHA-256 of its signed
 * part (header and payload), so it is the same however the signature is
 * spelled. Each input is separated by a NUL byte.
 */
async function tokenId(issuer: string, claims: Readonly<Record<string, unknown>>, token: string): Promise<string> {
  const parts =
    typeof claims.jti === "string" && claims.jti !== ""
      ? ["jti", issuer, claims.jti]
      : typeof claims.sid === "string" && typeof claims.iat === "number"
        ? ["sid", issuer, claims.sid, String(claims.iat)]
        : ["signed", issuer, token.slice(0, token.lastIndexOf("."))];
  const digest = await webCrypto().subtle.digest("SHA-256", textEncoder.encode(parts.join("\0")));
  return `${parts[0]}:${base64url(new Uint8Array(digest))}`;
}

/** `ERR_EXCHANGE_DENIED`: an option's function threw, which refuses the subject. */
function denied(option: string, error: unknown): LatticegateError {
  const reason = error instanceof Error ? error.message : String(error);
  return new LatticegateError(
    "ERR_EXCHANGE_DENIED",
    `options.${option} refused the subject (it threw: ${reason.slice(0, 200)}); no token was minted`,
    "policy",
    { cause: error },
  );
}

function normalize(error: unknown): LatticegateError {
  if (error instanceof LatticegateError) return error;
  return new LatticegateError(
    "ERR_INTERNAL",
    `the token exchange failed unexpectedly: ${error instanceof Error ? error.message : String(error)}`,
    "internal",
    { cause: error },
  );
}

// ------------------------------------------------------------------ HTTP

interface HttpInput {
  readonly method: string;
  readonly headers: Headers;
  readonly body: ReadableStream<Uint8Array> | null;
}

const NO_STORE: Readonly<Record<string, string>> = Object.freeze({
  "cache-control": "no-store",
  pragma: "no-cache",
});

/** Generic descriptions: they never say more than the error code (RFC 6749, Section 5.2 allows any text). */
const DESCRIPTIONS = {
  invalid_request: "The request is not valid.",
  invalid_target: "A token cannot be issued for the requested audience.",
  invalid_scope: "The requested scope is not allowed.",
  unsupported_grant_type: "Only token exchange is supported.",
  temporarily_unavailable: "Try again later.",
  server_error: "Internal error.",
} as const;

/**
 * Maps an exchange error to its RFC 6749 (Section 5.2) answer. RFC 8693,
 * Section 2.2.2: a subject token that is invalid "for any reason" or
 * "unacceptable based on policy" is `invalid_request`; a target the server
 * will not issue for is `invalid_target`.
 */
function oauthFailure(error: unknown, retryAfter: number): ExchangeFailure {
  const code = error instanceof LatticegateError ? error.code : undefined;
  const errorKind = error instanceof LatticegateError ? error.kind : undefined;
  let status: ExchangeFailure["status"] = 400;
  let name: ExchangeFailure["body"]["error"];
  let headers: Record<string, string> = { ...NO_STORE };
  if (code === "ERR_EXCHANGE_GRANT_TYPE") name = "unsupported_grant_type";
  else if (code === "ERR_EXCHANGE_TARGET") name = "invalid_target";
  else if (code === "ERR_EXCHANGE_SCOPE") name = "invalid_scope";
  else if (code === "ERR_EXCHANGE_REQUEST") name = "invalid_request";
  else if (errorKind === "unavailable") {
    status = 503;
    name = "temporarily_unavailable";
    headers = { ...headers, "retry-after": String(Math.max(1, Math.ceil(retryAfter))) };
  } else if (errorKind === "malformed" || errorKind === "policy" || errorKind === "signature") {
    name = "invalid_request";
  } else {
    status = 500;
    name = "server_error";
  }
  return Object.freeze({
    status,
    headers: Object.freeze(headers),
    body: Object.freeze({ error: name, error_description: DESCRIPTIONS[name] }),
  });
}

function answer(failure: { status: number; headers: Readonly<Record<string, string>>; body: unknown }): Response {
  return new Response(JSON.stringify(failure.body), {
    status: failure.status,
    headers: { ...failure.headers, "content-type": "application/json; charset=utf-8" },
  });
}

/** Reads, bounds and parses the form body, and checks every parameter but audience and scope. */
async function readForm(input: HttpInput): Promise<Map<string, string>> {
  if (input.headers.get("authorization") !== null) {
    throw exchangeError(
      "ERR_EXCHANGE_REQUEST",
      "the request has an Authorization header: this endpoint does not authenticate clients; the provider's token goes in subject_token",
    );
  }
  const contentType = input.headers.get("content-type");
  if (contentType === null || !isFormType(contentType)) {
    throw exchangeError(
      "ERR_EXCHANGE_REQUEST",
      `the request's Content-Type is ${contentType === null ? "missing" : quote(contentType)}; a token request is application/x-www-form-urlencoded (RFC 6749, Section 3.2)`,
    );
  }
  const body = await readBody(input);
  const params = parseForm(body);
  const grant = params.get("grant_type");
  if (grant === undefined) throw exchangeError("ERR_EXCHANGE_REQUEST", "the request has no grant_type");
  if (grant !== TOKEN_EXCHANGE_GRANT) {
    throw exchangeError(
      "ERR_EXCHANGE_GRANT_TYPE",
      `grant_type ${quote(grant)} is not supported; this endpoint does token exchange only (${TOKEN_EXCHANGE_GRANT})`,
    );
  }
  if (params.has("resource")) {
    throw exchangeError(
      "ERR_EXCHANGE_TARGET",
      "the request names a resource; this exchange issues tokens for an audience only: name the service with audience",
    );
  }
  for (const name of ["actor_token", "actor_token_type"]) {
    if (params.has(name)) {
      throw exchangeError(
        "ERR_EXCHANGE_REQUEST",
        `the request has ${name}: delegation (RFC 8693, Section 1.1) is not supported; the token's subject is the provider token's`,
      );
    }
  }
  for (const name of ["client_secret", "client_assertion", "client_assertion_type"]) {
    if (params.has(name)) {
      throw exchangeError(
        "ERR_EXCHANGE_REQUEST",
        `the request has ${name}: this endpoint does not authenticate clients (the provider's token is the credential); remove it`,
      );
    }
  }
  if (!params.has("subject_token")) throw exchangeError("ERR_EXCHANGE_REQUEST", "the request has no subject_token");
  const subjectType = params.get("subject_token_type");
  if (subjectType === undefined) throw exchangeError("ERR_EXCHANGE_REQUEST", "the request has no subject_token_type");
  if (subjectType !== ACCESS_TOKEN_TYPE && subjectType !== JWT_TOKEN_TYPE) {
    throw exchangeError(
      "ERR_EXCHANGE_REQUEST",
      `subject_token_type ${quote(subjectType)} is not accepted; send ${ACCESS_TOKEN_TYPE} (or ${JWT_TOKEN_TYPE}). ID tokens are never exchanged`,
    );
  }
  const requestedType = params.get("requested_token_type");
  if (requestedType !== undefined && requestedType !== ACCESS_TOKEN_TYPE) {
    throw exchangeError(
      "ERR_EXCHANGE_REQUEST",
      `requested_token_type ${quote(requestedType)} is not offered; the exchange issues ${ACCESS_TOKEN_TYPE} only`,
    );
  }
  return params;
}

/** `application/x-www-form-urlencoded`, with no parameter or `charset=utf-8`, compared without case. */
function isFormType(value: string): boolean {
  const semicolon = value.indexOf(";");
  const type = mediaTypeOf(value.slice(0, semicolon === -1 ? value.length : semicolon));
  if (type !== "application/x-www-form-urlencoded") return false;
  if (semicolon === -1) return true;
  const parameter = mediaTypeOf(value.slice(semicolon + 1));
  return parameter === "charset=utf-8" || parameter === 'charset="utf-8"';
}

function mediaTypeOf(text: string): string {
  let start = 0;
  let end = text.length;
  while (start < end && (text.charCodeAt(start) === 0x20 || text.charCodeAt(start) === 0x09)) start++;
  while (end > start && (text.charCodeAt(end - 1) === 0x20 || text.charCodeAt(end - 1) === 0x09)) end--;
  let out = "";
  for (let i = start; i < end; i++) {
    const c = text.charCodeAt(i);
    out += c >= 0x41 && c <= 0x5a ? String.fromCharCode(c + 0x20) : text[i];
  }
  return out;
}

/** The body as text: at most {@link MAX_EXCHANGE_BODY} bytes, counted while reading, within {@link EXCHANGE_BODY_TIMEOUT_MS}. */
async function readBody(input: HttpInput): Promise<string> {
  const tooLarge = () =>
    exchangeError(
      "ERR_EXCHANGE_REQUEST",
      `the request body is larger than ${MAX_EXCHANGE_BODY} bytes; a token request holds one provider token and a few short parameters`,
    );
  const declared = Number(input.headers.get("content-length") ?? Number.NaN);
  if (Number.isFinite(declared) && declared > MAX_EXCHANGE_BODY) {
    await input.body?.cancel().catch(() => undefined);
    throw tooLarge();
  }
  if (input.body === null) return "";
  const reader = input.body.getReader();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timedOut = new Promise<never>((_, reject) => {
    timer = setTimeout(
      () =>
        reject(
          exchangeError(
            "ERR_EXCHANGE_REQUEST",
            `the request body did not arrive within ${EXCHANGE_BODY_TIMEOUT_MS / 1000} s`,
          ),
        ),
      EXCHANGE_BODY_TIMEOUT_MS,
    );
    (timer as { unref?: () => void }).unref?.();
  });
  timedOut.catch(() => undefined);
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await Promise.race([reader.read(), timedOut]);
      if (done) break;
      total += value.byteLength;
      if (total > MAX_EXCHANGE_BODY) throw tooLarge();
      chunks.push(value);
    }
  } catch (error) {
    reader.cancel().catch(() => undefined);
    if (error instanceof LatticegateError) throw error;
    throw exchangeError(
      "ERR_EXCHANGE_REQUEST",
      `the request body could not be read (${error instanceof Error ? error.message.slice(0, 80) : "stream error"}); the client may have gone away`,
    );
  } finally {
    clearTimeout(timer);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  let text = "";
  for (const byte of bytes) {
    // A form body is printable ASCII: everything else is percent-encoded.
    if (byte < 0x21 || byte > 0x7e) {
      throw exchangeError("ERR_EXCHANGE_REQUEST", "the request body has a byte that a form body never holds unencoded");
    }
    text += String.fromCharCode(byte);
  }
  return text;
}

/**
 * `application/x-www-form-urlencoded` (RFC 6749, Appendix B), strictly and in
 * one pass: pairs split on `&` only, each with `=`, `+` for a space, percent
 * escapes of UTF-8. A parameter given twice is refused (RFC 6749, Section
 * 3.2), `audience` as `invalid_target`. A parameter without a value is
 * treated as omitted (same section); unknown parameters are kept here and
 * ignored by the caller (same section).
 */
function parseForm(body: string): Map<string, string> {
  const params = new Map<string, string>();
  const seen = new Set<string>();
  if (body === "") return params;
  let start = 0;
  while (start <= body.length) {
    let end = body.indexOf("&", start);
    if (end === -1) end = body.length;
    const pair = body.slice(start, end);
    const equals = pair.indexOf("=");
    if (equals <= 0) {
      throw exchangeError("ERR_EXCHANGE_REQUEST", "the request body has a parameter without a name or without =");
    }
    const name = decodeComponent(pair.slice(0, equals));
    const value = decodeComponent(pair.slice(equals + 1));
    if (seen.has(name)) {
      throw exchangeError(
        name === "audience" ? "ERR_EXCHANGE_TARGET" : "ERR_EXCHANGE_REQUEST",
        name === "audience"
          ? "the request names more than one audience; each token is for one service, so request one per token"
          : `the request has ${quote(name)} more than once (RFC 6749, Section 3.2)`,
      );
    }
    seen.add(name);
    if (value !== "") params.set(name, value);
    start = end + 1;
  }
  return params;
}

function decodeComponent(text: string): string {
  try {
    return decodeURIComponent(text.replaceAll("+", " "));
  } catch {
    throw exchangeError("ERR_EXCHANGE_REQUEST", "the request body has a percent escape that is not UTF-8");
  }
}

/** The request headers of a Node.js request, every field kept (so two Content-Type fields are noticed). */
function nodeHeaders(req: NodeRequestLike): Headers {
  const headers = new Headers();
  const distinct = req.headersDistinct;
  const source: Record<string, string | readonly string[] | undefined> =
    typeof distinct === "object" && distinct !== null ? distinct : req.headers;
  for (const [name, value] of Object.entries(source)) {
    if (typeof value === "string") headers.append(name, value);
    else if (Array.isArray(value)) for (const item of value) if (typeof item === "string") headers.append(name, item);
  }
  return headers;
}

/** The body of a Node.js request as a stream, read only as far as the handler pulls it. */
function nodeBody(req: NodeRequestLike): ReadableStream<Uint8Array> {
  const iterator = req[Symbol.asyncIterator]();
  const encoder = new TextEncoder();
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      const next = await iterator.next();
      if (next.done === true) {
        controller.close();
        return;
      }
      const chunk = next.value;
      controller.enqueue(
        typeof chunk === "string"
          ? encoder.encode(chunk)
          : new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength),
      );
    },
  });
}
