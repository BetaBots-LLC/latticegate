/**
 * Post-quantum access tokens for [Better Auth](https://www.better-auth.com):
 * a server plugin that signs ML-DSA access tokens for the signed-in user and
 * serves their JWK Set, with the defaults of `createIssuer`
 * (`latticegate/issuer`): `typ` `at+jwt`, five minutes, a random `jti`, an
 * `aud` from your configuration only.
 *
 * ```ts
 * import { betterAuth } from "better-auth";
 * import { postQuantumTokens } from "latticegate/better-auth";
 *
 * export const auth = betterAuth({
 *   // ... your database, emailAndPassword, socialProviders
 *   plugins: [
 *     postQuantumTokens({ issuer: "https://app.example.com", key: process.env.ISSUER_PRIVATE_JWK, audience: "orders-api" }),
 *   ],
 * });
 *
 * // On the server, for the user of this request (their session cookie):
 * const { token } = await auth.api.postQuantumToken({ headers: request.headers });
 * // Your services verify it with requireAuth({ issuer, audience: "orders-api",
 * //   jwksUri: "https://app.example.com/api/auth/latticegate/jwks" }).
 * ```
 *
 * - `auth.api.postQuantumToken({ headers })` is server-only: it has no HTTP
 *   route, so a browser never receives the token (keep it on the server, as
 *   `latticegate/session` does). It needs a current session, read from the
 *   database or secondary storage (not from Better Auth's cookie cache;
 *   stateless Better Auth, without either, is refused at start-up), and takes
 *   no parameters: the audience is the plugin's option, so a session cookie
 *   can never obtain a token for another service.
 * - An impersonated session (the admin plugin's `impersonatedBy`) gets
 *   `act: { sub: <the administrator> }`, or no token with `actors: "refuse"`.
 * - `GET <basePath>/latticegate/jwks` serves the public JWK Set.
 *
 * Why not Better Auth's own `jwt` plugin with a custom `jwt.sign`: that
 * plugin requires `jwks.keyPairConfig.alg` to name a classical algorithm
 * (it advertises it in OpenID metadata), turns off its JWK Set endpoint,
 * verifies with keys from its own table (which would be empty), puts the
 * whole user record in the token by default and hands tokens to the browser
 * (`/token`, the `set-auth-jwt` header). A separate plugin keeps the `jwt`
 * plugin, if you use it, honest about its algorithm, and gives exactly the
 * issuer's defaults.
 *
 * @module
 */

import type { BetterAuthPlugin } from "better-auth";
import { APIError, createAuthEndpoint, sensitiveSessionMiddleware } from "better-auth/api";
import { configurationError, LatticegateError } from "./errors.js";
import { createIssuer, type Issuer, jwksHeaders } from "./issuer.js";
import type { PrivateJwk, PublicJwk } from "./jwk.js";
import type { JwtClaims } from "./jwt.js";
import { json, knownOptions } from "./util.js";

/**
 * What {@link PostQuantumTokenOptions.mapClaims} receives: copies of the
 * signed-in user and of the session as Better Auth stores them, without the
 * session's `token` (the secret its cookie carries).
 */
export interface SessionClaimsInput {
  readonly user: { readonly id: string; readonly [field: string]: unknown };
  readonly session: { readonly id: string; readonly [field: string]: unknown };
}

/** Options for {@link postQuantumTokens}: those of `createIssuer`, and `mapClaims`. */
export interface PostQuantumTokenOptions {
  /** The `iss` of the tokens, usually your app's origin: `"https://app.example.com"`. */
  readonly issuer: string;
  /** The private ML-DSA JWK (object or JSON text), from `jwk.generate()`. Keep it in a secret manager. */
  readonly key: PrivateJwk | string | undefined;
  /** The `aud` of every token: the service (or services) they are for, such as `"orders-api"`. */
  readonly audience: string | readonly string[];
  /** Token lifetime in seconds. Default 300 (five minutes), at most 86400. */
  readonly expiresIn?: number;
  /** Public JWKs of earlier signing keys (key rotation, as `createIssuer`). */
  readonly previousKeys?: readonly (PublicJwk | string)[];
  /** Public JWKs of the next signing key (key rotation, as `createIssuer`). */
  readonly nextKeys?: readonly (PublicJwk | string)[];
  /**
   * Claims to add from the user and the session. Default: none (`sub` is
   * the user's ID, and nothing else of the user record goes into the token).
   * May not return `iss`, `sub`, `aud`, `exp`, `iat`, `nbf`, `jti`, `act`,
   * `may_act` or `cnf`; the JSON is at most 4096 bytes.
   */
  readonly mapClaims?: (input: SessionClaimsInput) => JwtClaims | Promise<JwtClaims>;
  /**
   * What to do with an impersonated session (Better Auth's admin plugin sets
   * `impersonatedBy` on it): `"carry"` (default) puts `act: { sub: <the
   * administrator's user ID> }` in the token, so it tells the truth about who
   * is acting; `"refuse"` issues no token for such a session (403).
   */
  readonly actors?: "carry" | "refuse";
}

/** What `auth.api.postQuantumToken` resolves to. */
export interface PostQuantumTokenResult {
  /** The ML-DSA access token. Send it to your services as `Authorization: Bearer`. */
  readonly token: string;
  /** Its lifetime in seconds. */
  readonly expiresIn: number;
}

const OPTIONS = ["issuer", "key", "audience", "expiresIn", "previousKeys", "nextKeys", "mapClaims", "actors"] as const;
const HINTS: Readonly<Record<string, string>> = {
  privateKey: "the option is key (the private JWK, an object or its JSON text)",
  secret: "the option is key (an ML-DSA private JWK); Better Auth's own secret is not used for tokens",
  audiences: "did you mean audience (a string or an array)?",
  type: "tokens are access tokens with typ at+jwt",
  definePayload: "did you mean mapClaims?",
  claims: "did you mean mapClaims?",
  jwks: "the JWK Set is served at <basePath>/latticegate/jwks",
};
const OWNED = ["iss", "sub", "aud", "exp", "iat", "nbf", "jti", "act", "may_act", "cnf"];
const MAX_CLAIMS_BYTES = 4096;

/**
 * The Better Auth plugin. Checks its options at once (`ERR_CONFIGURATION`);
 * the key is checked when Better Auth initialises its plugins, so a wrong key
 * fails the first request to Better Auth rather than the first token.
 */
export function postQuantumTokens(options: PostQuantumTokenOptions) {
  if (typeof options !== "object" || options === null) {
    configurationError("postQuantumTokens needs { issuer, key, audience }");
  }
  knownOptions(options, OPTIONS, "options", "ERR_CONFIGURATION", HINTS);
  if (options.mapClaims !== undefined && typeof options.mapClaims !== "function") {
    configurationError("options.mapClaims must be a function of { user, session } that returns an object of claims");
  }
  if (options.key === undefined || options.key === "") {
    configurationError(
      "options.key is missing: pass the private ML-DSA JWK (for example process.env.ISSUER_PRIVATE_JWK). Make one with\n" +
        "  node -e \"import('latticegate').then(async ({ jwk }) => console.log(JSON.stringify(await jwk.generate())))\"\n" +
        "and store the output in your secret manager.",
    );
  }
  if (options.audience === undefined) {
    configurationError(
      'options.audience is required: the aud of the tokens, the service they are for, such as "orders-api"',
    );
  }
  if (options.expiresIn !== undefined) {
    const e = options.expiresIn;
    if (typeof e !== "number" || !Number.isSafeInteger(e) || e < 1 || e > 86_400) {
      configurationError(`options.expiresIn must be whole seconds between 1 and 86400, got ${String(e)}`);
    }
  }
  const expiresIn = options.expiresIn ?? 300;
  const mapClaims = options.mapClaims;
  const actors = options.actors ?? "carry";
  if (actors !== "carry" && actors !== "refuse") {
    configurationError('options.actors must be "carry" (the default: the token says who acts) or "refuse"');
  }
  const { mapClaims: _, actors: __, ...issuerOptions } = options;
  const issuer: Promise<Issuer> = createIssuer(issuerOptions);
  issuer.catch(() => undefined); // reported by init and by every call

  return {
    id: "latticegate",
    async init(ctx) {
      // Better Auth awaits this before it serves anything: a key that does not
      // work stops Better Auth there, not at the first token.
      await issuer;
      // Without a database or secondary storage Better Auth is stateless: the
      // session is only what its signed cookie says, so a revoked session
      // cannot be told apart and would still get tokens.
      const stored = ctx.options as { database?: unknown; secondaryStorage?: unknown };
      if (!stored.database && !stored.secondaryStorage) {
        throw new LatticegateError(
          "ERR_CONFIGURATION",
          "postQuantumTokens needs Better Auth with a database or secondaryStorage: without one, sessions live only in a signed cookie and a revoked session would still get tokens. Configure database (or secondaryStorage)",
          "configuration",
        );
      }
    },
    endpoints: {
      /** Server-only: an ML-DSA access token for the user of the session in `headers`. */
      postQuantumToken: createAuthEndpoint.serverOnly(
        { method: "GET", requireHeaders: true, use: [sensitiveSessionMiddleware], metadata: { noStore: true } },
        async (ctx): Promise<PostQuantumTokenResult> => {
          const given = [
            ...Object.keys((ctx.query as object | undefined) ?? {}),
            ...Object.keys((ctx.body as object | undefined) ?? {}),
          ];
          if (given.length > 0) {
            throw new APIError("BAD_REQUEST", {
              message: `postQuantumToken takes no parameters (got ${given.slice(0, 3).join(", ")}): the audience and lifetime are the plugin's options`,
            });
          }
          const { user, session } = ctx.context.session;
          // Better Auth's admin plugin marks an impersonated session with the administrator's user ID.
          const actor = (session as { impersonatedBy?: unknown }).impersonatedBy;
          const acting = typeof actor === "string" && actor !== "" ? actor : undefined;
          if (acting !== undefined && actors === "refuse") {
            throw new APIError("FORBIDDEN", {
              message: 'this session is an impersonation, and postQuantumTokens has actors: "refuse"',
            });
          }
          let extra: JwtClaims = {};
          if (mapClaims !== undefined) {
            const { token: _secret, ...sessionCopy } = session;
            extra = checked(await mapClaims({ user: { ...user }, session: sessionCopy }));
          }
          const token = await (await issuer).sign({
            ...extra,
            sub: user.id,
            ...(acting === undefined ? {} : { act: { sub: acting } }),
          });
          return { token, expiresIn };
        },
      ),
      /** The public JWK Set of the tokens, for your services' `jwksUri`. */
      latticegateJwks: createAuthEndpoint("/latticegate/jwks", { method: "GET" }, async (ctx) => {
        const set = await (await issuer).jwks();
        for (const [name, value] of Object.entries(jwksHeaders)) ctx.setHeader(name, value);
        return ctx.json(set);
      }),
    },
  } satisfies BetterAuthPlugin;
}

/** What `mapClaims` returned, serialised first and checked as the plain copy (a `toJSON` cannot hide a claim). */
function checked(value: unknown): JwtClaims {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    configurationError("options.mapClaims must return a plain object of claims");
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
    if (OWNED.includes(name)) {
      configurationError(
        `options.mapClaims returned ${JSON.stringify(name)}, which the plugin sets itself (${OWNED.join(", ")}); return other claims only`,
      );
    }
  }
  if (new TextEncoder().encode(text).length > MAX_CLAIMS_BYTES) {
    throw new LatticegateError(
      "ERR_CONFIGURATION",
      `options.mapClaims returned more than ${MAX_CLAIMS_BYTES} bytes of claims; keep only what services need`,
      "configuration",
    );
  }
  return copy as JwtClaims;
}
