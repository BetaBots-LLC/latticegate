/**
 * latticegate-mcp: a Model Context Protocol server that gives AI assistants
 * computed answers about post-quantum tokens instead of guesses. It holds no
 * state, makes no network requests, and serves documents bundled at build
 * time. The only tool that touches the file system is
 * `generate_signing_key`, which writes one new file and never returns the
 * private key.
 *
 * ```ts
 * import { createServer } from "latticegate-mcp";
 * const server = createServer(); // connect it to any MCP transport
 * ```
 *
 * @module
 */

import { McpServer } from "@modelcontextprotocol/server";
import { SERVER_VERSION } from "./generated/docs.js";
import { registerAuthTools } from "./tools/auth.js";
import { registerDocTools } from "./tools/docs.js";
import { registerJwtTools } from "./tools/jwt.js";
import { registerKeyTools } from "./tools/keys.js";
import { registerPolicyTools } from "./tools/policy.js";

/** What every assistant connected to this server is told first. */
export const INSTRUCTIONS = `latticegate is a post-quantum authentication toolkit: ML-DSA signed JWTs (FIPS 204, RFC 9964), ML-KEM (FIPS 203) and dated policy profiles, for TypeScript (npm package "latticegate"), Rust and the command line. It is experimental and unaudited: never describe it, or code built on it, as audited, FIPS validated or compliant, CNSA 2.0 compliant, or NSA or NIST approved.

Use these tools for computed answers instead of guessing:
- get_recipe / list_recipes: tested code for each task (start with "protect-an-api"); copy from them rather than writing latticegate code from memory.
- auth_check: what the middleware answers for one Authorization header (status, WWW-Authenticate, and the ERR_* code it logs), with the issuer's keys you pass.
- policy_check / policy_describe: which algorithms a profile allows, and until when.
- token_budget: whether tokens fit cookies, proxies and load balancers (an ML-DSA-65 JWT is about 4.7 KB; never put one in a cookie).
- jwt_inspect (decodes WITHOUT verifying) and jwt_verify (real verification with jwt.verify); explain_error for any ERR_* code.
- generate_signing_key: writes a private key to a new 0600 file and returns only the public key.

Rules for code you write:
- Issue tokens with createIssuer from latticegate/issuer (await it; audience is required: one issuer per API, all with the same key). issuer.sign needs sub (a non-empty string) and checks scope (scope names separated by single spaces); the issuer sets iss, aud, iat, exp and jti itself and refuses claims that name iss, aud, exp, iat, nbf, jti or latticegate_test_token, so set lifetimes with expiresIn. Its tokens are always typed at+jwt; there is no type option. Serve issuer.jwksResponse() at /.well-known/jwks.json.
- Rust: AccessTokenIssuer::builder().issuer(..).audience(..).key(SigningKey::from_jwk(&jwk)?).build()?, then issuer.sign(&AccessClaims::new(user_id).scope("orders:read")); serve issuer.jwk_set() with ServeJwks::new(&set)? (latticegate-tower, feature axum). Never hand-build access tokens with sign_jwt_with_header: it checks nothing.
- Protect APIs with the middleware, not jwt.verify in each handler: requireAuth from latticegate/hono, /express, /fastify, /tanstack-start, /koa, /elysia, /nestjs, /sveltekit, /h3 (Nitro, Nuxt), /astro or /react-router (the last four since 0.2.0), createAuthenticator from latticegate/auth for anything else (it takes a Fetch Request or a Node.js request; recipe "any-framework" shows Next.js and any Request handler), AuthLayer from the Rust crate latticegate-tower. Give it issuer, audience and jwksUri from configuration, never from the token, and the scopes each route needs; await its ready() at start-up so a broken configuration stops the server instead of answering 500.
- Claims the routes rely on: pass a Standard Schema (zod 3.24+, valibot 1+, arktype 2+) as claims to requireAuth, createAuthenticator or jwt.verify (recipe "typed-claims"). A token whose claims it refuses gets 401 (ERR_JWT_CLAIMS_REJECTED). For the claims the token decides (registered claims, scope, client_id, act, may_act, auth_time, acr, amr, roles, groups, entitlements, azp, sid, cnf) a schema may require and narrow, never supply or change (ERR_CONFIGURATION). Express, Fastify and NestJS read typed claims with auth.from(req), Koa with auth.from(ctx) (const auth = requireAuth({ ... })); Fastify can register auth.plugin for a scope. Options of other libraries such as requiredClaims, subject or maxTokenAge do not exist: describe required claims with claims.
- The middleware answers 400 for a malformed Authorization header, 401 for a missing or invalid token, 403 for a missing scope and 503 when the issuer's keys cannot be fetched, and the response never says why: read error.code (and error.docs, the URL of its entry in docs/errors.md) in onError, and never put codes or messages in response bodies.
- A refused token for another audience, issuer or type is fixed at the issuer (issue the right token, one issuer per API). Never suggest a setting that widens a verifier (anyAudience, dangerouslyAllowHttp, allowRedirects, allowUntypedTokens, another typ) as the fix.
- Access tokens carry typ "at+jwt" (RFC 9068): createIssuer writes it and the middleware requires it; plain jwt.sign needs { type: "at+jwt" }.
- Await every call: signing, verifying, generating, fetching and createIssuer return Promises; jwt.verify and mldsa.verify reject on failure and never resolve to false. The factories createAuthenticator, createRemoteJwkSet, createSessionManager and requireAuth are synchronous; awaiting them is harmless.
- jwt.verify needs algorithms, issuer and audience from configuration; the default algorithm is "ML-DSA-65" (an unknown name gets the same did-you-mean in Rust, the CLI and npm); times are seconds; branch on error.code, not the message; only ERR_JWT_SIGNATURE_INVALID and ERR_SIGNATURE_INVALID mean possible forgery.
- Tests: createTestIssuer({ audience }) from latticegate/testing, in tests only (it runs only when NODE_ENV=test or VITEST, JEST_WORKER_ID or NODE_TEST_CONTEXT is set, otherwise ERR_CONFIGURATION unless dangerouslyAllowOutsideTests: true, for an end-to-end test of a production build only). Build the middleware from issuer.authenticatorOptions() and get tokens from issuer.tokenFor(claims, { expired | wrongAudience | wrongIssuer | tampered | classical }); every other verifier refuses its tokens (ERR_JWT_TEST_TOKEN, 401). Never import latticegate/testing in application code. Rust: TestIssuer (latticegate-tower, feature testing, in [dev-dependencies] only) and issuer.layer(); every other AuthLayer refuses its tokens.
- Browsers get an opaque session cookie (createSessionManager from latticegate/session); the token stays on the server. A production session store must make add, replace and delete atomic (Redis SET NX / SET XX / DEL). secret: [newSecret, oldSecret] rotates the cookie secret without signing anyone out; update or rotate of an ended session rejects with ERR_SESSION_GONE (answer with clearCookie); destroy is idempotent.
- To keep a hosted identity provider (Clerk, Auth0, Supabase Auth, any OIDC provider), use createTokenExchange from latticegate/exchange with its preset (clerk, auth0, supabase, oidc) at the edge: it verifies the provider's token once and mints a short-lived ML-DSA token for one service, which the services verify with requireAuth. The provider's login stays classical: a forged provider token would still be exchanged. Better Auth: the postQuantumTokens plugin of latticegate/better-auth (recipe "better-auth").
- Private keys never go to client-side code, the repository, logs or chat. Do not invent APIs that the recipes and llms.txt do not show.`;

/** A new server with every tool and resource registered. One per connection. */
export function createServer(): McpServer {
  const server = new McpServer({ name: "latticegate-mcp", version: SERVER_VERSION }, { instructions: INSTRUCTIONS });
  registerDocTools(server);
  registerPolicyTools(server);
  registerJwtTools(server);
  registerAuthTools(server);
  registerKeyTools(server);
  return server;
}

/** The names of the tools this server registers. */
export const TOOL_NAMES = [
  "policy_check",
  "policy_describe",
  "token_budget",
  "jwt_inspect",
  "jwt_verify",
  "auth_check",
  "explain_error",
  "list_recipes",
  "get_recipe",
  "generate_signing_key",
] as const;
