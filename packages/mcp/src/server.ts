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
- Issue tokens with createIssuer from latticegate/issuer (await it; audience is required, one issuer per API, which may share the key); issuer.sign refuses exp, iat, nbf and another iss or aud, so set lifetimes with expiresIn. Serve issuer.jwksResponse() at /.well-known/jwks.json.
- Protect APIs with the middleware, not jwt.verify in each handler: requireAuth from latticegate/hono, /express, /fastify or /tanstack-start, createAuthenticator from latticegate/auth for anything else, AuthLayer from the Rust crate latticegate-tower. Give it issuer, audience and jwksUri from configuration, never from the token, and the scopes each route needs; await its ready() at start-up so a broken configuration stops the server instead of answering 500.
- The middleware answers 400 for a malformed Authorization header, 401 for a missing or invalid token, 403 for a missing scope and 503 when the issuer's keys cannot be fetched, and the response never says why: read error.code in onError, and never put codes or messages in response bodies.
- Access tokens carry typ "at+jwt" (RFC 9068): createIssuer writes it and the middleware requires it; plain jwt.sign needs { type: "at+jwt" }.
- Await every call: signing, verifying, generating, fetching and createIssuer return Promises; jwt.verify and mldsa.verify reject on failure and never resolve to false. The factories createAuthenticator, createRemoteJwkSet, createSessionManager and requireAuth are synchronous; awaiting them is harmless.
- jwt.verify needs algorithms, issuer and audience from configuration; the default algorithm is "ML-DSA-65"; times are seconds; branch on error.code, not the message; only ERR_JWT_SIGNATURE_INVALID and ERR_SIGNATURE_INVALID mean possible forgery.
- Browsers get an opaque session cookie (createSessionManager from latticegate/session); the token stays on the server. A production session store must make add, replace and delete atomic (Redis SET NX / SET XX / DEL).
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
