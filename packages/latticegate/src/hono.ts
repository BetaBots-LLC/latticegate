/**
 * Hono middleware: post-quantum bearer tokens for a Hono app.
 *
 * ```ts
 * import { Hono } from "hono";
 * import { requireAuth } from "latticegate/hono";
 *
 * const app = new Hono();
 * app.use("/api/*", requireAuth({ issuer, audience: "orders-api", jwksUri }));
 * app.get("/api/orders", (c) => c.json({ user: c.get("auth").claims.sub }));
 * ```
 *
 * Options and answers are those of `createAuthenticator` (`latticegate/auth`).
 * Imports only types from `hono`.
 *
 * @module
 */

import type { MiddlewareHandler } from "hono";
import {
  type Authenticator,
  type AuthenticatorOptions,
  type AuthResult,
  type ClaimsOf,
  type ClaimsSchema,
  createAuthenticator,
} from "./auth.js";
import { jsonResponse } from "./http.js";
import type { JwtClaims } from "./jwt.js";

export type { AuthenticatorOptions, AuthResult } from "./auth.js";

/**
 * The context variables {@link requireAuth} sets: `c.get("auth")`. `C` is
 * the claims type: the output of the `claims` schema, or `JwtClaims`.
 */
export interface AuthVariables<C = JwtClaims> {
  /** The verified token. */
  readonly auth: AuthResult<C>;
}

/**
 * Middleware that lets a request through only with a valid bearer token,
 * and puts the verified token in `c.get("auth")` (typed; with a `claims`
 * schema, its claims have the schema's output type). Refused requests get
 * the JSON answer of `latticegate/auth` (401, 400, 403 or 503).
 */
export function requireAuth<S extends ClaimsSchema | undefined = undefined>(
  options: AuthenticatorOptions<S>,
): MiddlewareHandler<{ Variables: AuthVariables<ClaimsOf<S>> }> & Pick<Authenticator, "ready"> {
  type Result = AuthResult<ClaimsOf<S>>;
  const authenticator = createAuthenticator(options);
  const handler: MiddlewareHandler<{ Variables: AuthVariables<ClaimsOf<S>> }> = async (c, next) => {
    // A value planted by an earlier middleware never survives: cleared now, set only on success.
    c.set("auth", undefined as unknown as Result);
    let auth: Result;
    try {
      auth = await authenticator.authenticate(c.req.raw);
    } catch (error) {
      const { status, headers, body } = authenticator.failure(error);
      return jsonResponse(status, headers, body);
    }
    c.set("auth", auth);
    await next();
  };
  // `await middleware.ready()` at start-up fails there on a configuration that refuses every request.
  return Object.assign(handler, { ready: authenticator.ready });
}
