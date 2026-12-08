/**
 * Koa middleware (Koa 3 and 2): post-quantum bearer tokens for a Koa app.
 *
 * ```ts
 * import Koa from "koa";
 * import { requireAuth } from "latticegate/koa";
 *
 * const app = new Koa();
 * app.use(requireAuth({ issuer, audience: "orders-api", jwksUri }));
 * app.use((ctx) => { ctx.body = { user: ctx.state.auth.claims.sub }; });
 * ```
 *
 * Use it before any body parser, so that a request without a token is
 * refused before its body is read.
 *
 * Options and answers are those of `createAuthenticator` (`latticegate/auth`).
 * Imports only types from `koa` (`@types/koa`). The verified token is
 * `ctx.state.auth`, typed in the middleware chained after it
 * (`app.use(auth).use(...)`); with a router, or anywhere the state type
 * does not reach, `auth.from(ctx)` gives it with the `claims` schema's type.
 *
 * @module
 */

import type { Middleware, Next, ParameterizedContext } from "koa";
import {
  type Authenticator,
  type AuthenticatorOptions,
  type AuthResult,
  type ClaimsOf,
  type ClaimsSchema,
  createAuthenticator,
} from "./auth.js";
import { configurationError } from "./errors.js";
import type { JwtClaims } from "./jwt.js";

export type { AuthenticatorOptions, AuthResult } from "./auth.js";

/**
 * The state {@link requireAuth} sets: `ctx.state.auth`. `C` is the claims
 * type: the output of the `claims` schema, or `JwtClaims`.
 */
export interface AuthState<C = JwtClaims> {
  /** The verified token. */
  auth: AuthResult<C>;
}

/** What {@link requireAuth} returns: the middleware, with `ready()` and `from(ctx)`. */
export type KoaAuthMiddleware<C> = Middleware<AuthState<C>> &
  Pick<Authenticator, "ready"> & {
    /**
     * The verified token of a request this middleware let through (its
     * `ctx`), typed with the `claims` schema's output. Throws
     * `ERR_CONFIGURATION` for a request it did not authenticate (the route
     * is not behind it), so a route cannot read claims that nobody verified.
     */
    from(ctx: object): AuthResult<C>;
  };

/**
 * Middleware that lets a request through only with a valid bearer token,
 * and sets `ctx.state.auth` to the verified token (typed; with a `claims`
 * schema, its claims have the schema's output type). Refused requests get
 * the JSON answer of `latticegate/auth` (401, 400, 403 or 503), and the
 * middleware after it does not run.
 */
export function requireAuth<S extends ClaimsSchema | undefined = undefined>(
  options: AuthenticatorOptions<S>,
): KoaAuthMiddleware<ClaimsOf<S>> {
  type Result = AuthResult<ClaimsOf<S>>;
  const authenticator = createAuthenticator(options);
  // The requests (their ctx) this middleware let through, and their tokens: only these answer from().
  const verified = new WeakMap<object, Result>();
  const middleware = async (ctx: ParameterizedContext<AuthState<ClaimsOf<S>>>, next: Next): Promise<void> => {
    // A value planted by an earlier middleware never survives: cleared now, set only on success.
    delete (ctx.state as Partial<AuthState<ClaimsOf<S>>>).auth;
    let auth: Result;
    try {
      // ctx.req is the Node.js request: its headersDistinct keeps repeated headers apart.
      auth = await authenticator.authenticate(ctx.req);
    } catch (error) {
      const { status, headers, body } = authenticator.failure(error);
      ctx.status = status;
      ctx.set({ ...headers });
      ctx.body = body;
      return;
    }
    ctx.state.auth = auth;
    verified.set(ctx, auth);
    await next();
  };
  const from = (ctx: object): Result =>
    verified.get(ctx) ??
    configurationError(
      "auth.from(ctx) was called for a request this middleware did not authenticate: put the route behind it " +
        "(app.use(auth) before the router, router.use(auth), or router.get(path, auth, handler))",
    );
  // `await middleware.ready()` at start-up fails there on a configuration that refuses every request.
  return Object.assign(middleware, { ready: authenticator.ready, from });
}
