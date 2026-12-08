/**
 * Express middleware (Express 5 and 4): post-quantum bearer tokens for an
 * Express app.
 *
 * ```ts
 * import express from "express";
 * import { requireAuth } from "latticegate/express";
 *
 * const app = express();
 * app.use("/api", requireAuth({ issuer, audience: "orders-api", jwksUri }));
 * app.get("/api/orders", (req, res) => res.json({ user: req.auth?.claims.sub }));
 * ```
 *
 * Mount it before `express.json()` or any other body parser, so that a
 * request without a token is refused before its body is read.
 *
 * Options and answers are those of `createAuthenticator` (`latticegate/auth`).
 * Imports nothing from `express`: the types below describe the parts of
 * Express's request and response it uses, and `req.auth` is added to
 * Express's `Request` type. With a `claims` schema, `auth.from(req)` gives
 * the verified token with the schema's claims type (Express's request type
 * cannot carry it from `app.use` to the route).
 *
 * @module
 */

import {
  type Authenticator,
  type AuthenticatorOptions,
  type AuthResult,
  type ClaimsOf,
  type ClaimsSchema,
  createAuthenticator,
} from "./auth.js";
import { configurationError } from "./errors.js";
import type { HeaderRecord } from "./http.js";

export type { AuthenticatorOptions, AuthResult } from "./auth.js";

declare global {
  namespace Express {
    interface Request {
      /** The verified token, set by `requireAuth` from `latticegate/express`. */
      auth?: AuthResult;
    }
  }
}

/** The parts of an Express request (a Node.js `IncomingMessage`) the middleware reads and writes. */
export interface ExpressRequestLike {
  readonly headers: HeaderRecord;
  /** Node.js 18.3+: repeated headers kept apart, so two Authorization headers are noticed. */
  readonly headersDistinct?: { readonly [name: string]: readonly string[] | undefined };
  auth?: AuthResult;
}

/** The parts of an Express response the middleware uses to refuse a request. */
export interface ExpressResponseLike {
  status(code: number): ExpressResponseLike;
  set(headers: Record<string, string>): ExpressResponseLike;
  json(body: unknown): unknown;
}

/** What {@link requireAuth} returns: the middleware, with `ready()` and `from(req)`. */
export type ExpressAuthMiddleware<C> = ((
  req: ExpressRequestLike,
  res: ExpressResponseLike,
  next: (error?: unknown) => void,
) => void) &
  Pick<Authenticator, "ready"> & {
    /**
     * The verified token of a request this middleware let through, typed
     * with the `claims` schema's output. Throws `ERR_CONFIGURATION` for a
     * request it did not authenticate (the route is not behind it), so a
     * route cannot read claims that nobody verified.
     */
    from(req: object): AuthResult<C>;
  };

/**
 * Middleware that lets a request through only with a valid bearer token,
 * and sets `req.auth` to the verified token. Refused requests get the JSON
 * answer of `latticegate/auth` (401, 400, 403 or 503). With a `claims`
 * schema, read the typed token with `auth.from(req)`.
 */
export function requireAuth<S extends ClaimsSchema | undefined = undefined>(
  options: AuthenticatorOptions<S>,
): ExpressAuthMiddleware<ClaimsOf<S>> {
  const authenticator = createAuthenticator(options);
  // The requests this middleware let through, and their tokens: only these answer from().
  const verified = new WeakMap<object, AuthResult<ClaimsOf<S>>>();
  const handler = (req: ExpressRequestLike, res: ExpressResponseLike, next: (error?: unknown) => void): void => {
    authenticator
      .authenticate(req)
      .then(
        (auth) => {
          req.auth = auth as AuthResult;
          verified.set(req, auth);
          next();
        },
        (error: unknown) => {
          // A value planted by an earlier middleware never survives a refusal.
          delete req.auth;
          const { status, headers, body } = authenticator.failure(error);
          res
            .status(status)
            .set({ ...headers })
            .json(body);
        },
      )
      .catch(next);
  };
  const from = (req: object): AuthResult<ClaimsOf<S>> =>
    verified.get(req) ??
    configurationError(
      "auth.from(req) was called for a request this middleware did not authenticate: put the route behind it " +
        '(app.use("/api", auth) before the route, or app.get(path, auth, handler))',
    );
  // `await middleware.ready()` at start-up fails there on a configuration that refuses every request.
  return Object.assign(handler, { ready: authenticator.ready, from });
}
