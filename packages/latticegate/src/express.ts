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
 * Options and answers are those of `createAuthenticator` (`latticegate/auth`).
 * Imports nothing from `express`: the types below describe the parts of
 * Express's request and response it uses, and `req.auth` is added to
 * Express's `Request` type.
 *
 * @module
 */

import { type Authenticator, type AuthenticatorOptions, type AuthResult, createAuthenticator } from "./auth.js";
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

/**
 * Middleware that lets a request through only with a valid bearer token,
 * and sets `req.auth` to the verified token. Refused requests get the JSON
 * answer of `latticegate/auth` (401, 400, 403 or 503).
 */
export function requireAuth(
  options: AuthenticatorOptions,
): ((req: ExpressRequestLike, res: ExpressResponseLike, next: (error?: unknown) => void) => void) &
  Pick<Authenticator, "ready"> {
  const authenticator = createAuthenticator(options);
  const handler = (req: ExpressRequestLike, res: ExpressResponseLike, next: (error?: unknown) => void): void => {
    authenticator
      .authenticate(req)
      .then(
        (auth) => {
          req.auth = auth;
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
  // `await middleware.ready()` at start-up fails there on a configuration that refuses every request.
  return Object.assign(handler, { ready: authenticator.ready });
}
