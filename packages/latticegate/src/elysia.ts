/**
 * Elysia: post-quantum bearer tokens as a `derive` step.
 *
 * ```ts
 * import { Elysia } from "elysia";
 * import { requireAuth } from "latticegate/elysia";
 *
 * const app = new Elysia()
 *   .derive(requireAuth({ issuer, audience: "orders-api", jwksUri }))
 *   .get("/api/orders", ({ auth }) => ({ user: auth.claims.sub }));
 * ```
 *
 * `requireAuth` returns the function you give to `.derive()`. The handlers
 * registered after it get `auth`, the verified token, typed by Elysia from
 * the function's return type. A refused request is answered from the derive
 * step, with the JSON answer of `latticegate/auth` (401, 400, 403 or 503),
 * before validation and the handler. The scope is Elysia's: `.derive(auth)`
 * covers the routes after it on that instance; in a plugin,
 * `.derive({ as: "scoped" }, auth)` also covers the instance that uses it.
 *
 * Elysia parses the body before `derive` runs, but only for a route that
 * uses it (reads `body`, or has a schema for it): on such a route, a
 * request without a token and with JSON that does not parse gets Elysia's
 * 400, not 401 (a body of a type Elysia does not parse is still refused
 * with 401). On every other route the request is refused before anything
 * is parsed.
 *
 * Options and answers are those of `createAuthenticator` (`latticegate/auth`).
 * Imports nothing from `elysia`: the types below describe the parts of
 * Elysia's context it uses. Runs wherever Elysia runs (Bun, Node.js, Deno,
 * Cloudflare Workers): it reads the Fetch `Request`, which joins two
 * Authorization fields with ", ", so a second credential is still noticed.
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
import type { JwtClaims } from "./jwt.js";

export type { AuthenticatorOptions, AuthResult } from "./auth.js";

/**
 * What {@link requireAuth} adds to the context of the handlers after it:
 * `auth`. `C` is the claims type: the output of the `claims` schema, or
 * `JwtClaims`. (A type alias, not an interface: Elysia requires the derived
 * value to be assignable to `Record<string, unknown>`.)
 */
export type AuthContext<C = JwtClaims> = {
  /** The verified token. */
  readonly auth: AuthResult<C>;
};

/** The parts of Elysia's derive context the function reads. */
export interface ElysiaContextLike {
  readonly request: Request;
  readonly set: { headers: Record<string, string | number> };
  /** Elysia's `status(code, body)`: returned from derive, it ends the request with that answer. */
  status(code: number, body: unknown): unknown;
  /** A value an earlier derive put here; replaced by the verified token, or removed on a refusal. */
  auth?: unknown;
}

/**
 * What {@link requireAuth} returns: the function for `.derive()`, with
 * `ready()`. Its declared result is the verified token only: the refusal it
 * returns instead is Elysia's own `status(...)`, which Elysia answers
 * before any handler, so no handler ever receives it.
 */
export type ElysiaAuthDerive<C> = ((context: ElysiaContextLike) => Promise<AuthContext<C>>) &
  Pick<Authenticator, "ready">;

/**
 * The function for `.derive()` that lets a request through only with a
 * valid bearer token and gives the handlers after it `auth`, the verified
 * token (typed; with a `claims` schema, its claims have the schema's output
 * type). Refused requests get the JSON answer of `latticegate/auth` (401,
 * 400, 403 or 503); the handler does not run.
 */
export function requireAuth<S extends ClaimsSchema | undefined = undefined>(
  options: AuthenticatorOptions<S>,
): ElysiaAuthDerive<ClaimsOf<S>> {
  const authenticator = createAuthenticator(options);
  const derive = (context: ElysiaContextLike): Promise<AuthContext<ClaimsOf<S>>> => {
    // A value planted by an earlier derive never survives: cleared now, set only on success.
    delete context.auth;
    // Elysia reads from the source which context members a hook uses: one destructuring of the
    // context, so it sees set only (it never parses the body for this function).
    const { request, set, status } = context;
    if (typeof request !== "object" || request === null) {
      configurationError(
        "requireAuth from latticegate/elysia returns a function for .derive(), not a plugin: " +
          "write new Elysia().derive(requireAuth(options)), not .use(requireAuth(options))",
      );
    }
    return authenticator.authenticate(request).then(
      (auth) => ({ auth }),
      (error: unknown) => {
        const failure = authenticator.failure(error);
        Object.assign(set.headers, failure.headers);
        // Returned from derive, a status ends the request here: no validation, no handler.
        return status(failure.status, failure.body) as AuthContext<ClaimsOf<S>>;
      },
    );
  };
  // `await derive.ready()` at start-up fails there on a configuration that refuses every request.
  return Object.assign(derive, { ready: authenticator.ready });
}
