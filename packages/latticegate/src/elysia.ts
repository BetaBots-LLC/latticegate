/**
 * Elysia: post-quantum bearer tokens as a `derive` step, and an `onRequest`
 * hook that refuses before Elysia parses the body.
 *
 * ```ts
 * import { Elysia } from "elysia";
 * import { requireAuth } from "latticegate/elysia";
 *
 * const auth = requireAuth({ issuer, audience: "orders-api", jwksUri });
 * const app = new Elysia()
 *   .onRequest(auth.onRequest) // every request of the app, before Elysia parses its body
 *   .derive(auth) // the handlers after it get auth, typed
 *   .post("/api/orders", ({ auth, body }) => ({ user: auth.claims.sub }));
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
 * **For routes that take a body, add `auth.onRequest`.** Elysia parses the
 * body before `derive` runs, for a route that uses it (reads `body`, or has
 * a schema for it): with the `derive` form alone, a request without a token
 * and with JSON that does not parse gets Elysia's 400 there, not 401. Given
 * to `.onRequest()`, `auth.onRequest` refuses such a request first, with the
 * same answers: Elysia runs `onRequest` before it parses anything. The
 * `derive` step then takes the token it verified for that request (never a
 * value found in the context) instead of verifying it again, so handlers
 * keep their typed `auth`; where the hook did not run, `derive` verifies the
 * request itself. Elysia cannot limit `onRequest` to some routes: it runs
 * for every request the whole app receives, before routing, wherever it is
 * added (in a plugin too, and for routes registered before it, which the
 * `derive` form leaves public). To check part of the app early, call it only
 * for those paths, from an `async` function (Elysia awaits what an
 * `onRequest` hook returns only when it takes the hook for asynchronous):
 * `.onRequest(async (context) => { if (new URL(context.request.url).pathname.startsWith("/api/")) return auth.onRequest(context); })`;
 * the routes after `.derive(auth)` stay protected whatever the hook skips.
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

/** The parts of Elysia's context (in `derive`, and in `onRequest`) the functions read. */
export interface ElysiaContextLike {
  readonly request: Request;
  readonly set: { headers: Record<string, string | number> };
  /** Elysia's `status(code, body)`: returned from derive or onRequest, it ends the request with that answer. */
  status(code: number, body: unknown): unknown;
  /** A value earlier code put here; replaced by the verified token, or removed on a refusal. */
  auth?: unknown;
}

/**
 * The hook for `.onRequest()`: {@link ElysiaAuthDerive.onRequest}. Its
 * declared result is nothing: the refusal it returns instead is Elysia's own
 * `status(...)`, which Elysia answers before it parses the body or routes
 * the request.
 */
export type ElysiaAuthOnRequest = (context: ElysiaContextLike) => Promise<void>;

/**
 * What {@link requireAuth} returns: the function for `.derive()`, with
 * `onRequest` and `ready()`. Its declared result is the verified token only:
 * the refusal it returns instead is Elysia's own `status(...)`, which Elysia
 * answers before any handler, so no handler ever receives it.
 */
export type ElysiaAuthDerive<C> = ((context: ElysiaContextLike) => Promise<AuthContext<C>>) &
  Pick<Authenticator, "ready"> & {
    /**
     * The hook for `.onRequest()`, before `.derive(auth)`: refuses a request
     * without a valid token before Elysia parses its body, with the same
     * answers, and hands `derive` the token it verified. Elysia runs it for
     * every request of the app, whatever the route.
     */
    readonly onRequest: ElysiaAuthOnRequest;
  };

/**
 * The function for `.derive()` that lets a request through only with a
 * valid bearer token and gives the handlers after it `auth`, the verified
 * token (typed; with a `claims` schema, its claims have the schema's output
 * type). Refused requests get the JSON answer of `latticegate/auth` (401,
 * 400, 403 or 503); the handler does not run. `.onRequest(auth.onRequest)`
 * refuses them before Elysia parses the body.
 */
export function requireAuth<S extends ClaimsSchema | undefined = undefined>(
  options: AuthenticatorOptions<S>,
): ElysiaAuthDerive<ClaimsOf<S>> {
  const authenticator = createAuthenticator(options);
  // The requests the onRequest hook let through, and their tokens: only these derive takes without verifying.
  const verified = new WeakMap<Request, AuthResult<ClaimsOf<S>>>();
  const derive = (context: ElysiaContextLike): Promise<AuthContext<ClaimsOf<S>>> => {
    // Elysia reads from the source which context members a hook uses: one destructuring of the
    // context, so it sees set only (it never parses the body for this function).
    const { request, set, status } = context;
    if (typeof request !== "object" || request === null) {
      configurationError(
        "requireAuth from latticegate/elysia returns a function for .derive(), not a plugin: " +
          "write new Elysia().derive(requireAuth(options)), not .use(requireAuth(options))",
      );
    }
    // The token the onRequest hook verified for this very request, if it ran: never a value found in the context.
    const early = verified.get(request);
    // A value planted by an earlier derive never survives: cleared now, set only on success.
    delete context.auth;
    if (early !== undefined) return Promise.resolve({ auth: early });
    // The hook did not run for this request (or is not used): derive verifies it itself.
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
  const onRequest: ElysiaAuthOnRequest = (context) => {
    const { request, set, status } = context;
    if (typeof request !== "object" || request === null) {
      configurationError(
        "auth.onRequest is the hook for .onRequest(): write new Elysia().onRequest(auth.onRequest).derive(auth), " +
          "with const auth = requireAuth(options)",
      );
    }
    // A value planted by an earlier hook never survives: removed now; derive sets the verified token.
    delete context.auth;
    return authenticator.authenticate(request).then(
      (auth) => {
        verified.set(request, auth);
      },
      (error: unknown) => {
        const refusal = authenticator.failure(error);
        Object.assign(set.headers, refusal.headers);
        // Returned from onRequest, a status ends the request here: Elysia neither parses the body nor routes it.
        return status(refusal.status, refusal.body) as undefined;
      },
    );
  };
  // `await derive.ready()` at start-up fails there on a configuration that refuses every request.
  return Object.assign(derive, { onRequest, ready: authenticator.ready });
}
