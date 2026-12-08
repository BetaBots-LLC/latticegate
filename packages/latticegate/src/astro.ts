/**
 * Astro: post-quantum bearer tokens as middleware (`onRequest`).
 *
 * ```ts
 * // src/middleware.ts
 * import { requireAuth } from "latticegate/astro";
 *
 * export const onRequest = requireAuth({ issuer, audience: "orders-api", jwksUri });
 * // In an endpoint or page rendered on demand: Astro.locals.auth.claims.sub (context.locals.auth)
 * ```
 *
 * `requireAuth` returns an `onRequest` middleware. It lets a request through
 * to `next()` only with a valid bearer token, and puts the verified token in
 * `context.locals.auth` (typed: this module adds `auth` to `App.Locals`). A
 * refused request is answered by the middleware itself with the JSON answer
 * of `latticegate/auth` (401, 400, 403 or 503): no endpoint or page renders,
 * and Astro never reads its body. With other middleware, compose it with
 * Astro's `sequence(requireAuth(options), other)` from `astro:middleware`;
 * to protect part of the site, call it only for those paths:
 *
 * ```ts
 * const auth = requireAuth(options);
 * export const onRequest = defineMiddleware((context, next) =>
 *   context.url.pathname.startsWith("/api/") ? auth(context, next) : next(),
 * );
 * ```
 *
 * Middleware runs only for routes rendered on demand; a prerendered page is
 * a file, which nothing protects (`export const prerender = false` on what
 * must stay private).
 *
 * Options and answers are those of `createAuthenticator` (`latticegate/auth`).
 * Imports nothing from `astro`: the types below describe the parts of its
 * context the middleware uses. It reads `context.request`, a Fetch `Request`;
 * where that request joins two Authorization fields with ", ", a second
 * credential is refused. On Node.js (the dev server and `@astrojs/node`),
 * Astro builds the request from Node's `req.headers`, which keeps only the
 * first Authorization field: the second never reaches any middleware, and
 * the request is judged by the first. With a `claims` schema,
 * `auth.from(context)` gives the verified token with the schema's claims
 * type.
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
import { jsonResponse } from "./http.js";

export type { AuthenticatorOptions, AuthResult } from "./auth.js";

declare global {
  namespace App {
    interface Locals {
      /** The verified token, set by `requireAuth` from `latticegate/astro` for the requests it lets through. */
      auth?: AuthResult;
    }
  }
}

/** The parts of Astro's `APIContext` the middleware reads and writes. */
export interface AstroContextLike {
  readonly request: Request;
  readonly locals: object;
}

/** What {@link requireAuth} returns: the `onRequest` middleware, with `ready()` and `from(context)`. */
export type AstroAuthMiddleware<C> = (<X extends AstroContextLike>(
  context: X,
  next: () => Promise<Response>,
) => Promise<Response>) &
  Pick<Authenticator, "ready"> & {
    /**
     * The verified token of a request this middleware let through (its
     * `context`, `Astro`, or `locals`), typed with the `claims` schema's
     * output. Throws `ERR_CONFIGURATION` for a request it did not
     * authenticate (the route is not behind it), so a route cannot read
     * claims that nobody verified.
     */
    from(context: { readonly locals: object } | object): AuthResult<C>;
  };

/**
 * An `onRequest` middleware that lets a request through only with a valid
 * bearer token, and sets `context.locals.auth` to the verified token.
 * Refused requests get the JSON answer of `latticegate/auth` (401, 400, 403
 * or 503) before anything reads their body. With a `claims` schema, read the
 * typed token with `auth.from(context)` (or `auth.from(Astro)` in a page).
 */
export function requireAuth<S extends ClaimsSchema | undefined = undefined>(
  options: AuthenticatorOptions<S>,
): AstroAuthMiddleware<ClaimsOf<S>> {
  const authenticator = createAuthenticator(options);
  // The requests (their locals, the one object Astro keeps for a request) this middleware let through.
  const verified = new WeakMap<object, AuthResult<ClaimsOf<S>>>();
  const onRequest = async <X extends AstroContextLike>(
    context: X,
    next: () => Promise<Response>,
  ): Promise<Response> => {
    const { request, locals } = context ?? {};
    if (typeof request !== "object" || request === null || typeof locals !== "object" || locals === null) {
      configurationError(
        "requireAuth from latticegate/astro returns an onRequest middleware: export it as onRequest from " +
          "src/middleware.ts, or give it to sequence() from astro:middleware",
      );
    }
    const slot = locals as { auth?: unknown };
    // A value planted by an earlier middleware never survives: removed now, set only on success.
    delete slot.auth;
    let auth: AuthResult<ClaimsOf<S>>;
    try {
      auth = await authenticator.authenticate(request);
    } catch (error) {
      const { status, headers, body } = authenticator.failure(error);
      return jsonResponse(status, headers, body);
    }
    slot.auth = auth;
    verified.set(locals, auth);
    return next();
  };
  const from = (context: object): AuthResult<ClaimsOf<S>> => {
    const locals = (context as { locals?: unknown }).locals;
    return (
      (typeof locals === "object" && locals !== null ? verified.get(locals) : undefined) ??
      verified.get(context) ??
      configurationError(
        "auth.from(context) was called for a request this middleware did not authenticate: export it as onRequest " +
          "from src/middleware.ts (or put it in sequence()) for the route, and pass the route's context, Astro or locals",
      )
    );
  };
  // `await onRequest.ready()` at start-up fails there on a configuration that refuses every request.
  return Object.assign(onRequest, { ready: authenticator.ready, from });
}
