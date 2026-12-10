/**
 * SvelteKit: post-quantum bearer tokens as a `handle` hook.
 *
 * ```ts
 * // src/hooks.server.ts
 * import { requireAuth } from "latticegate/sveltekit";
 *
 * export const handle = requireAuth({ issuer, audience: "orders-api", jwksUri });
 * // In a +server.ts handler: ({ locals }) => json({ user: locals.auth.claims.sub })
 * ```
 *
 * `requireAuth` returns a `handle` function. It lets a request through to
 * `resolve(event)` only with a valid bearer token, and puts the verified
 * token in `event.locals.auth` (typed: this module adds `auth` to
 * `App.Locals`). A refused request is answered by the hook itself with the
 * JSON answer of `latticegate/auth` (401, 400, 403 or 503): no route, `load`
 * function or form action runs, and SvelteKit never reads its body. With
 * other hooks, compose it with SvelteKit's `sequence(requireAuth(options),
 * other)`; to protect part of the app, call it only for those paths:
 *
 * ```ts
 * const auth = requireAuth(options);
 * export const handle: Handle = (input) =>
 *   input.event.url.pathname.startsWith("/api/") ? auth(input) : input.resolve(input.event);
 * ```
 *
 * SvelteKit answers one kind of request before any hook: in production, its
 * CSRF check refuses (403, "Cross-site POST form submissions are
 * forbidden") a `POST`, `PUT`, `PATCH` or `DELETE` without a `Content-Type`
 * (or with a form type) whose `Origin` is not the app's, token or no token.
 * A request of that kind gets SvelteKit's 403, not this hook's 401 (without
 * a token) or the route's answer (with a valid one); an API client that
 * sends a `Content-Type` such as `application/json` reaches the hook.
 *
 * Options and answers are those of `createAuthenticator` (`latticegate/auth`).
 * Imports nothing from `@sveltejs/kit`: the types below describe the parts
 * of its request event the hook uses. It reads the Node.js request that
 * adapter-node passes as `event.platform.req`, which keeps two
 * Authorization fields apart, and otherwise `event.request`, a Fetch
 * `Request` (on other platforms one that joins two fields with ", ", so a
 * second credential is still noticed). With a `claims` schema,
 * `auth.from(event)` gives the verified token with the schema's claims type.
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
import { jsonResponse, type RequestLike } from "./http.js";

export type { AuthenticatorOptions, AuthResult } from "./auth.js";

declare global {
  namespace App {
    interface Locals {
      /** The verified token, set by `requireAuth` from `latticegate/sveltekit` for the requests it lets through. */
      auth?: AuthResult;
    }
  }
}

/** The parts of SvelteKit's `RequestEvent` the hook reads and writes. */
export interface SvelteKitEventLike {
  readonly request: Request;
  readonly locals: object;
  /** adapter-node sets `platform.req`, the Node.js request, which keeps two Authorization fields apart. */
  readonly platform?: unknown;
}

/** What SvelteKit passes to a `handle` hook. */
export interface SvelteKitHandleInput<E extends SvelteKitEventLike> {
  readonly event: E;
  readonly resolve: (event: E) => Response | Promise<Response>;
}

/** What {@link requireAuth} returns: the `handle` hook, with `ready()` and `from(event)`. */
export type SvelteKitAuthHandle<C> = (<E extends SvelteKitEventLike>(
  input: SvelteKitHandleInput<E>,
) => Promise<Response>) &
  Pick<Authenticator, "ready"> & {
    /**
     * The verified token of a request this hook let through (its `event`,
     * or `event.locals`), typed with the `claims` schema's output. Throws
     * `ERR_CONFIGURATION` for a request it did not authenticate (the route
     * is not behind it), so a route cannot read claims that nobody verified.
     */
    from(event: { readonly locals: object } | object): AuthResult<C>;
  };

/**
 * A `handle` hook that lets a request through only with a valid bearer
 * token, and sets `event.locals.auth` to the verified token. Refused
 * requests get the JSON answer of `latticegate/auth` (401, 400, 403 or 503)
 * before anything reads their body. With a `claims` schema, read the typed
 * token with `auth.from(event)`.
 */
export function requireAuth<S extends ClaimsSchema | undefined = undefined>(
  options: AuthenticatorOptions<S>,
): SvelteKitAuthHandle<ClaimsOf<S>> {
  const authenticator = createAuthenticator(options);
  // The requests (their event.locals, the one object SvelteKit keeps for a request) this hook let through.
  const verified = new WeakMap<object, AuthResult<ClaimsOf<S>>>();
  const handle = async <E extends SvelteKitEventLike>({
    event,
    resolve,
  }: SvelteKitHandleInput<E>): Promise<Response> => {
    const { request, locals } = event;
    if (typeof request !== "object" || request === null || typeof locals !== "object" || locals === null) {
      configurationError(
        "requireAuth from latticegate/sveltekit returns a handle hook: export it as handle from src/hooks.server.ts, " +
          "or give it to sequence() from @sveltejs/kit/hooks",
      );
    }
    const slot = locals as { auth?: unknown };
    // A value planted by an earlier hook never survives: removed now, set only on success.
    delete slot.auth;
    let auth: AuthResult<ClaimsOf<S>>;
    try {
      auth = await authenticator.authenticate(nodeRequest(event.platform) ?? request);
    } catch (error) {
      const { status, headers, body } = authenticator.failure(error);
      return jsonResponse(status, headers, body);
    }
    slot.auth = auth;
    verified.set(locals, auth);
    return resolve(event);
  };
  const from = (event: object): AuthResult<ClaimsOf<S>> => {
    const locals = (event as { locals?: unknown }).locals;
    return (
      (typeof locals === "object" && locals !== null ? verified.get(locals) : undefined) ??
      verified.get(event) ??
      configurationError(
        "auth.from(event) was called for a request this hook did not authenticate: export the hook as handle from " +
          "src/hooks.server.ts (or put it in sequence()) for the route, and pass the route's event or event.locals",
      )
    );
  };
  // `await handle.ready()` at start-up fails there on a configuration that refuses every request.
  return Object.assign(handle, { ready: authenticator.ready, from });
}

/**
 * The Node.js request adapter-node passes as `platform.req`, if there is
 * one. `event.request` is built from its `headers`, where Node.js keeps
 * only the first of two Authorization fields; its `headersDistinct` keeps
 * both, so that a second credential is refused.
 */
function nodeRequest(platform: unknown): RequestLike | undefined {
  const req = typeof platform === "object" && platform !== null ? (platform as { req?: unknown }).req : undefined;
  if (typeof req !== "object" || req === null) return undefined;
  const { headers, headersDistinct } = req as { headers?: unknown; headersDistinct?: unknown };
  return typeof headers === "object" &&
    headers !== null &&
    typeof headersDistinct === "object" &&
    headersDistinct !== null
    ? (req as RequestLike)
    : undefined;
}
