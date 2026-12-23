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
 * other)`. To protect part of the app, use `under`:
 *
 * ```ts
 * const auth = requireAuth(options);
 * export const handle = auth.under("/api"); // /api and everything below it
 * ```
 *
 * `under` takes one or more path prefixes and returns a `handle` hook that
 * asks for a token where the request is at or below one of them, and lets
 * every other request through without a check (and without
 * `event.locals.auth`, unless an earlier hook of this module verified the
 * request). **Do not compare `event.url.pathname` yourself.** SvelteKit
 * decodes a path before it matches a route: `/%61pi/orders` reaches the
 * route `/api/orders`, and its `event.url.pathname` does not start with
 * `/api/`. A base path (`paths.base`) and a `reroute` hook change the path
 * too. `under` decides by the route SvelteKit matched (`event.route.id`
 * without its `(groups)`, with the request's parameters filled in) and by
 * the request path at every level of percent-decoding, and asks for a
 * token when either is at or below a prefix; what it cannot read, it
 * protects. A prefix covers whole segments and letter case is not told
 * apart: `"/api"` covers `/api`, `/api/orders` and `/API/orders`, not
 * `/apis`. An optional or a rest parameter in front does not move a route
 * out: `[[lang]]/api/orders` is under `"/api"` in every language.
 *
 * Two kinds of request have no path to go by, and `under` asks both for a
 * token, whatever the prefixes: a remote function call that a client
 * makes, and a path encoded so deeply that it still changes after eight
 * rounds of percent-decoding. A client calls a remote function at an
 * address of its own (SvelteKit takes `event.url` and `event.route` for it
 * from a header the client sends), or through a form posted to any page
 * with `?/remote=` in its address; both are asked. To leave the calls at
 * their own address public, let them past the hook yourself:
 * `(input) => input.event.isRemoteRequest ? input.resolve(input.event) : handle(input)`.
 * Do not let a request past for `?/remote=` in its address: any page can
 * be requested with it. A remote function that server code calls itself
 * (in a `load` function, or while a page renders) is not a request: it
 * runs for whoever may load that page.
 *
 * What `under` does not cover:
 *
 * - A route with a required parameter in front of the prefix:
 *   `[lang]/api/orders` is `/en/api/orders`, which is not under `"/api"`.
 *   Naming values, `under("/en/api", "/de/api")`, covers those values
 *   only: `/fr/api/orders` reaches the same route, unless the parameter
 *   has a matcher that accepts nothing else. Put the fixed part in front
 *   (`api/[lang]/orders`), or use the hook for every request.
 * - A parameter whose matcher returns another value than the text it
 *   matched, on a route reached through `reroute`: `under` then sees
 *   neither the path that was routed nor the text that matched.
 * - A prerendered page and a file in `static/`: they are files, which the
 *   server sends before any hook runs. (A build that prerenders a route
 *   under a prefix fails: the hook refuses the build's own request.)
 * - What a cache in front of the app answers (a CDN rule, incremental
 *   static regeneration): keep the routes under a prefix out of it.
 *
 * In a route, `auth.from(event)` gives the verified token or throws, so a
 * route that reads its token that way never answers a request the hook did
 * not check.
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
 * second credential is still noticed). A request the server makes to itself
 * (`event.fetch("/api/orders")` in a `load` function, `event.isSubRequest`)
 * is judged by its own `Authorization` field: the one its caller set, or
 * the one SvelteKit copies from the request that came in. With a `claims`
 * schema, `auth.from(event)` gives the verified token with the schema's
 * claims type.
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
import { headerValues, jsonResponse, type RequestLike } from "./http.js";
import { type PathScope, pathScope } from "./paths.js";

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
  /** The request URL as SvelteKit gives it. Read by `under(...)`. */
  readonly url?: { readonly pathname: string; readonly searchParams?: { has(name: string): boolean } };
  /** The route SvelteKit matched (`id: null` when there is none). Read by `under(...)`. */
  readonly route?: { readonly id: string | null };
  /** The parameters of the matched route. Read by `under(...)`. */
  readonly params?: object;
  /** Whether the server makes this request to itself (`event.fetch`): `platform.req` is then another request. */
  readonly isSubRequest?: boolean;
  /** Whether this is a remote function call, which has no path of its own. Read by `under(...)`. */
  readonly isRemoteRequest?: boolean;
}

/** What SvelteKit passes to a `handle` hook. */
export interface SvelteKitHandleInput<E extends SvelteKitEventLike> {
  readonly event: E;
  readonly resolve: (event: E) => Response | Promise<Response>;
}

/** A `handle` hook of this module, with `ready()` and `from(event)`: what `under(...)` returns. */
export type SvelteKitAuthHook<C> = (<E extends SvelteKitEventLike>(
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

/** What {@link requireAuth} returns: the `handle` hook, with `ready()`, `from(event)` and `under(...paths)`. */
export type SvelteKitAuthHandle<C> = SvelteKitAuthHook<C> & {
  /**
   * The hook for part of the app: it asks for a token where the request
   * is at or below one of `paths` (`"/api"` covers `/api` and everything
   * below it) and for every remote function call a client makes, and lets
   * every other request through unchecked. It decides by the route SvelteKit matched
   * and by the decoded request path, never by `event.url.pathname` as the
   * client spelled it; the module says what it does not cover. Throws
   * `ERR_CONFIGURATION` for a prefix that is not a plain path.
   */
  under(...paths: string[]): SvelteKitAuthHook<C>;
};

/**
 * The verified token a hook of this module put in `event.locals.auth`, by
 * `event.locals`. A later hook that does not cover the request leaves that
 * value where it is, and removes any other: two hooks in one `sequence()`,
 * each for its own prefixes, do not erase each other's token.
 */
const placed = new WeakMap<object, unknown>();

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
  const hook =
    (scope: PathScope | undefined) =>
    async <E extends SvelteKitEventLike>({ event, resolve }: SvelteKitHandleInput<E>): Promise<Response> => {
      const { request, locals } = event ?? {};
      if (typeof request !== "object" || request === null || typeof locals !== "object" || locals === null) {
        configurationError(
          "requireAuth from latticegate/sveltekit returns a handle hook: export it as handle from src/hooks.server.ts, " +
            "or give it to sequence() from @sveltejs/kit/hooks",
        );
      }
      const slot = locals as { auth?: unknown };
      if (scope !== undefined && !covered(scope, event)) {
        // Not this hook's request. What an earlier hook of this module verified stays; a planted value goes.
        if (placed.get(locals) !== slot.auth) delete slot.auth;
        return resolve(event);
      }
      // A value planted by an earlier hook never survives: removed now, set only on success.
      delete slot.auth;
      let auth: AuthResult<ClaimsOf<S>>;
      try {
        auth = await authenticator.authenticate(requestToRead(event));
      } catch (error) {
        const { status, headers, body } = authenticator.failure(error);
        return jsonResponse(status, headers, body);
      }
      slot.auth = auth;
      placed.set(locals, auth);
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
          "src/hooks.server.ts (or put it in sequence()) for the route, and pass the route's event or event.locals. " +
          "With under(...), the route must be at or below one of its paths",
      )
    );
  };
  // `await handle.ready()` at start-up fails there on a configuration that refuses every request.
  const extras = { ready: authenticator.ready, from };
  const under = (...paths: string[]): SvelteKitAuthHook<ClaimsOf<S>> =>
    Object.assign(hook(pathScope(paths, "requireAuth(options).under")), extras);
  return Object.assign(hook(undefined), extras, { under });
}

/**
 * Whether `under(...)` asks this request for a token: the route SvelteKit
 * matched, or the request path, is at or below a prefix. A remote function
 * call from a client is always asked, in both its forms: SvelteKit sets `event.url` and
 * `event.route` for a call at its own address from the
 * `x-sveltekit-pathname` header, which the client writes, and runs a
 * remote `form` function for a POST to any page that names it in the query
 * (`?/remote=<id>`), before the page.
 */
function covered(scope: PathScope, event: SvelteKitEventLike): boolean {
  if (event.isRemoteRequest === true || namesRemoteFunction(event)) return true;
  const id = event.route?.id;
  if (typeof id === "string" && scope.route(id, event.params)) return true;
  let pathname: unknown = event.url?.pathname;
  if (typeof pathname !== "string") {
    try {
      pathname = new URL(event.request.url).pathname;
    } catch {
      return true;
    }
  }
  return scope.path(pathname as string);
}

/**
 * Whether the query names a remote function (`/remote`, the parameter
 * SvelteKit's `get_remote_action` reads). The method is not looked at:
 * SvelteKit acts on a POST only, and no other request has a use for the
 * parameter. While SvelteKit prerenders, it lets nothing read the query of
 * `event.url` (the getter throws, `disable_search` in its `respond.js`):
 * the query is then read from the request's own URL, which `event.url` was
 * made from, so that a public page can be prerendered. A URL that cannot be
 * read at all counts as one that names a remote function.
 */
function namesRemoteFunction(event: SvelteKitEventLike): boolean {
  try {
    if (event.url?.searchParams?.has("/remote") === true) return true;
  } catch {
    // Not readable through event.url: the request's own URL decides.
  }
  try {
    return new URL(event.request.url).searchParams.has("/remote");
  } catch {
    return true;
  }
}

/**
 * The request to authenticate. adapter-node's `platform.req` is read where
 * it is this request. For one the server makes to itself (`event.fetch`),
 * `platform.req` is still the request that came in, another request: the
 * sub-request's own `Request` is read, with the Authorization field its
 * caller set. Where it has the field SvelteKit copies from the request that
 * came in, that request is read after all, so that a second Authorization
 * field on it is refused here as everywhere else.
 */
function requestToRead(event: SvelteKitEventLike): RequestLike {
  const node = nodeRequest(event.platform);
  if (node === undefined) return event.request;
  if (event.isSubRequest !== true) return node;
  const own = event.request.headers.get("authorization");
  return own !== null && headerValues(node, "authorization")[0] === own ? node : event.request;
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
