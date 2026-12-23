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
 * Astro's `sequence(requireAuth(options), other)` from `astro:middleware`.
 * To protect part of the site, use `under`:
 *
 * ```ts
 * const auth = requireAuth(options);
 * export const onRequest = auth.under("/api"); // /api and everything below it
 * ```
 *
 * `under` takes one or more path prefixes and returns an `onRequest`
 * middleware that asks for a token where the request is at or below one of
 * them, and lets every other request through without a check. Such a
 * request has no `context.locals.auth`, unless a middleware of this module
 * has verified its token already: another one in the same `sequence()`, or
 * this one before a rewrite took the request out of the prefix. **Do not
 * compare `context.url.pathname`
 * yourself**: what a request path looks like to middleware and which route
 * it reaches are two things, and a base path (`base`) or a rewrite makes
 * them differ; with a base path, that comparison protects nothing. `under`
 * decides by the route Astro matched (`context.routePattern`, with the
 * request's parameters filled in) and by the request path at every level
 * of percent-decoding, and asks for a token when either is at or below a
 * prefix; what it cannot read, it protects. A prefix covers whole segments
 * and letter case is not told apart: `"/api"` covers `/api`, `/api/orders`
 * and `/API/orders`, not `/apis`. A prefix names a route, so it is
 * written without the site's `base`: `"/api"` and `"/_actions/admin"`,
 * not `"/app/api"` (a prefix with the base in it does not cover an
 * action). A rest parameter in front does not move a route out:
 * `[...locale]/api/orders` is under `"/api"` in every locale.
 * A rewrite from a page or an endpoint (`Astro.rewrite`,
 * `context.rewrite`) runs the middleware again for the route it leads to.
 *
 * What `under` does not cover:
 *
 * - Actions and server islands, which Astro serves at paths of their own.
 *   Add `"/_actions"` to ask every action call for a token (a call at
 *   `/_actions/<name>`, and a form posted to any page with
 *   `?_action=<name>`), and `"/_server-islands"` to ask every island (a
 *   browser fetches an island without a token, so an island that is asked
 *   does not render there). `"/_actions/admin"` covers the action `admin`
 *   and the actions grouped under it (`admin.drop`); a group in a group is
 *   named with dots, as Astro does, or as a path (`"/_actions/admin.users"`
 *   or `"/_actions/admin/users"`). An action that server
 *   code calls itself (`Astro.callAction`) is not a request. An island of
 *   a page under a prefix is not under it: do not render in an island what
 *   the page's token protects, or check the token in the island with
 *   `auth.from(Astro)`.
 * - A route with a required parameter in front of the prefix:
 *   `[lang]/api/orders` is `/en/api/orders`, which is not under `"/api"`.
 *   Naming values, `under("/en/api", "/de/api")`, covers those values
 *   only: `/fr/api/orders` reaches the same route. Put the fixed part in
 *   front (`api/[lang]/orders`), or use the middleware for every request.
 * - A rewrite made by a later middleware of yours with `next("/api/...")`:
 *   the middleware before it has already run. Put the check in that
 *   middleware, or in the route.
 * - A prerendered page: it is a file, which nothing protects
 *   (`export const prerender = false` on what must stay private).
 *   Middleware runs only for routes rendered on demand.
 *
 * In a route, `auth.from(context)` gives the verified token or throws, so
 * a route that reads its token that way never answers a request the
 * middleware did not check.
 *
 * Astro's route cache (`cache` in the configuration, `cache.set()` in a
 * route) answers by address, and by nothing else of a request but the
 * fields a stored answer names in `Vary`: an answer it has stored goes to
 * every later request for that address, with any token or with none
 * (unless the answer names `Authorization` there). And in Astro's own
 * order of handlers it answers before any middleware runs. So, where the
 * route cache is on, the middleware works against a stored answer for
 * each request it asks for a token, the ones it refuses included. It
 * turns the cache off for the request (`context.cache.set(false)`), makes
 * a later `cache.set(...)` for the same request do nothing, and takes the
 * two header fields the cache stores by, `CDN-Cache-Control` and
 * `Cache-Tag`, off the answer that passes through it. That covers a route
 * that asks for the cache in a rule of the configuration, with
 * `cache.set`, with those fields, or from a component that renders after
 * the middleware has returned, also through a rewrite and Astro's i18n
 * fallback, which keep one cache object for the request.
 *
 * What it does not cover, because the answer is made or stored where this
 * middleware cannot reach it:
 *
 * - A public page or endpoint that asks for the cache and rewrites to a
 *   route behind the token while its answer streams (from a component
 *   that renders late, or from the stream an endpoint answers with): the
 *   answer, with the cache's fields, has left before the middleware sees
 *   the rewrite.
 * - A `src/fetch.ts` of your own that runs `middleware()` outside
 *   `cache()`: the request has no cache yet when the middleware runs.
 *   Every request is asked for a token, but an answer a route asks to be
 *   cached goes to every later request with a valid token, whoever it was
 *   made for. Keep `cache()` outside `middleware()`, as Astro has it. In
 *   a pipeline of your own, an error page that sends the fields itself is
 *   stored as well.
 * - A middleware in front of this one (earlier in `sequence()`) that adds
 *   the fields afterwards. That is also the way to cache on purpose, with
 *   a cache that tells tokens apart.
 * - A cache provider of your own that stores by anything but those two
 *   fields (another field, or every answer), and a cache outside Astro (a
 *   CDN that a route addresses with `s-maxage` or a field of its own),
 *   which are yours to keep away from these routes.
 *
 * The rule that needs none of this: do not ask for the cache on a route
 * behind a token.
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
import { type PathScope, pathScope } from "./paths.js";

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
  /** The request URL as Astro gives it. Read by `under(...)`. */
  readonly url?: { readonly pathname: string; readonly searchParams?: { getAll(name: string): string[] } };
  /** The pattern of the route Astro matched, such as `/api/[id]`. Read by `under(...)`. */
  readonly routePattern?: string;
  /** The parameters of the matched route. Read by `under(...)`. */
  readonly params?: object;
  /** Astro's route cache for this request, turned off for a request that is asked for a token. */
  readonly cache?: { readonly enabled?: boolean; set?(input: false): void } | undefined;
}

/** An `onRequest` middleware of this module, with `ready()` and `from(context)`: what `under(...)` returns. */
export type AstroAuthHook<C> = (<X extends AstroContextLike>(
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

/** What {@link requireAuth} returns: the `onRequest` middleware, with `ready()`, `from(context)` and `under(...paths)`. */
export type AstroAuthMiddleware<C> = AstroAuthHook<C> & {
  /**
   * The middleware for part of the site: it asks for a token where the
   * request is at or below one of `paths` (`"/api"` covers `/api` and
   * everything below it), and lets every other request through unchecked.
   * It decides by the route Astro matched and by the decoded request path,
   * never by `context.url.pathname` alone; the module says what it does
   * not cover (actions and server islands have paths of their own). Throws
   * `ERR_CONFIGURATION` for a prefix that is not a plain path.
   */
  under(...paths: string[]): AstroAuthHook<C>;
};

/**
 * The verified token a middleware of this module put in
 * `context.locals.auth`, by `context.locals`. A later middleware that does
 * not cover the request leaves that value where it is, and removes any
 * other: two of them in one `sequence()`, each for its own prefixes, do
 * not erase each other's token.
 */
const placed = new WeakMap<object, unknown>();

/**
 * The requests (their `context.locals`) that a middleware of this module
 * has asked for a token, let through or refused. A request keeps its
 * `locals` through a rewrite and through Astro's i18n fallback, so a later
 * run of a middleware that does not cover the new route still knows that
 * the answer belongs to a request with a token, and keeps it out of the
 * route cache.
 */
const asked = new WeakSet<object>();

/** The response header fields Astro's route cache reads to decide whether to store an answer, and under which tags. */
const CACHE_FIELDS = ["CDN-Cache-Control", "Cache-Tag"] as const;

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
  const middleware =
    (scope: PathScope | undefined) =>
    async <X extends AstroContextLike>(context: X, next: () => Promise<Response>): Promise<Response> => {
      const { request, locals } = context ?? {};
      if (typeof request !== "object" || request === null || typeof locals !== "object" || locals === null) {
        configurationError(
          "requireAuth from latticegate/astro returns an onRequest middleware: export it as onRequest from " +
            "src/middleware.ts, or give it to sequence() from astro:middleware",
        );
      }
      const slot = locals as { auth?: unknown };
      if (scope !== undefined && !covered(scope, context)) {
        // Not this middleware's request. What an earlier one of this module verified stays; a planted value goes.
        if (placed.get(locals) !== slot.auth) delete slot.auth;
        // Asked already (a rewrite out of the prefix, the i18n fallback), or asked inside next() (a rewrite into it).
        if (asked.has(locals)) uncached(context);
        const response = await next();
        return asked.has(locals) ? unstored(context, response) : response;
      }
      asked.add(locals);
      // Before anything else runs: from here on, nothing this request does is stored.
      uncached(context);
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
      placed.set(locals, auth);
      verified.set(locals, auth);
      let response: Response;
      try {
        response = await next();
      } catch (error) {
        // An error page is an answer too, and what rendered before the error may have asked to be cached.
        uncached(context);
        throw error;
      }
      return unstored(context, response);
    };
  const from = (context: object): AuthResult<ClaimsOf<S>> => {
    const locals = (context as { locals?: unknown }).locals;
    return (
      (typeof locals === "object" && locals !== null ? verified.get(locals) : undefined) ??
      verified.get(context) ??
      configurationError(
        "auth.from(context) was called for a request this middleware did not authenticate: export it as onRequest " +
          "from src/middleware.ts (or put it in sequence()) for the route, and pass the route's context, Astro or locals. " +
          "With under(...), the route must be at or below one of its paths",
      )
    );
  };
  // `await onRequest.ready()` at start-up fails there on a configuration that refuses every request.
  const extras = { ready: authenticator.ready, from };
  const under = (...paths: string[]): AstroAuthHook<ClaimsOf<S>> =>
    Object.assign(middleware(pathScope(paths, "requireAuth(options).under")), extras);
  return Object.assign(middleware(undefined), extras, { under });
}

/**
 * Whether `under(...)` asks this request for a token: the route Astro
 * matched, the request path, or the address of an action the request
 * names is at or below a prefix. A request whose URL cannot be read is
 * asked.
 */
function covered(scope: PathScope, context: AstroContextLike): boolean {
  const pattern = context.routePattern;
  if (typeof pattern === "string" && scope.route(pattern, context.params)) return true;
  let sent: URL;
  try {
    sent = new URL(context.request.url);
  } catch {
    return true;
  }
  // The path as Astro routed it, and as it was sent.
  const pathname: unknown = context.url?.pathname;
  if (typeof pathname === "string" && scope.path(pathname)) return true;
  if (scope.path(sent.pathname)) return true;
  // Only a prefix at or below the actions' address can cover an action: without one, the names are not read.
  if (!scope.prefixes.some((prefix) => ACTION_PREFIX.test(prefix))) return false;
  for (const name of actionNames(context, sent)) if (coversAction(scope, name)) return true;
  return false;
}

/** A prefix at or below the address of Astro's actions, with its first dot read as a slash, as {@link coversAction} reads it. */
const ACTION_PREFIX = /^\/_actions(?:[/.]|$)/i;

/**
 * Whether a prefix covers an action. Astro names an action in groups with
 * dots (`admin.users.purge`: `getAction` in its `actions/load.js` splits
 * the name as sent at each dot, then decodes each part), and a prefix
 * names a group as Astro does (`/_actions/admin.users`) or as a path
 * (`/_actions/admin/users`). So a dot counts as a slash, in the name and
 * in the prefixes, at every level of percent-decoding: one comparison for
 * a name, whatever its length and the number of its dots. (An action
 * whose own name has a dot, `"v1.2"`, is read as the action `2` of a
 * group `v1`, and so is under `/_actions/v1` too.)
 */
function coversAction(scope: PathScope, name: string): boolean {
  return scope.path(`/_actions/${name}`, true);
}

/**
 * The actions a request names, each of which Astro runs as if it had been
 * called at `/_actions/<name>`, so that a prefix for that address covers
 * every way to call the action:
 *
 * - a call at the actions' own address. Astro takes the name from the path
 *   as it was sent, after its last `/_actions/` (`getCallerInfo` in its
 *   `actions/runtime/server.js`): `/_actions/x/_actions/wipe` runs `wipe`;
 * - a form posted to any page with `?_action=<name>`, which runs the
 *   action before the page renders.
 *
 * The method is not looked at (Astro acts on a POST only), and every
 * `_action` value counts, not only the first, which is the one Astro
 * reads. Each name is there once: the two URLs of a request mostly say
 * the same.
 */
function actionNames(context: AstroContextLike, sent: URL): Set<string> {
  const names = new Set<string>();
  const marker = sent.pathname.lastIndexOf("/_actions/");
  if (marker !== -1) names.add(sent.pathname.slice(marker + "/_actions/".length));
  for (const name of sent.searchParams.getAll("_action")) names.add(name);
  try {
    for (const name of context.url?.searchParams?.getAll("_action") ?? []) names.add(name);
  } catch {
    // The request's own URL has been read: nothing more to learn here.
  }
  return names;
}

/**
 * Turns Astro's route cache off for this request, for good. The cache
 * answers before any middleware runs, and does not look at a token: a
 * stored answer would go to later requests for that address whatever
 * their token, and a stored refusal to clients with a valid one.
 *
 * `set(false)` alone is a state that any later `set(...)` undoes, and a
 * page can call it after this middleware has returned: `next()` resolves
 * when the answer starts, while components still render. So `set` on this
 * request's cache object is replaced by a function that does nothing.
 * Astro keeps one cache object for a request, also through a rewrite.
 *
 * `enabled` is false without a cache provider and in development; nothing
 * is done there (Astro warns about a `set` without a provider). Returns
 * whether the route cache is on.
 */
function uncached(context: AstroContextLike): boolean {
  const cache = context.cache;
  if (typeof cache !== "object" || cache === null || cache.enabled !== true || typeof cache.set !== "function") {
    return false;
  }
  cache.set(false);
  try {
    Object.defineProperty(cache, "set", { value: ignored, writable: true, configurable: true });
  } catch {
    // An object that cannot be changed: the state above and the header fields taken off the answer remain.
  }
  return true;
}

/** What `cache.set` becomes for a request that was asked for a token. */
function ignored(): void {}

/**
 * The answer to a request that was asked for a token, as it may leave:
 * with the route cache off (again, in case the object could not be
 * changed), and, where the route cache is on, without the header fields it
 * stores by. A route can send those itself, or pass on an answer that
 * carries them. An answer whose header fields cannot be changed (one from
 * `fetch()`) is answered as a copy, with what Astro attached to it.
 */
function unstored(context: AstroContextLike, response: Response): Response {
  if (!uncached(context)) return response;
  const fields = (response as { headers?: Headers } | undefined)?.headers;
  const stored = (headers: Headers): boolean => CACHE_FIELDS.some((name) => headers.has(name));
  if (typeof fields?.has !== "function" || !stored(fields)) return response;
  try {
    for (const name of CACHE_FIELDS) fields.delete(name);
    if (!stored(fields)) return response;
  } catch {
    // Header fields that cannot be changed: the answer leaves as the copy below.
  }
  const headers = new Headers(fields);
  for (const name of CACHE_FIELDS) headers.delete(name);
  const copy = new Response(response.body, { status: response.status, statusText: response.statusText, headers });
  // What Astro attached to the answer (its cookies) is kept under registered symbols (`Symbol.for`).
  // A runtime's own symbols stay behind: Node.js 22 keeps an answer's header fields under one, and
  // would bring back the fields that were just taken off.
  for (const key of Object.getOwnPropertySymbols(response)) {
    if (Symbol.keyFor(key) === undefined) continue;
    Object.defineProperty(copy, key, Object.getOwnPropertyDescriptor(response, key) ?? {});
  }
  return copy;
}
