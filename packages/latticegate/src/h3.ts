/**
 * H3 (2 and 1), Nitro and Nuxt server routes: post-quantum bearer tokens as
 * middleware, or as a wrapper around one event handler.
 *
 * ```ts
 * import { H3 } from "h3";
 * import { requireAuth } from "latticegate/h3";
 *
 * const auth = requireAuth({ issuer, audience: "orders-api", jwksUri });
 * export const app = new H3()
 *   .use(auth) // every route after it
 *   .get("/api/orders", (event) => ({ user: auth.from(event).claims.sub }));
 * ```
 *
 * One route only, as a Nuxt or Nitro server route (`server/api/orders.get.ts`),
 * with the verified token as the handler's second argument:
 *
 * ```ts
 * export default defineEventHandler(auth.protect((event, token) => ({ user: token.claims.sub })));
 * ```
 *
 * `requireAuth` returns a middleware function: `app.use(auth)` in H3 2,
 * `app.use(defineEventHandler(auth))` in H3 1, and
 * `export default defineEventHandler(auth)` in a Nitro or Nuxt
 * `server/middleware/` file (which runs for every request, pages
 * included). It lets a request through with the verified token in
 * `event.context.auth` (`auth.from(event)` gives it typed by the `claims`
 * schema), and answers a refused one itself, returning the JSON answer of
 * `latticegate/auth` (401, 400, 403 or 503) as a `Response`, which ends the
 * request: no handler after it runs, and nothing reads the body.
 * `auth.protect(fn)` does the same for one handler: `fn(event, token)` runs
 * only for a verified request, with the token typed by the `claims` schema.
 *
 * **WebSocket routes in H3 1 (Nitro 2, Nuxt 3 and 4) are not behind any
 * middleware.** H3 1 finds the hooks of a `defineWebSocketHandler` route
 * without running the middleware before it, this one included: behind
 * `app.use(defineEventHandler(auth))` or a `server/middleware/` file,
 * `GET /ws` is refused and a WebSocket upgrade of `/ws` is not. Check the
 * token in the route's `upgrade` hook, which may refuse the upgrade with a
 * `Response`, with `createAuthenticator` (`latticegate/auth`) and the same
 * options:
 *
 * ```ts
 * const authenticator = createAuthenticator({ issuer, audience: "orders-api", jwksUri });
 *
 * export default defineWebSocketHandler({
 *   async upgrade(request) {
 *     try {
 *       request.context.auth = await authenticator.authenticate(request); // peer.context.auth in the other hooks
 *     } catch (error) {
 *       const refusal = authenticator.failure(error);
 *       return new Response(JSON.stringify(refusal.body), { status: refusal.status, headers: refusal.headers });
 *     }
 *   },
 *   message(peer, message) {},
 * });
 * ```
 *
 * In H3 2 an upgrade is a request like any other: `app.use(auth)` refuses it
 * before the route's hooks are reached. Either way the token is read from
 * the `Authorization` header, which a browser's `WebSocket` cannot send:
 * that hook is for clients that can (servers, native apps, command-line
 * tools).
 *
 * Options and answers are those of `createAuthenticator` (`latticegate/auth`).
 * Imports nothing from `h3`: the types below describe the parts of an H3
 * event it uses, in H3 2 (Nitro 3) and H3 1 (Nitro 2, Nuxt 3 and 4). It
 * reads the Node.js request in H3 1 (`event.node.req`), which keeps two
 * Authorization fields apart, and the Fetch `Request` in H3 2
 * (`event.req`), which joins them with ", ", so a second credential is
 * noticed either way.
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

/** The parts of an H3 event (H3 2 or H3 1) the middleware reads and writes. */
export interface H3EventLike {
  /** Per-request values: the verified token goes to `context.auth`. */
  readonly context: object;
  /** H3 2: the request, a Fetch `Request`. */
  readonly req?: unknown;
  /** H3 1: the Node.js request and response. */
  readonly node?: { readonly req?: unknown };
}

/**
 * What {@link requireAuth} returns: the middleware, with `protect`, `ready()` and `from(event)`. (Not
 * `handler`: H3 would take a function with a `handler` member for its object syntax.)
 */
export type H3AuthMiddleware<C> = ((event: H3EventLike) => Promise<Response | undefined>) &
  Pick<Authenticator, "ready"> & {
    /**
     * Wraps one event handler: `fn(event, token)` runs only for a request
     * with a valid token, which it receives typed with the `claims`
     * schema's output (and in `event.context.auth`). A refused request is
     * answered with the JSON answer of `latticegate/auth`, and `fn` does not run.
     */
    protect<E extends H3EventLike, R>(
      fn: (event: E, token: AuthResult<C>) => R | Promise<R>,
    ): (event: E) => Promise<R | Response>;
    /**
     * The verified token of a request the middleware let through (its
     * `event`), typed with the `claims` schema's output. Throws
     * `ERR_CONFIGURATION` for a request it did not authenticate (the route
     * is not behind it), so a route cannot read claims that nobody verified.
     */
    from(event: object): AuthResult<C>;
  };

/**
 * Middleware that lets a request through only with a valid bearer token,
 * and sets `event.context.auth` to the verified token. A refused request is
 * answered with the JSON answer of `latticegate/auth` (401, 400, 403 or
 * 503), returned as a `Response`. With a `claims` schema, read the typed
 * token with `auth.from(event)`, or use `auth.protect((event, token) => …)`.
 */
export function requireAuth<S extends ClaimsSchema | undefined = undefined>(
  options: AuthenticatorOptions<S>,
): H3AuthMiddleware<ClaimsOf<S>> {
  type Result = AuthResult<ClaimsOf<S>>;
  const authenticator = createAuthenticator(options);
  // The requests (their event) this middleware let through, and their tokens: only these answer from().
  const verified = new WeakMap<object, Result>();
  /** The verified token, or the answer of a refusal. */
  const check = async (event: H3EventLike): Promise<Result | Response> => {
    const context = typeof event === "object" && event !== null ? event.context : undefined;
    if (typeof context !== "object" || context === null) {
      configurationError(
        "requireAuth from latticegate/h3 is middleware for an H3 event: app.use(auth) in H3 2, " +
          "app.use(defineEventHandler(auth)) in H3 1, or defineEventHandler(auth.protect(fn)) for one route",
      );
    }
    const slot = context as { auth?: unknown };
    // A value planted by an earlier middleware never survives: removed now, set only on success.
    delete slot.auth;
    try {
      const auth = await authenticator.authenticate(requestOf(event));
      slot.auth = auth;
      verified.set(event, auth);
      return auth;
    } catch (error) {
      const { status, headers, body } = authenticator.failure(error);
      return jsonResponse(status, headers, body);
    }
  };
  const middleware = async (event: H3EventLike): Promise<Response | undefined> => {
    const result = await check(event);
    // undefined lets H3 go on to the next middleware or the handler; a Response ends the request.
    return result instanceof Response ? result : undefined;
  };
  const protect =
    <E extends H3EventLike, R>(fn: (event: E, token: Result) => R | Promise<R>) =>
    async (event: E): Promise<R | Response> => {
      if (typeof fn !== "function") {
        configurationError("auth.protect(fn) needs the event handler to protect: auth.protect((event, token) => ...)");
      }
      const result = await check(event);
      return result instanceof Response ? result : fn(event, result);
    };
  const from = (event: object): Result =>
    verified.get(event) ??
    configurationError(
      "auth.from(event) was called for a request this middleware did not authenticate: put the route behind it " +
        "(app.use(auth) before the route, or auth.protect(fn) around its handler) and pass the route's event",
    );
  // `await auth.ready()` at start-up fails there on a configuration that refuses every request.
  return Object.assign(middleware, { protect, ready: authenticator.ready, from });
}

/**
 * The request to authenticate: in H3 1, the Node.js request (`event.node.req`,
 * whose `headersDistinct` keeps two Authorization fields apart); in H3 2,
 * the Fetch `Request` (`event.req`, which joins them with ", ").
 */
function requestOf(event: H3EventLike): RequestLike {
  const node = event.node?.req as { headers?: unknown } | undefined;
  if (typeof node === "object" && node !== null && typeof node.headers === "object" && node.headers !== null) {
    return node as RequestLike;
  }
  if (typeof Request !== "undefined" && event.req instanceof Request) return event.req;
  return configurationError(
    "requireAuth from latticegate/h3 found no request on the event (event.req in H3 2, event.node.req in H3 1): " +
      "pass it the H3 event that H3, Nitro or Nuxt gives the handler",
  );
}
