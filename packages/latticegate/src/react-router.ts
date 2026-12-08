/**
 * React Router (framework mode): post-quantum bearer tokens for loaders and
 * actions, as a wrapper of one loader or action, or as route middleware.
 *
 * ```ts
 * // app/auth.server.ts
 * import { requireAuth } from "latticegate/react-router";
 * export const auth = requireAuth({ issuer, audience: "orders-api", jwksUri });
 *
 * // app/routes/api.orders.ts: the verified token is the second argument
 * export const loader = auth.protect(({ params }, token) => Response.json({ user: token.claims.sub }));
 * ```
 *
 * Or for every loader and action of a route and its child routes, as
 * middleware:
 *
 * ```ts
 * export const middleware = [auth.middleware];
 * export const loader = ({ context }: Route.LoaderArgs) => Response.json({ user: auth.from(context).claims.sub });
 * ```
 *
 * `auth.protect(fn)` returns a loader or action that runs `fn(args, token)`
 * only for a request with a valid bearer token, the token typed by the
 * `claims` schema. `auth.middleware` lets a request through to `next()`
 * only with a valid token, which it keeps in the router context:
 * `auth.from(context)` gives it typed (and `context.get(auth.context)`
 * holds it). A refused request is answered with the JSON answer of
 * `latticegate/auth` (401, 400, 403 or 503) before any loader or action
 * runs and before anything reads its body: the wrapper throws that
 * `Response`, which a resource route sends as it is (on a route that
 * renders a page, React Router shows its `ErrorBoundary` with the status),
 * and the middleware returns it, which ends the request.
 *
 * Options and answers are those of `createAuthenticator` (`latticegate/auth`).
 * Imports nothing from `react-router`: the types below describe the parts of
 * its loader and action arguments it uses, and `auth.context` is a router
 * context key of the shape `createContext()` makes. It reads
 * `args.request`, a Fetch `Request`; one that joins two Authorization
 * fields with ", " still has a second credential noticed.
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

/** A router context key, as React Router's `createContext()` makes one: `context.get(key)`, `context.set(key, value)`. */
export interface RouterContextKey<T> {
  readonly defaultValue?: T;
}

/** The parts of React Router's router context (`RouterContextProvider`) the middleware uses. */
export interface RouterContextLike {
  get<T>(context: RouterContextKey<T>): T;
  set<T>(context: RouterContextKey<T>, value: T): void;
}

/** The arguments of a loader, an action or a middleware, as far as the adapter reads them. */
export interface DataFunctionArgsLike {
  readonly request: Request;
  readonly params?: unknown;
  readonly context?: unknown;
}

/** What {@link requireAuth} returns: `protect`, `middleware`, `context`, `from` and `ready()`. */
export interface ReactRouterAuth<C> extends Pick<Authenticator, "ready"> {
  /**
   * Wraps a loader or an action: `fn(args, token)` runs only for a request
   * with a valid bearer token, which it receives typed with the `claims`
   * schema's output. A refused request makes the loader or action throw
   * the JSON answer of `latticegate/auth` as a `Response`; `fn` does not run.
   */
  protect<A extends DataFunctionArgsLike, R>(
    fn: (args: A, token: AuthResult<C>) => R | Promise<R>,
  ): (args: A) => Promise<R>;
  /**
   * Route middleware (`export const middleware = [auth.middleware]`): lets
   * a request through to `next()` only with a valid bearer token, which it
   * sets in the router context (`auth.from(context)`). A refused request is
   * answered with the JSON answer of `latticegate/auth`, returned as a
   * `Response`: no loader or action of the route or its children runs.
   */
  readonly middleware: <A extends DataFunctionArgsLike>(args: A, next: () => Promise<Response>) => Promise<Response>;
  /** The router context key under which the middleware keeps the verified token (`undefined` after a refusal). */
  readonly context: RouterContextKey<AuthResult<C> | undefined>;
  /**
   * The verified token of a request the middleware let through, from the
   * router context (`auth.from(context)`, or the loader's arguments), typed
   * with the `claims` schema's output. Throws `ERR_CONFIGURATION` for a
   * request it did not authenticate (the route is not behind it), so a
   * route cannot read claims that nobody verified.
   */
  from(context: unknown): AuthResult<C>;
}

/**
 * Creates the wrapper and the middleware for loaders and actions that
 * answer only requests with a valid bearer token. Refused requests get the
 * JSON answer of `latticegate/auth` (401, 400, 403 or 503).
 */
export function requireAuth<S extends ClaimsSchema | undefined = undefined>(
  options: AuthenticatorOptions<S>,
): ReactRouterAuth<ClaimsOf<S>> {
  type Result = AuthResult<ClaimsOf<S>>;
  const authenticator = createAuthenticator(options);
  // The shape createContext() returns: a key object, no default (get() before set() throws).
  const key: RouterContextKey<Result | undefined> = Object.freeze({});
  // The tokens this adapter verified: from() answers only with one of these, never with a value someone set.
  const verified = new WeakSet<object>();
  const requestOf = (args: DataFunctionArgsLike, what: string): Request => {
    const request = typeof args === "object" && args !== null ? args.request : undefined;
    if (typeof request !== "object" || request === null) {
      configurationError(
        `${what} was called without React Router's arguments ({ request, params, context }): export auth.protect(fn) ` +
          "as a route's loader or action, or put auth.middleware in its middleware array",
      );
    }
    return request;
  };
  /** The verified token, or the answer of a refusal. */
  const check = async (request: Request): Promise<Result | Response> => {
    try {
      const auth = await authenticator.authenticate(request);
      verified.add(auth);
      return auth;
    } catch (error) {
      const { status, headers, body } = authenticator.failure(error);
      return jsonResponse(status, headers, body);
    }
  };
  const protect =
    <A extends DataFunctionArgsLike, R>(fn: (args: A, token: Result) => R | Promise<R>) =>
    async (args: A): Promise<R> => {
      if (typeof fn !== "function") {
        configurationError(
          "auth.protect(fn) needs the loader or action to protect: auth.protect((args, token) => ...)",
        );
      }
      const result = await check(requestOf(args, "a loader or action made with auth.protect()"));
      // Thrown, a Response is React Router's way to end a loader or action with an answer.
      if (result instanceof Response) throw result;
      return fn(args, result);
    };
  const middleware = async <A extends DataFunctionArgsLike>(
    args: A,
    next: () => Promise<Response>,
  ): Promise<Response> => {
    const request = requestOf(args, "auth.middleware");
    const context = routerContext(args.context);
    // A value planted by an earlier middleware never survives: removed now, set only on success.
    context.set(key, undefined);
    const result = await check(request);
    // Returned from server middleware, a Response ends the request: no loader or action runs.
    if (result instanceof Response) return result;
    context.set(key, result);
    return next();
  };
  const from = (given: unknown): Result => {
    const context =
      typeof given === "object" && given !== null && "request" in given
        ? (given as { context?: unknown }).context
        : given;
    let value: unknown;
    try {
      value = routerContext(context).get(key);
    } catch {
      value = undefined; // never set: the middleware did not run for this request
    }
    if (typeof value === "object" && value !== null && verified.has(value)) return value as Result;
    return configurationError(
      "auth.from(context) was called for a request auth.middleware did not authenticate: put it in the route's " +
        "middleware array (export const middleware = [auth.middleware]) or a parent route's, and pass the loader's " +
        "context; with auth.protect(fn), the token is fn's second argument",
    );
  };
  return Object.freeze({ protect, middleware, context: key, from, ready: authenticator.ready });
}

/** The router context of React Router's middleware, loaders and actions, or ERR_CONFIGURATION. */
function routerContext(context: unknown): RouterContextLike {
  const provider = context as Partial<RouterContextLike> | null | undefined;
  if (typeof provider?.get !== "function" || typeof provider.set !== "function") {
    return configurationError(
      "auth.middleware and auth.from() need React Router's router context (the RouterContextProvider of React Router 8 " +
        "framework mode); without route middleware, use auth.protect(fn) on each loader and action",
    );
  }
  return provider as RouterContextLike;
}
