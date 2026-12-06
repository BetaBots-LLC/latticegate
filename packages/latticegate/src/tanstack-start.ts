/**
 * TanStack Start: post-quantum bearer tokens as request middleware, for
 * server routes and server functions.
 *
 * ```ts
 * import { createMiddleware } from "@tanstack/react-start";
 * import { requireAuth } from "latticegate/tanstack-start";
 *
 * export const auth = createMiddleware().server(requireAuth({ issuer, audience: "orders-api", jwksUri }));
 *
 * // A server route:      server: { middleware: [auth], handlers: { GET: ({ context }) => … context.auth … } }
 * // A server function:   createServerFn().middleware([auth]).handler(({ context }) => … context.auth …)
 * ```
 *
 * `requireAuth` returns the function you give to
 * `createMiddleware().server(...)`; the verified token arrives in the
 * middleware context as `context.auth` (typed). Refused requests get the
 * JSON answer of `latticegate/auth` (401, 400, 403 or 503) as a `Response`.
 *
 * Imports only types from `@tanstack/react-start`. Leaving
 * `createMiddleware` in your own file lets the Start compiler keep this
 * code out of client bundles.
 *
 * @module
 */

import type { RequestServerOptions, RequestServerResult } from "@tanstack/react-start";
import {
  type Authenticator,
  type AuthenticatorOptions,
  type AuthResult,
  type ClaimsOf,
  type ClaimsSchema,
  createAuthenticator,
} from "./auth.js";
import { jsonResponse } from "./http.js";
import type { JwtClaims } from "./jwt.js";

export type { AuthenticatorOptions, AuthResult } from "./auth.js";

/**
 * The middleware context {@link requireAuth} adds: `context.auth`. `C` is
 * the claims type: the output of the `claims` schema, or `JwtClaims`.
 */
export interface AuthContext<C = JwtClaims> {
  /** The verified token. */
  readonly auth: AuthResult<C>;
}

/**
 * The server function of a request middleware: lets a request through only
 * with a valid bearer token, and passes the verified token on as
 * `context.auth` (with a `claims` schema, its claims have the schema's
 * output type).
 */
export function requireAuth<S extends ClaimsSchema | undefined = undefined>(
  options: AuthenticatorOptions<S>,
): (<TRegister, TMiddlewares>(
  input: RequestServerOptions<TRegister, TMiddlewares>,
) => Promise<Response | RequestServerResult<TRegister, TMiddlewares, AuthContext<ClaimsOf<S>>>>) &
  Pick<Authenticator, "ready"> {
  const authenticator = createAuthenticator(options);
  const server = async <TRegister, TMiddlewares>({
    request,
    next,
  }: RequestServerOptions<TRegister, TMiddlewares>): Promise<
    Response | RequestServerResult<TRegister, TMiddlewares, AuthContext<ClaimsOf<S>>>
  > => {
    let auth: AuthResult<ClaimsOf<S>>;
    try {
      auth = await authenticator.authenticate(request);
    } catch (error) {
      const { status, headers, body } = authenticator.failure(error);
      return jsonResponse(status, headers, body);
    }
    const context: AuthContext<ClaimsOf<S>> = { auth };
    return next({ context });
  };
  // `await requireAuth(options).ready()` at start-up fails there on a configuration that refuses every request.
  return Object.assign(server, { ready: authenticator.ready });
}

/** What {@link runRequestMiddleware} takes: a request middleware made with `createMiddleware()`. */
export interface RequestMiddlewareLike {
  readonly options: { readonly server?: unknown; readonly middleware?: readonly unknown[] };
}

/**
 * The context a request middleware hands on, from its type (TanStack
 * Start's `~types.allServerContext`): `{ auth }` after `requireAuth`, plus
 * what the middleware it depends on add. For a middleware whose type does
 * not say, an `auth` that may be missing.
 */
export type MiddlewareContext<M> = M extends { readonly "~types": { readonly allServerContext: infer C } }
  ? C extends object
    ? C
    : Partial<AuthContext>
  : Partial<AuthContext>;

/** What the handler of {@link runRequestMiddleware} receives: the request and the middleware context. */
export interface HandlerInput<C = Partial<AuthContext>> {
  readonly request: Request;
  readonly context: C & { readonly [key: string]: unknown };
}

/**
 * Runs a request middleware made with `createMiddleware()` (and the
 * middleware it depends on, first) against a `Request`, the way TanStack
 * Start runs it for a server route, and returns the `Response`: the
 * middleware's own (a refusal), or `handler`'s with the context the
 * middleware passed on. For tests of protected routes outside a running
 * Start app:
 *
 * ```ts
 * const response = await runRequestMiddleware(auth, new Request("https://api.example/orders"), ({ context }) =>
 *   Response.json({ user: context.auth.claims.sub }),
 * );
 * ```
 *
 * The handler's `context` has the middleware's context type: after
 * `requireAuth`, `context.auth` is present (the handler only runs when the
 * request was let through). `createTestIssuer` from `latticegate/testing`
 * makes the tokens and serves their keys, without an identity provider.
 *
 * It covers what the middleware does; Start's own routing, its CSRF
 * middleware and its global middleware are not run.
 */
export async function runRequestMiddleware<M extends RequestMiddlewareLike>(
  middleware: M,
  request: Request,
  handler: (input: HandlerInput<MiddlewareContext<M>>) => Response | Promise<Response>,
): Promise<Response> {
  const chain: RequestMiddlewareLike[] = [];
  const add = (item: unknown) => {
    const m = item as RequestMiddlewareLike;
    if (typeof m !== "object" || m === null || typeof m.options !== "object" || chain.includes(m)) return;
    for (const dependency of m.options.middleware ?? []) add(dependency);
    chain.push(m);
  };
  add(middleware);
  const pathname = new URL(request.url).pathname;
  type Context = HandlerInput<MiddlewareContext<M>>["context"];
  const run = async (index: number, context: Record<string, unknown>): Promise<Response> => {
    const current = chain[index];
    // The context the chain built: what the middleware types say it is.
    if (current === undefined) return handler({ request, context: context as Context });
    const server = current.options.server;
    if (typeof server !== "function") return run(index + 1, context);
    const result: unknown = await server({
      request,
      pathname,
      context,
      handlerType: "router",
      next: async (options?: { context?: Record<string, unknown> }) => {
        const merged = { ...context, ...(options?.context ?? {}) };
        return { request, pathname, context: merged, response: await run(index + 1, merged) };
      },
    });
    if (result instanceof Response) return result;
    return (result as { response: Response }).response;
  };
  return run(0, {});
}
