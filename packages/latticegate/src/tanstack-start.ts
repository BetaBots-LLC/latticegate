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
import { type Authenticator, type AuthenticatorOptions, type AuthResult, createAuthenticator } from "./auth.js";
import { jsonResponse } from "./http.js";

export type { AuthenticatorOptions, AuthResult } from "./auth.js";

/** The middleware context {@link requireAuth} adds: `context.auth`. */
export interface AuthContext {
  /** The verified token. */
  readonly auth: AuthResult;
}

/**
 * The server function of a request middleware: lets a request through only
 * with a valid bearer token, and passes the verified token on as
 * `context.auth`.
 */
export function requireAuth(
  options: AuthenticatorOptions,
): (<TRegister, TMiddlewares>(
  input: RequestServerOptions<TRegister, TMiddlewares>,
) => Promise<Response | RequestServerResult<TRegister, TMiddlewares, AuthContext>>) &
  Pick<Authenticator, "ready"> {
  const authenticator = createAuthenticator(options);
  const server = async <TRegister, TMiddlewares>({
    request,
    next,
  }: RequestServerOptions<TRegister, TMiddlewares>): Promise<
    Response | RequestServerResult<TRegister, TMiddlewares, AuthContext>
  > => {
    let auth: AuthResult;
    try {
      auth = await authenticator.authenticate(request);
    } catch (error) {
      const { status, headers, body } = authenticator.failure(error);
      return jsonResponse(status, headers, body);
    }
    const context: AuthContext = { auth };
    return next({ context });
  };
  // `await requireAuth(options).ready()` at start-up fails there on a configuration that refuses every request.
  return Object.assign(server, { ready: authenticator.ready });
}

/** What {@link runRequestMiddleware} takes: a request middleware made with `createMiddleware()`. */
export interface RequestMiddlewareLike {
  readonly options: { readonly server?: unknown; readonly middleware?: readonly unknown[] };
}

/** What the handler of {@link runRequestMiddleware} receives: the request and the middleware context. */
export interface HandlerInput {
  readonly request: Request;
  readonly context: Partial<AuthContext> & { readonly [key: string]: unknown };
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
 *   Response.json({ user: context.auth?.claims.sub }),
 * );
 * ```
 *
 * It covers what the middleware does; Start's own routing, its CSRF
 * middleware and its global middleware are not run.
 */
export async function runRequestMiddleware(
  middleware: RequestMiddlewareLike,
  request: Request,
  handler: (input: HandlerInput) => Response | Promise<Response>,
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
  const run = async (index: number, context: HandlerInput["context"]): Promise<Response> => {
    const current = chain[index];
    if (current === undefined) return handler({ request, context });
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
