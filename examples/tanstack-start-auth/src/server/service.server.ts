// Step 3b: a separate "orders" service. It knows nothing about sessions or
// cookies: it receives an ML-DSA access token in `Authorization: Bearer` and
// verifies it against the issuer's published JWK Set. This is the
// service-to-service path, and what a resource server in another process
// (or another company) would run.
//
// Everything security-relevant comes from latticegate:
// - latticegate/jwks fetches the JWK Set from its configured URL: one fetch
//   at a time, cached for five minutes, refetched when a token names an
//   unknown key (at most once every 30 seconds, failed fetches included),
//   a 5-second timeout, and 503 rather than stale keys when the issuer is down;
// - latticegate/tanstack-start's requireAuth is the route's request
//   middleware: the bearer header (RFC 6750), jwt.verify with the issuer,
//   audience `orders-api`, type `at+jwt` and the algorithms the policy
//   profile allows, then `context.auth` for the handler.
// Refusals say nothing about why (`401 invalid_token`); the reason goes to
// `onRejection`, the service's log.
//
// DEMO ONLY: so that the page can show that log line next to the refusal,
// every refused response carries `X-Service-Log-Id`, an ID this service
// generates for the request (never one the caller sends), and the log entry
// is filed under it. A real service logs and does neither.

import { AsyncLocalStorage } from "node:async_hooks";
import type { RequestServerOptions } from "@tanstack/react-start";
import type { LatticegateError } from "latticegate";
import type { AuthResult, RequestLike } from "latticegate/auth";
import { createRemoteJwkSet, type RemoteJwkSetOptions } from "latticegate/jwks";
import { requireAuth } from "latticegate/tanstack-start";
import type { DemoProfile } from "./config.server";

export interface OrdersServiceOptions {
  readonly issuer: string;
  readonly audience: string;
  /** The verifier accepts the ML-DSA algorithms this profile allows for verification today. Never from the token. */
  readonly profile: DemoProfile;
  /** The issuer's JWK Set URL, from configuration, never derived from a request. */
  readonly jwksUrl: string;
  /** How the JWK Set is fetched. Default: `fetch`. Tests count fetches and serve the issuer's handler. */
  readonly fetch?: RemoteJwkSetOptions["fetch"];
  /** Seconds one JWK Set fetch may take. Default 5. */
  readonly timeout?: number;
  /**
   * The service's log: every refused request, with the code that says why,
   * and the log ID this service generated for the request (undefined for a
   * JWK Set refetch that failed in the background).
   */
  readonly onRejection: (error: LatticegateError, logId: string | undefined) => void;
}

/** The response header that carries the log ID of a refused request. DEMO ONLY. */
export const LOG_ID_HEADER = "x-service-log-id";

export function createOrdersService(options: OrdersServiceOptions) {
  const keys = createRemoteJwkSet(options.jwksUrl, {
    ...(options.fetch === undefined ? {} : { fetch: options.fetch }),
    ...(options.timeout === undefined ? {} : { timeout: options.timeout }),
  });
  // The log ID of the request being authenticated, for onError (DEMO ONLY).
  const logIds = new AsyncLocalStorage<string>();
  const authenticate = requireAuth({
    issuer: options.issuer,
    audience: options.audience,
    keys,
    profile: options.profile,
    onError: (error, _request: RequestLike | undefined) => options.onRejection(error, logIds.getStore()),
  });
  /**
   * The route's middleware (src/routes/api/orders.ts):
   * `createMiddleware().server(middleware)`. It is `requireAuth`, with a log
   * ID generated here for each request and returned on a refusal.
   */
  const middleware = async <TRegister, TMiddlewares>(input: RequestServerOptions<TRegister, TMiddlewares>) => {
    const logId = crypto.randomUUID();
    const result = await logIds.run(logId, () => authenticate(input));
    if (result instanceof Response) result.headers.set(LOG_ID_HEADER, logId);
    return result;
  };

  /** The handler behind the middleware: only reached with a verified token. */
  const respond = (auth: AuthResult): Response =>
    Response.json({
      service: options.audience,
      subject: auth.claims.sub ?? null,
      verifiedWith: { algorithm: auth.algorithm, keyId: auth.keyId, postQuantum: auth.postQuantum },
      orders: [
        { id: "ord_1001", item: "Lattice-shaped paperweight", total: "12.00 EUR" },
        { id: "ord_1002", item: "Copy of FIPS 204, annotated", total: "0.00 EUR" },
      ],
    });

  return {
    keys,
    middleware,
    /** Resolves once the service's configuration is known to work (latticegate/auth `ready()`). */
    ready: authenticate.ready,
    respond,
    /**
     * One request through the whole service as TanStack Start runs the route:
     * the middleware with the request and a `next` that calls the handler
     * with the middleware's context. The in-process tests call this; over
     * HTTP, Start itself calls `authenticate` and then `respond`.
     */
    async handle(request: Request): Promise<Response> {
      const pathname = new URL(request.url).pathname;
      const result = await middleware({
        request,
        pathname,
        context: {},
        handlerType: "router",
        next: async ({ context }: { context: { auth: AuthResult } }) => ({
          request,
          pathname,
          context,
          response: respond(context.auth),
        }),
      } as unknown as Parameters<typeof middleware>[0]);
      return result instanceof Response ? result : result.response;
    },
  };
}

export type OrdersService = ReturnType<typeof createOrdersService>;
