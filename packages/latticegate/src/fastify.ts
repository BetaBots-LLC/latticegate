/**
 * Fastify (v5): post-quantum bearer tokens, as a route `preHandler` or as a
 * plugin for every route of a scope.
 *
 * ```ts
 * import Fastify from "fastify";
 * import { requireAuth } from "latticegate/fastify";
 *
 * const app = Fastify();
 * app.get("/api/orders", { preHandler: requireAuth({ issuer, audience: "orders-api", jwksUri }) }, async (request) => ({
 *   user: request.auth?.claims.sub,
 * }));
 * ```
 *
 * Or protect every route registered in a scope:
 *
 * ```ts
 * import { authPlugin } from "latticegate/fastify";
 *
 * app.register(async (api) => {
 *   await api.register(authPlugin, { issuer, audience: "orders-api", jwksUri });
 *   api.get("/api/orders", async (request) => ({ user: request.auth?.claims.sub }));
 * });
 * ```
 *
 * Options and answers are those of `createAuthenticator` (`latticegate/auth`).
 * Imports only types from `fastify`.
 *
 * @module
 */

import type { FastifyPluginAsync, preHandlerAsyncHookHandler } from "fastify";
import { type Authenticator, type AuthenticatorOptions, type AuthResult, createAuthenticator } from "./auth.js";

export type { AuthenticatorOptions, AuthResult } from "./auth.js";

declare module "fastify" {
  interface FastifyRequest {
    /** The verified token, set by `requireAuth` or `authPlugin` from `latticegate/fastify`. */
    auth?: AuthResult | null;
  }
}

/**
 * A `preHandler` hook that lets a request through only with a valid bearer
 * token and sets `request.auth`. Refused requests get the JSON answer of
 * `latticegate/auth` (401, 400, 403 or 503).
 */
export function requireAuth(options: AuthenticatorOptions): preHandlerAsyncHookHandler & Pick<Authenticator, "ready"> {
  const authenticator = createAuthenticator(options);
  const handler: preHandlerAsyncHookHandler = async (request, reply) => {
    // A value planted by an earlier hook never survives: cleared now, set only on success.
    request.auth = null;
    try {
      // request.raw is the Node.js request: its headersDistinct keeps repeated headers apart.
      request.auth = await authenticator.authenticate(request.raw);
    } catch (error) {
      const { status, headers, body } = authenticator.failure(error);
      return reply
        .code(status)
        .headers({ ...headers })
        .send(body);
    }
  };
  // `await hook.ready()` at start-up fails there on a configuration that refuses every request.
  return Object.assign(handler, { ready: authenticator.ready });
}

/** Options Fastify itself reads from `register`; they are not authenticator options. */
const REGISTER_OPTIONS = new Set(["prefix", "logLevel", "logSerializers"]);

/**
 * A plugin that adds {@link requireAuth} to every route of the scope it is
 * registered in (`await app.register(authPlugin, options)` protects every
 * route of `app`; register it inside `app.register(async (api) => …)` to
 * protect only that scope's routes). Declares `request.auth`.
 */
export const authPlugin: FastifyPluginAsync<AuthenticatorOptions> = async (fastify, options) => {
  const authOptions = Object.fromEntries(
    Object.entries(options).filter(([key]) => !REGISTER_OPTIONS.has(key)),
  ) as unknown as AuthenticatorOptions;
  const hook = requireAuth(authOptions);
  if (!fastify.hasRequestDecorator("auth")) fastify.decorateRequest("auth", null);
  fastify.addHook("preHandler", hook);
  // Registration (and app.ready()) fails on a configuration that would refuse every request.
  await hook.ready();
};
// Apply the hook to the scope that registers the plugin, not to a new child
// scope of its own (what fastify-plugin does), so that registering it
// protects the routes next to it.
(authPlugin as unknown as Record<symbol, boolean>)[Symbol.for("skip-override")] = true;
