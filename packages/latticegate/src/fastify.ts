/**
 * Fastify (v5): post-quantum bearer tokens, as a route `onRequest` hook or
 * as a plugin for every route of a scope.
 *
 * ```ts
 * import Fastify from "fastify";
 * import { requireAuth } from "latticegate/fastify";
 *
 * const app = Fastify();
 * app.get("/api/orders", { onRequest: requireAuth({ issuer, audience: "orders-api", jwksUri }) }, async (request) => ({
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
 * `onRequest` is the first hook of Fastify's request lifecycle, before
 * Fastify reads and parses the body: a request without a valid token is
 * refused there, with 401, never with Fastify's 415 or 400 for a body it
 * cannot parse, and its body is never parsed. The plugin adds the hook in
 * `onRequest` too. Code written for 0.1 with `{ preHandler: auth }` still
 * compiles and protects the route, but a `preHandler` runs after body
 * parsing: move it to `onRequest`.
 *
 * Options and answers are those of `createAuthenticator` (`latticegate/auth`).
 * Imports only types from `fastify`. With a `claims` schema, `auth.from(request)`
 * gives the verified token with the schema's claims type (Fastify's request
 * type cannot carry it from the hook to the route).
 *
 * @module
 */

import type { FastifyPluginAsync, onRequestAsyncHookHandler, preHandlerAsyncHookHandler } from "fastify";
import {
  type Authenticator,
  type AuthenticatorOptions,
  type AuthResult,
  type ClaimsOf,
  type ClaimsSchema,
  createAuthenticator,
} from "./auth.js";
import { configurationError } from "./errors.js";

export type { AuthenticatorOptions, AuthResult } from "./auth.js";

declare module "fastify" {
  interface FastifyRequest {
    /** The verified token, set by `requireAuth` or `authPlugin` from `latticegate/fastify`. */
    auth?: AuthResult | null;
  }
}

/**
 * What {@link requireAuth} returns: the hook, with `ready()`, `from(request)`
 * and `plugin`. Give it to a route as `onRequest`; its type also fits
 * `preHandler`, where code written for 0.1 has it, which runs after Fastify
 * has parsed the body.
 */
export type FastifyAuthHook<C> = onRequestAsyncHookHandler &
  preHandlerAsyncHookHandler &
  Pick<Authenticator, "ready"> & {
    /**
     * The verified token of a request this hook let through, typed with the
     * `claims` schema's output. Throws `ERR_CONFIGURATION` for a request it
     * did not authenticate (the route does not have it as `onRequest`), so
     * a route cannot read claims that nobody verified.
     */
    from(request: object): AuthResult<C>;
    /**
     * A plugin that adds this hook, in `onRequest`, to every route of the
     * scope it is registered in, as {@link authPlugin} does:
     * `await app.register(auth.plugin)`, then `auth.from(request)` in those
     * routes, typed.
     */
    readonly plugin: FastifyPluginAsync;
  };

/**
 * An `onRequest` hook that lets a request through only with a valid bearer
 * token and sets `request.auth`. Refused requests get the JSON answer of
 * `latticegate/auth` (401, 400, 403 or 503) before Fastify reads their
 * body. With a `claims` schema, read the typed token with
 * `auth.from(request)`, also when the hook protects a whole scope
 * (`await app.register(auth.plugin)`).
 */
export function requireAuth<S extends ClaimsSchema | undefined = undefined>(
  options: AuthenticatorOptions<S>,
): FastifyAuthHook<ClaimsOf<S>> {
  const authenticator = createAuthenticator(options);
  // The requests this hook let through, and their tokens: only these answer from().
  const verified = new WeakMap<object, AuthResult<ClaimsOf<S>>>();
  const handler: onRequestAsyncHookHandler & preHandlerAsyncHookHandler = async (request, reply) => {
    // A value planted by an earlier hook never survives: cleared now, set only on success.
    request.auth = null;
    try {
      // request.raw is the Node.js request: its headersDistinct keeps repeated headers apart.
      const auth = await authenticator.authenticate(request.raw);
      request.auth = auth as AuthResult;
      verified.set(request, auth);
    } catch (error) {
      const { status, headers, body } = authenticator.failure(error);
      return reply
        .code(status)
        .headers({ ...headers })
        .send(body);
    }
  };
  const from = (request: object): AuthResult<ClaimsOf<S>> =>
    verified.get(request) ??
    configurationError(
      "auth.from(request) was called for a request this hook did not authenticate: give the route " +
        "{ onRequest: auth } (or register auth.plugin in the route's scope) before reading it",
    );
  const plugin: FastifyPluginAsync = async (fastify) => {
    if (!fastify.hasRequestDecorator("auth")) fastify.decorateRequest("auth", null);
    // onRequest: before Fastify reads and parses the body of a request it may refuse.
    fastify.addHook("onRequest", handler);
    // Registration (and app.ready()) fails on a configuration that would refuse every request.
    await authenticator.ready();
  };
  skipOverride(plugin);
  // `await hook.ready()` at start-up fails there on a configuration that refuses every request.
  return Object.assign(handler, { ready: authenticator.ready, from, plugin });
}

/**
 * Applies a plugin to the scope that registers it, not to a new child scope
 * of its own (what fastify-plugin does), so that registering it protects the
 * routes next to it.
 */
function skipOverride(plugin: object): void {
  (plugin as unknown as Record<symbol, boolean>)[Symbol.for("skip-override")] = true;
}

/** Options Fastify itself reads from `register`; they are not authenticator options. */
const REGISTER_OPTIONS = new Set(["prefix", "logLevel", "logSerializers"]);

/**
 * A plugin that adds {@link requireAuth}, in `onRequest`, to every route of
 * the scope it is registered in (`await app.register(authPlugin, options)`
 * protects every route of `app`; register it inside
 * `app.register(async (api) => …)` to protect only that scope's routes).
 * Declares `request.auth`. For typed claims, register
 * `requireAuth(options).plugin` instead and read `auth.from(request)`.
 */
export const authPlugin: FastifyPluginAsync<AuthenticatorOptions<ClaimsSchema | undefined>> = async (
  fastify,
  options,
) => {
  const authOptions = Object.fromEntries(
    Object.entries(options).filter(([key]) => !REGISTER_OPTIONS.has(key)),
  ) as unknown as AuthenticatorOptions;
  await requireAuth(authOptions).plugin(fastify, {});
};
skipOverride(authPlugin);
