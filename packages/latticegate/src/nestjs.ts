/**
 * NestJS guard: post-quantum bearer tokens for a NestJS app, on the
 * Express or the Fastify platform.
 *
 * ```ts
 * import { requireAuth } from "latticegate/nestjs";
 *
 * export const auth = requireAuth({ issuer, audience: "orders-api", jwksUri });
 *
 * app.useGlobalGuards(auth); // every route; or @UseGuards(auth) on a controller or a handler
 * // In a handler: auth.from(req).claims.sub, with @Req() req
 * ```
 *
 * `requireAuth` returns a guard object (no class to register, nothing to
 * inject): give it to `app.useGlobalGuards()` or `@UseGuards()`. A request
 * it lets through has the verified token in `request.auth`; `auth.from(req)`
 * gives it with the `claims` schema's type. A refused request is answered
 * by the guard itself with the JSON answer of `latticegate/auth` (401, 400,
 * 403 or 503, with its `WWW-Authenticate` or `Retry-After`) through the
 * platform's response, and the guard then returns `false`, so Nest stops
 * there: Nest's exception layer receives its usual `ForbiddenException`,
 * finds the answer already sent, and only ends the response. An exception
 * filter of your own that catches everything must do the same (check
 * `response.headersSent`, Fastify: `reply.sent`) or it will try to answer
 * twice.
 *
 * **The body is parsed before any guard.** Nest runs guards inside the
 * route handler, after the platform has parsed the body, and a guard
 * cannot run earlier. A request without a token whose body does not parse
 * gets the platform's answer instead of 401 (Fastify: 415 for a content
 * type it has no parser for, 400 for JSON that does not parse; Express:
 * 400 for JSON that does not parse), and the body of a request the guard
 * would refuse is parsed. To refuse before the body is parsed, put this
 * package's adapter for the platform in front of Nest's body parsing
 * instead of the guard: on Fastify, `await app.register(authPlugin, options)`
 * from `latticegate/fastify`; on Express, create the app with
 * `bodyParser: false`, then `app.use(requireAuth(options))` from
 * `latticegate/express` and `app.useBodyParser("json")`. Both set
 * `request.auth` for every route.
 *
 * Options and answers are those of `createAuthenticator` (`latticegate/auth`).
 * Imports only types from `@nestjs/common`: answering with Nest's own
 * `HttpException` would need it at run time. HTTP only: in a WebSocket,
 * microservice or GraphQL context the guard throws `ERR_CONFIGURATION`.
 *
 * @module
 */

import type { CanActivate, ExecutionContext } from "@nestjs/common";
import {
  type Authenticator,
  type AuthenticatorOptions,
  type AuthFailure,
  type AuthResult,
  type ClaimsOf,
  type ClaimsSchema,
  createAuthenticator,
} from "./auth.js";
import { configurationError } from "./errors.js";
import type { HeaderRecord } from "./http.js";

export type { AuthenticatorOptions, AuthResult } from "./auth.js";

declare global {
  namespace Express {
    interface Request {
      /** The verified token, set by `requireAuth` from `latticegate/express` or `latticegate/nestjs`. */
      auth?: AuthResult;
    }
  }
}

/** What {@link requireAuth} returns: a NestJS guard, with `ready()` and `from(req)`. */
export type NestAuthGuard<C> = CanActivate &
  Pick<Authenticator, "ready"> & {
    /** Lets the request through (`true`) or answers it and stops it (`false`). */
    canActivate(context: ExecutionContext): Promise<boolean>;
    /**
     * The verified token of a request this guard let through (the request
     * of `@Req()`), typed with the `claims` schema's output. Throws
     * `ERR_CONFIGURATION` for a request it did not authenticate (the route
     * is not behind it), so a route cannot read claims that nobody verified.
     */
    from(request: object): AuthResult<C>;
  };

/** The request the guard sees: Express's `req`, or Fastify's `request` with the Node.js request in `raw`. */
interface RequestLike {
  readonly headers: HeaderRecord;
  readonly headersDistinct?: { readonly [name: string]: readonly string[] | undefined };
  readonly raw?: unknown;
  auth?: AuthResult;
}

/** The Node.js response under the platform's response object. */
interface NodeResponseLike {
  readonly writableFinished?: boolean;
  readonly destroyed?: boolean;
  once?(event: "finish" | "close", listener: () => void): unknown;
}

/** The parts of a Fastify reply the guard uses to refuse a request. */
interface FastifyReplyLike {
  readonly raw: NodeResponseLike;
  code(status: number): FastifyReplyLike;
  headers(values: Record<string, string>): FastifyReplyLike;
  send(body: unknown): unknown;
}

/** The parts of an Express response the guard uses to refuse a request. */
interface ExpressResponseLike extends NodeResponseLike {
  status(status: number): ExpressResponseLike;
  set(values: Record<string, string>): ExpressResponseLike;
  json(body: unknown): unknown;
}

/**
 * A guard that lets a request through only with a valid bearer token and
 * sets `request.auth` to the verified token; with a `claims` schema, read
 * the typed token with `auth.from(req)`. Refused requests get the JSON
 * answer of `latticegate/auth` (401, 400, 403 or 503); the handler, its
 * pipes and its interceptors do not run.
 */
export function requireAuth<S extends ClaimsSchema | undefined = undefined>(
  options: AuthenticatorOptions<S>,
): NestAuthGuard<ClaimsOf<S>> {
  const authenticator = createAuthenticator(options);
  // The requests this guard let through, and their tokens: only these answer from().
  const verified = new WeakMap<object, AuthResult<ClaimsOf<S>>>();
  const canActivate = async (context: ExecutionContext): Promise<boolean> => {
    const type = context.getType<string>();
    if (type !== "http") {
      configurationError(
        `requireAuth from latticegate/nestjs guards HTTP routes, not a ${JSON.stringify(type)} context: ` +
          "for WebSocket gateways, microservices or GraphQL, call createAuthenticator from latticegate/auth in a guard of your own",
      );
    }
    const http = context.switchToHttp();
    const request = http.getRequest<RequestLike>();
    // A value planted by an earlier middleware or guard never survives: cleared now, set only on success.
    delete request.auth;
    let auth: AuthResult<ClaimsOf<S>>;
    try {
      auth = await authenticator.authenticate(nodeRequest(request));
    } catch (error) {
      await answer(http.getResponse<unknown>(), authenticator.failure(error));
      // The answer is sent: false stops Nest here, and its exception layer only ends the response.
      return false;
    }
    request.auth = auth as AuthResult;
    verified.set(request, auth);
    return true;
  };
  const from = (request: object): AuthResult<ClaimsOf<S>> =>
    verified.get(request) ??
    configurationError(
      "auth.from(req) was called for a request this guard did not authenticate: put the route behind it " +
        "(app.useGlobalGuards(auth), or @UseGuards(auth) on its controller or handler), and pass the request of @Req()",
    );
  // `await guard.ready()` at start-up fails there on a configuration that refuses every request.
  return { canActivate, ready: authenticator.ready, from };
}

/**
 * The Node.js request, where its `headersDistinct` keeps repeated headers
 * apart: Fastify's `request.raw`; Express's `req` is one already.
 */
function nodeRequest(request: RequestLike): RequestLike {
  const raw = request.raw as Partial<RequestLike> | undefined;
  return typeof raw === "object" && raw !== null && typeof raw.headers === "object" ? (raw as RequestLike) : request;
}

/** Sends the refusal through the platform's own response object, then waits until it has gone out. */
async function answer(response: unknown, { status, headers, body }: AuthFailure): Promise<void> {
  const fastify = response as Partial<FastifyReplyLike>;
  const express = response as Partial<ExpressResponseLike>;
  let raw: NodeResponseLike;
  if (typeof fastify.code === "function" && typeof fastify.send === "function" && typeof fastify.raw === "object") {
    fastify
      .code(status)
      .headers({ ...headers })
      .send(body);
    raw = fastify.raw;
  } else if (
    typeof express.status === "function" &&
    typeof express.set === "function" &&
    typeof express.json === "function"
  ) {
    express
      .status(status)
      .set({ ...headers })
      .json(body);
    raw = express;
  } else {
    configurationError(
      "requireAuth from latticegate/nestjs answers through @nestjs/platform-express or @nestjs/platform-fastify; " +
        "on another HTTP platform, call createAuthenticator from latticegate/auth in a guard of your own",
    );
  }
  // Nest's exception layer then sees the response sent and leaves it alone (Fastify may still be running onSend hooks).
  if (raw.writableFinished === true || raw.destroyed === true || typeof raw.once !== "function") return;
  await new Promise<void>((resolve) => {
    raw.once?.("finish", resolve);
    raw.once?.("close", resolve);
  });
}
