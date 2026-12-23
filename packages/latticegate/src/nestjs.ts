/**
 * NestJS: post-quantum bearer tokens for a NestJS app, on the Express or the
 * Fastify platform, as a guard and a middleware that refuses before the body
 * is parsed.
 *
 * ```ts
 * import { requireAuth } from "latticegate/nestjs";
 *
 * export const auth = requireAuth({ issuer, audience: "orders-api", jwksUri });
 *
 * app.use(auth.middleware); // main.ts, before app.listen(): refuses before Nest parses the body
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
 * filter of your own that catches everything must do the same: return at
 * once when `response.headersSent` is true (Fastify: `reply.sent`), or it
 * will try to answer twice. The client still gets the guard's answer then,
 * but on the Express platform the connection is closed after each refusal
 * instead of being kept alive.
 *
 * **For routes that take a body, add `auth.middleware`.** Nest runs guards
 * inside the route handler, after the platform has parsed the body: with
 * the guard form alone, a request without a token whose body does not
 * parse gets the platform's answer instead of 401 (Fastify: 415 for a
 * content type it has no parser for, 400 for JSON that does not parse;
 * Express: 400 for JSON that does not parse), and the body of a request the
 * guard would refuse is parsed. `auth.middleware` is Nest middleware that
 * refuses such a request first, with the same answers: register it with
 * `app.use(auth.middleware)` in `main.ts` before `app.listen()` (or
 * `app.use("/api", auth.middleware)` for one path), where it runs before
 * Nest's body parsing on both platforms. A request it lets through reaches
 * the guard, which takes the token it verified (never a value on the
 * request) instead of verifying it again, so a controller written for the
 * guard needs no change; a route with the guard where the middleware did
 * not run is still verified by the guard itself. In a module's
 * `configure(consumer)`, `consumer.apply(auth.middleware)` also runs before
 * the body is parsed on Fastify, but on Express after Nest's body parsers,
 * which Nest registers before the middleware of modules. With CORS, call
 * `app.enableCors()` before `app.use(auth.middleware)` (a preflight carries
 * no token); on Express, Nest applies the `cors` option of
 * `NestFactory.create` only when the app starts, after it.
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

/**
 * Nest middleware, a function: what {@link NestAuthGuard.middleware} is, for
 * `app.use()` in `main.ts` (or `consumer.apply()` in a module).
 */
export type NestAuthMiddleware = (req: object, res: object, next: (error?: unknown) => void) => void;

/** What {@link requireAuth} returns: a NestJS guard, with `middleware`, `ready()` and `from(req)`. */
export type NestAuthGuard<C> = CanActivate &
  Pick<Authenticator, "ready"> & {
    /** Lets the request through (`true`) or answers it and stops it (`false`). */
    canActivate(context: ExecutionContext): Promise<boolean>;
    /**
     * Nest middleware that refuses a request without a valid token before
     * the platform parses its body, with the guard's answers:
     * `app.use(auth.middleware)` in `main.ts`, before `app.listen()`, on
     * Express or Fastify (`app.use("/api", auth.middleware)` for one path).
     * The guard then takes the token it verified instead of verifying the
     * request again, and `from(req)` returns it.
     */
    readonly middleware: NestAuthMiddleware;
    /**
     * The verified token of a request this guard, or its middleware, let
     * through (the request of `@Req()`), typed with the `claims` schema's
     * output. Throws `ERR_CONFIGURATION` for a request neither authenticated
     * (the route is not behind them), so a route cannot read claims that
     * nobody verified.
     */
    from(request: object): AuthResult<C>;
  };

/**
 * The request the guard sees: Express's `req`, or Fastify's `request` with the Node.js request in `raw`; and
 * the one the middleware sees: Express's `req`, or on Fastify that Node.js request.
 */
interface RequestLike {
  readonly headers: HeaderRecord;
  readonly headersDistinct?: { readonly [name: string]: readonly string[] | undefined };
  readonly raw?: unknown;
  auth?: AuthResult;
}

/** The Node.js response Nest middleware receives (Express's `res` is one), where the middleware writes a refusal. */
interface NodeResponseWriter {
  statusCode: number;
  readonly headersSent?: boolean;
  readonly writableEnded?: boolean;
  readonly destroyed?: boolean;
  setHeader(name: string, value: string): unknown;
  end(body: string): unknown;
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
 * pipes and its interceptors do not run. `auth.middleware` refuses them
 * before the platform parses the body, and hands the guard the token it
 * verified.
 */
export function requireAuth<S extends ClaimsSchema | undefined = undefined>(
  options: AuthenticatorOptions<S>,
): NestAuthGuard<ClaimsOf<S>> {
  const authenticator = createAuthenticator(options);
  // The requests this guard or its middleware let through, keyed by the Node.js request (the one object both
  // see), and their tokens: only these answer from(), and only these the guard takes without verifying again.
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
    const node = nodeRequest(request);
    // The token the middleware verified for this very request, if it ran: never a value found on the request.
    const early = verified.get(node);
    // A value planted by an earlier middleware or guard never survives: cleared now, set only on success.
    delete request.auth;
    let auth: AuthResult<ClaimsOf<S>>;
    if (early !== undefined) {
      auth = early;
    } else {
      // The middleware did not run for this request (or is not used): the guard verifies it itself.
      try {
        auth = await authenticator.authenticate(node);
      } catch (error) {
        await answer(http.getResponse<unknown>(), authenticator.failure(error));
        // The answer is sent: false stops Nest here, and its exception layer only ends the response.
        return false;
      }
    }
    request.auth = auth as AuthResult;
    verified.set(node, auth);
    return true;
  };
  const middleware: NestAuthMiddleware = (req, res, next) => {
    // Express's req, or on Fastify the Node.js request (Fastify's request.raw, which the guard looks up).
    const incoming = req as RequestLike;
    if (
      typeof incoming !== "object" ||
      incoming === null ||
      typeof incoming.headers !== "object" ||
      typeof (res as Partial<NodeResponseWriter>).setHeader !== "function" ||
      typeof next !== "function"
    ) {
      configurationError(
        "auth.middleware is Nest middleware: register it with app.use(auth.middleware) in main.ts, before " +
          "app.listen(), and keep auth itself as the guard (@UseGuards(auth) or app.useGlobalGuards(auth))",
      );
    }
    const key = nodeRequest(incoming);
    // A value planted by an earlier middleware never survives: cleared now, set only on success.
    delete incoming.auth;
    authenticator
      .authenticate(key)
      .then(
        (auth) => {
          incoming.auth = auth as AuthResult;
          verified.set(key, auth);
          next();
        },
        (error: unknown) => {
          // Answered here, before the platform reads the body: neither the parser nor the route runs.
          refuse(res as NodeResponseWriter, authenticator.failure(error));
        },
      )
      .catch(next);
  };
  const from = (request: object): AuthResult<ClaimsOf<S>> =>
    verified.get(nodeRequest(request as RequestLike)) ??
    configurationError(
      "auth.from(req) was called for a request neither this guard nor its middleware authenticated: put the route " +
        "behind it (app.useGlobalGuards(auth), or @UseGuards(auth) on its controller or handler, and " +
        "app.use(auth.middleware) in main.ts), and pass the request of @Req()",
    );
  // `await guard.ready()` at start-up fails there on a configuration that refuses every request.
  return { canActivate, middleware, ready: authenticator.ready, from };
}

/**
 * The Node.js request, where its `headersDistinct` keeps repeated headers
 * apart: Fastify's `request.raw`; Express's `req`, and the request Nest
 * middleware gets on either platform, is one already.
 */
function nodeRequest(request: RequestLike): RequestLike {
  if (typeof request !== "object" || request === null) return request;
  const raw = request.raw as Partial<RequestLike> | undefined;
  return typeof raw === "object" && raw !== null && typeof raw.headers === "object" ? (raw as RequestLike) : request;
}

/** Writes the refusal to the Node.js response Nest middleware receives, on either platform. */
function refuse(res: NodeResponseWriter, { status, headers, body }: AuthFailure): void {
  // Something else may have answered meanwhile (a timeout middleware), or the client may be gone.
  if (res.headersSent === true || res.writableEnded === true || res.destroyed === true) return;
  res.statusCode = status;
  for (const [name, value] of Object.entries(headers)) res.setHeader(name, value);
  res.setHeader("content-type", "application/json; charset=utf-8");
  res.end(JSON.stringify(body));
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
