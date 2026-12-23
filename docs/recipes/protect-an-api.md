# Protect an API

**Use it when** an HTTP API must accept only post-quantum access tokens
from your issuer. Put `requireAuth` (or, for any other framework,
`createAuthenticator`) in front of the routes. It reads
`Authorization: Bearer <token>`, verifies the ML-DSA token against the
issuer's published keys (fetched from `jwksUri`, cached and refreshed), checks
issuer, audience, `typ: "at+jwt"`, expiry and the scopes you require, and
answers every refused request itself. Your handler runs only for a valid
token. Do not call `jwt.verify` in each handler instead.

The tokens come from an issuer made with `createIssuer`
([Issue and verify a token](issue-and-verify.md)), which signs ML-DSA-65
access tokens with `typ: "at+jwt"` and serves its public keys
([Publish a JWK Set](publish-jwks.md)).

What the client gets, in every framework and in the Rust adapters
([Protect an axum API](protect-an-axum-api.md),
[Protect an actix-web API](protect-an-actix-web-api.md); a gRPC server
answers with the matching gRPC statuses:
[Protect a gRPC service](protect-a-grpc-service.md)). The response never says
why; the reason, an `ERR_*` code, goes to `onError` for your log:

| Request | Status | `WWW-Authenticate` | `onError` code |
| --- | --- | --- | --- |
| No `Authorization` header, or another scheme | 401 | `Bearer` | [`ERR_BEARER_MISSING`](../errors.md#err_bearer_missing) |
| A malformed `Authorization` header, or two of them | 400 | `Bearer error="invalid_request"` | [`ERR_BEARER_MALFORMED`](../errors.md#err_bearer_malformed), [`ERR_BEARER_MULTIPLE`](../errors.md#err_bearer_multiple) |
| A malformed, forged, expired or not-yet-valid token; another issuer, audience, key or `typ`; a classical algorithm | 401 | `Bearer error="invalid_token"` | `ERR_JWT_*` |
| A valid token without a required scope | 403 | `Bearer error="insufficient_scope", scope="..."` | [`ERR_INSUFFICIENT_SCOPE`](../errors.md#err_insufficient_scope) |
| The issuer's keys cannot be fetched or used | 503, `Retry-After` | none | [`ERR_JWKS_UNAVAILABLE`](../errors.md#err_jwks_unavailable), [`ERR_JWKS_INVALID`](../errors.md#err_jwks_invalid) |
| A bug or a broken configuration | 500 | none | its code |

The blocks below run as written in this project's checks (all but the
NestJS one, whose decorators Node.js does not run without a build step), with
`https://id.example.com/.well-known/jwks.json` answered by a test issuer and
`ISSUER_PRIVATE_JWK` set, as your deployment would provide them.

## Hono

```ts
import { Hono } from "hono";
import { createIssuer } from "latticegate/issuer";
import { requireAuth } from "latticegate/hono";

const auth = requireAuth({
  issuer: "https://id.example.com", // the exact iss of your tokens
  audience: "orders-api", // this API; tokens for other APIs are refused
  jwksUri: "https://id.example.com/.well-known/jwks.json", // from configuration, never from the request
  scopes: ["orders:read"], // every route below needs it; otherwise 403
  onError: (error) => console.warn(`refused: ${error.code}`), // your log; the client is told nothing
});
await auth.ready(); // at start-up: a configuration that would refuse every request fails here

export const app = new Hono()
  .use("/api/*", auth)
  .get("/api/orders", (c) => c.json({ user: c.get("auth").claims.sub, orders: [] }));

// Try it with a token from the issuer (normally your auth server).
const issuer = await createIssuer({
  issuer: "https://id.example.com",
  key: process.env.ISSUER_PRIVATE_JWK,
  audience: "orders-api",
});
const token = await issuer.sign({ sub: "user-123", scope: "orders:read" });

const ok = await app.request("/api/orders", { headers: { authorization: `Bearer ${token}` } });
console.log(ok.status, await ok.json()); // 200 { user: "user-123", orders: [] }
const anonymous = await app.request("/api/orders");
console.log(anonymous.status, anonymous.headers.get("www-authenticate")); // 401 Bearer
const noScope = await app.request("/api/orders", {
  headers: { authorization: `Bearer ${await issuer.sign({ sub: "user-123", scope: "orders:write" })}` },
});
console.log(noScope.status, await noScope.json()); // 403, and a body that does not say why
```

## Express (5 or 4)

```ts
import type { AddressInfo } from "node:net";
import express from "express";
import { createIssuer } from "latticegate/issuer";
import { requireAuth } from "latticegate/express";

export const app = express();

app.use(
  "/api",
  requireAuth({
    issuer: "https://id.example.com",
    audience: "orders-api",
    jwksUri: "https://id.example.com/.well-known/jwks.json",
    scopes: ["orders:read"],
    onError: (error) => console.warn(`refused: ${error.code}`),
  }),
);

app.get("/api/orders", (req, res) => {
  res.json({ user: req.auth?.claims.sub, orders: [] });
});

// Try it on a local port.
const server = app.listen(0);
await new Promise((resolve) => server.once("listening", resolve));
const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
const issuer = await createIssuer({ issuer: "https://id.example.com", key: process.env.ISSUER_PRIVATE_JWK, audience: "orders-api" });
const token = await issuer.sign({ sub: "user-123", scope: "orders:read" });
const ok = await fetch(`${base}/api/orders`, { headers: { authorization: `Bearer ${token}` } });
console.log(ok.status, await ok.json()); // 200
const malformed = await fetch(`${base}/api/orders`, { headers: { authorization: `Bearer ${token} extra` } });
console.log(malformed.status, malformed.headers.get("www-authenticate")); // 400 Bearer error="invalid_request"
server.close();
```

## Fastify (5)

```ts
import Fastify from "fastify";
import { createIssuer } from "latticegate/issuer";
import { requireAuth } from "latticegate/fastify";

export const app = Fastify();

const auth = requireAuth({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://id.example.com/.well-known/jwks.json",
  scopes: ["orders:read"],
  onError: (error) => app.log.warn({ code: error.code }, "token refused"),
});

app.get("/api/orders", { onRequest: auth }, async (request) => ({ user: request.auth?.claims.sub, orders: [] }));

// Try it without a socket.
const issuer = await createIssuer({ issuer: "https://id.example.com", key: process.env.ISSUER_PRIVATE_JWK, audience: "orders-api" });
const token = await issuer.sign({ sub: "user-123", scope: "orders:read" });
const ok = await app.inject({ url: "/api/orders", headers: { authorization: `Bearer ${token}` } });
console.log(ok.statusCode, ok.json()); // 200
const expired = await issuer.sign({ sub: "user-123", scope: "orders:read" }, { currentDate: new Date(Date.now() - 3_600_000) });
const refused = await app.inject({ url: "/api/orders", headers: { authorization: `Bearer ${expired}` } });
console.log(refused.statusCode, refused.headers["www-authenticate"]); // 401 Bearer error="invalid_token"
await app.close();
```

To protect every route of a scope, register the plugin instead:
`await app.register(authPlugin, options)` with `authPlugin` from
`latticegate/fastify`. Both check the token in `onRequest`, before Fastify
reads the body, so a request without a token is answered 401 whatever its
content type. `{ preHandler: auth }`, as written for 0.1, still works, but
Fastify runs it after parsing the body: such a request would get 415 or
400 instead.

## TanStack Start

```ts
import { createMiddleware, createServerFn } from "@tanstack/react-start";
import { createIssuer } from "latticegate/issuer";
import { requireAuth, runRequestMiddleware } from "latticegate/tanstack-start";

export const auth = createMiddleware().server(
  requireAuth({
    issuer: "https://id.example.com",
    audience: "orders-api",
    jwksUri: "https://id.example.com/.well-known/jwks.json",
    scopes: ["orders:read"],
    onError: (error) => console.warn(`refused: ${error.code}`),
  }),
);

// A server function behind it; context.auth is the verified token, typed.
export const listOrders = createServerFn()
  .middleware([auth])
  .handler(async ({ context }) => ({ user: context.auth.claims.sub, orders: [] }));

// For a server route, put `auth` in its `server.middleware` array; the
// handler gets the same `context.auth`.

// Try it, or test it, without a running Start app: runRequestMiddleware runs the
// middleware against a Request as Start does for a server route.
const issuer = await createIssuer({ issuer: "https://id.example.com", key: process.env.ISSUER_PRIVATE_JWK, audience: "orders-api" });
const orders = (request: Request) =>
  runRequestMiddleware(auth, request, ({ context }) => Response.json({ user: context.auth?.claims.sub, orders: [] }));
const token = await issuer.sign({ sub: "user-123", scope: "orders:read" });
const ok = await orders(new Request("https://app.example.com/api/orders", { headers: { authorization: `Bearer ${token}` } }));
console.log(ok.status, await ok.json()); // 200 { user: "user-123", orders: [] }
const anonymous = await orders(new Request("https://app.example.com/api/orders"));
console.log(anonymous.status, anonymous.headers.get("www-authenticate")); // 401 Bearer
```

The [TanStack Start example](../../examples/tanstack-start-auth/README.md)
runs this middleware in a complete app, with an issuer, sessions and a
separate orders service.

`latticegate/koa`, `latticegate/elysia` and `latticegate/nestjs` are in
0.1.1 and later. With 0.1.0, use
[`createAuthenticator`](#any-other-framework-createauthenticator). Their
forms that refuse before the body is parsed, Elysia's `auth.onRequest` and
NestJS's `auth.middleware`, are new in 0.2.0.

## Koa (3 or 2)

```ts
import type { AddressInfo } from "node:net";
import Koa from "koa";
import { createIssuer } from "latticegate/issuer";
import { requireAuth } from "latticegate/koa";

// The middleware after it runs only for a verified request; ctx.state.auth is typed there.
export const app = new Koa()
  .use(
    requireAuth({
      issuer: "https://id.example.com",
      audience: "orders-api",
      jwksUri: "https://id.example.com/.well-known/jwks.json",
      scopes: ["orders:read"],
      onError: (error) => console.warn(`refused: ${error.code}`),
    }),
  )
  .use((ctx) => {
    ctx.body = { user: ctx.state.auth.claims.sub, orders: [] };
  });

// Try it on a local port.
const server = app.listen(0);
await new Promise((resolve) => server.once("listening", resolve));
const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
const issuer = await createIssuer({ issuer: "https://id.example.com", key: process.env.ISSUER_PRIVATE_JWK, audience: "orders-api" });
const token = await issuer.sign({ sub: "user-123", scope: "orders:read" });
const ok = await fetch(`${base}/api/orders`, { headers: { authorization: `Bearer ${token}` } });
console.log(ok.status, await ok.json()); // 200 { user: "user-123", orders: [] }
const anonymous = await fetch(`${base}/api/orders`);
console.log(anonymous.status, anonymous.headers.get("www-authenticate")); // 401 Bearer
server.close();
```

Put it after the middleware that must see every request (CORS, logging) and
before your router. Where the state type does not reach (a router's
handlers), `auth.from(ctx)` returns the verified token with the `claims`
schema's type, and throws for a request the middleware did not let through.

## Elysia

`requireAuth` returns the function you give to `.derive()`. The handlers
registered after it get `auth`, typed; a refused request is answered before
validation and the handler. Its `onRequest`, given to `.onRequest()`,
refuses a request without a valid token earlier, before Elysia parses its
body (a route that reads its body gets its body parsed before `derive`
runs), and `derive` then takes the token it verified.

```ts
import { Elysia } from "elysia";
import { createIssuer } from "latticegate/issuer";
import { requireAuth } from "latticegate/elysia";

const auth = requireAuth({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://id.example.com/.well-known/jwks.json",
  scopes: ["orders:read"],
  onError: (error) => console.warn(`refused: ${error.code}`),
});

export const app = new Elysia()
  // Elysia runs onRequest for every request of the app: called for /api/ only, so /health stays public.
  // An async function: Elysia awaits an onRequest hook only when it takes it for asynchronous.
  .onRequest(async (context) => {
    if (new URL(context.request.url).pathname.startsWith("/api/")) return auth.onRequest(context);
  })
  .get("/health", () => "ok") // registered before the derive: public
  .derive(auth)
  .get("/api/orders", ({ auth }) => ({ user: auth.claims.sub, orders: [] }));

// Try it without a server: app.handle takes a Request (Bun: app.listen(3000); Node.js: the @elysia/node adapter).
const issuer = await createIssuer({ issuer: "https://id.example.com", key: process.env.ISSUER_PRIVATE_JWK, audience: "orders-api" });
const token = await issuer.sign({ sub: "user-123", scope: "orders:read" });
const ok = await app.handle(new Request("http://localhost/api/orders", { headers: { authorization: `Bearer ${token}` } }));
console.log(ok.status, await ok.json()); // 200 { user: "user-123", orders: [] }
const anonymous = await app.handle(new Request("http://localhost/api/orders"));
console.log(anonymous.status, anonymous.headers.get("www-authenticate")); // 401 Bearer
console.log((await app.handle(new Request("http://localhost/health"))).status); // 200
const unparsed = await app.handle(
  new Request("http://localhost/api/orders", { method: "POST", headers: { "content-type": "application/json" }, body: "{" }),
);
console.log(unparsed.status); // 401, before Elysia reads the body
```

The scope of `derive` is Elysia's: `.derive(auth)` covers the routes after
it on that instance. In a plugin, `.derive({ as: "scoped" }, auth)` also
covers the instance that uses the plugin. `onRequest` has no scope: Elysia
runs it for every request the whole app receives, before routing, wherever
it is added, so `.onRequest(auth.onRequest)` alone refuses every path,
routes registered before it and unknown paths included; call it only for
the paths you protect, as above. Whatever it skips, the routes after
`.derive(auth)` are still verified by `derive` itself (after Elysia parsed
the body of a route that reads it). Do not write `.use(requireAuth(...))`:
it fails at start-up and says to write `.derive(...)`.

## NestJS (Express or Fastify platform)

A guard, with nothing to register or inject: `app.useGlobalGuards(auth)` for
every route, or `@UseGuards(auth)` on a controller or a handler. A refused
request is answered by the guard itself, with the status, `WWW-Authenticate`
or `Retry-After` and body of the table above; the handler, its pipes and its
interceptors do not run. Nest runs guards after the platform has parsed the
body, so also register `auth.middleware` in `main.ts`, before
`app.listen()`: it refuses a request without a valid token before Nest
parses its body, with the same answers, on Express and on Fastify, and the
guard takes the token it verified instead of verifying the request again.

```ts no-run
// auth.ts: created once, at module scope.
import { requireAuth } from "latticegate/nestjs";

export const auth = requireAuth({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://id.example.com/.well-known/jwks.json",
  scopes: ["orders:read"],
  onError: (error) => console.warn(`refused: ${error.code}`),
});

// orders.controller.ts
import { Controller, Get, Req, UseGuards } from "@nestjs/common";
import { auth } from "./auth.js";

@Controller("api")
@UseGuards(auth)
export class OrdersController {
  @Get("orders")
  list(@Req() req: object) {
    return { user: auth.from(req).claims.sub, orders: [] }; // typed, also with a claims schema
  }
}

// main.ts: the middleware before app.listen(), so that it runs before Nest's body parsers
const app = await NestFactory.create(AppModule);
app.use("/api", auth.middleware);
app.useGlobalGuards(auth); // or guard every route instead of using @UseGuards
await auth.ready(); // a configuration that would refuse every request stops the server here
await app.listen(3000);
```

This block is not run by the recipe checks (Node.js's type stripping does
not run decorators); the same guard is run against NestJS 12 on both
platforms by the package's tests, and the
[README example](../../packages/latticegate/README.md#protect-an-api-in-five-minutes)
is run as written. `request.auth` holds the verified token too (on the
Express platform it is on Express's `Request` type).

Without a path, `app.use(auth.middleware)` refuses every request without a
token, unknown paths included. A route with the guard where the middleware
did not run (another path) is verified by the guard itself, after the body
is parsed. In a module's `configure(consumer)`,
`consumer.apply(auth.middleware)` also runs before the body is parsed on
Fastify, but on Express after Nest's body parsers, which Nest registers
before the middleware of modules; there use `app.use` in `main.ts`. With
CORS, call `app.enableCors()` before `app.use(auth.middleware)`: a browser's
preflight carries no token, and on Express Nest applies the `cors` option of
`NestFactory.create` only when the app starts, after the middleware.

The guard answers through the platform's response and then returns
`false`, so Nest stops the request. Nest's exception layer then receives its
usual `ForbiddenException`, finds the answer already sent, and only ends the
response. An exception filter of your own that catches every exception must
do the same: return at once when `response.headersSent` is true (Fastify:
`reply.sent`), or it will try to answer twice. The client still gets the
guard's answer then, but on the Express platform the connection is closed
after each refusal instead of being kept alive. The guard is for HTTP: in a
WebSocket gateway, a microservice or a GraphQL resolver it throws
`ERR_CONFIGURATION`; call `createAuthenticator` in a guard of your own there.

## Any other framework: `createAuthenticator`

Cloudflare Workers, Bun, Deno, or anything that hands you a `Request`, a
Node.js request or a header object (SvelteKit, React Router, Astro, Nuxt and
Next.js: [Protect an API in any framework](any-framework.md)):

```ts
import { createAuthenticator } from "latticegate/auth";
import { createIssuer } from "latticegate/issuer";

const auth = createAuthenticator({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://id.example.com/.well-known/jwks.json",
  scopes: ["orders:read"],
  onError: (error) => console.warn(`refused: ${error.code}`),
});

export async function handle(request: Request): Promise<Response> {
  try {
    const { claims, scopes } = await auth.authenticate(request);
    return Response.json({ user: claims.sub, scopes });
  } catch (error) {
    // The answer the middleware gives: status, WWW-Authenticate or Retry-After, a generic body.
    const { status, headers, body } = auth.failure(error);
    return Response.json(body, { status, headers });
  }
}

// Try it.
const issuer = await createIssuer({ issuer: "https://id.example.com", key: process.env.ISSUER_PRIVATE_JWK, audience: "orders-api" });
const token = await issuer.sign({ sub: "user-123", scope: "orders:read" });
const ok = await handle(new Request("https://api.example.com/orders", { headers: { authorization: `Bearer ${token}` } }));
console.log(ok.status, await ok.json()); // 200 { user: "user-123", scopes: ["orders:read"] }
```

## Options

| Option | Default | Meaning |
| --- | --- | --- |
| `issuer` | required | The `iss` of your tokens. |
| `audience` | required, or `anyAudience: true` | This API's name in the tokens' `aud`. |
| `jwksUri` or `keys` | one is required | The issuer's JWK Set URL (https; http only for loopback), or the keys themselves. |
| `algorithms` or `profile` | the `pq-web` profile (ML-DSA-65 and ML-DSA-44 today) | `profile: "cnsa2-strict"` accepts ML-DSA-87 only. Classical algorithms are refused. |
| `typ` | `"at+jwt"` | The required token type: an ID token is not an access token. |
| `scopes` | none | Scopes every request must have; otherwise 403. Check finer-grained scopes in the handler with the verified token's `scopes`. |
| `clockTolerance` | 60 | Seconds of clock skew, at most 600. |
| `onError` | none | `(error, request) => void`: every refusal, for your log; also a configuration problem found right after creation (with `request` undefined). |
| `claims` | none | A Standard Schema (zod, valibot, ...) of the claims your routes rely on; a token whose claims it refuses gets 401, and `claims` are typed ([Require and type the claims](typed-claims.md)). |

The factories (`requireAuth`, `createAuthenticator`) are synchronous and
check their options at once: a wrong option, or `algorithms` that the static
`keys` can never satisfy, throws
[`ERR_CONFIGURATION`](../errors.md#err_configuration) right there. What
needs a moment (loading a policy profile, checking static keys against it)
is reported to `onError` as soon as the middleware is created, and makes
`ready()` reject: `await auth.ready()` at start-up, so that such a
configuration stops the server instead of answering 500 to every request.
`authenticate` and `ready` return Promises.

## What can go wrong

| Symptom | Code | Fix |
| --- | --- | --- |
| Every request gets 401 although the tokens look right | [`ERR_JWT_TYPE_MISMATCH`](../errors.md#err_jwt_type_mismatch) in `onError` | The tokens lack `typ: "at+jwt"`. Issue them with `createIssuer`, or `jwt.sign(claims, key, { type: "at+jwt" })`. |
| Every request gets 503 | [`ERR_JWKS_UNAVAILABLE`](../errors.md#err_jwks_unavailable) | The service cannot fetch `jwksUri`: check the URL and the network path to the issuer. |
| Tokens for another API are refused | [`ERR_JWT_AUDIENCE_MISMATCH`](../errors.md#err_jwt_audience_mismatch) | Working as intended. |
| 403 for a token that verifies | [`ERR_INSUFFICIENT_SCOPE`](../errors.md#err_insufficient_scope) | The issuer must put the scope in the token's `scope` claim. |
| The server does not start | [`ERR_CONFIGURATION`](../errors.md#err_configuration) | The message names the option to fix (for example `subject`, which does not exist: check `claims.sub` in the handler). |
| A browser's requests are anonymous | [`ERR_BEARER_MISSING`](../errors.md#err_bearer_missing) | Browsers send a session cookie, not a token: see [Keep the token on the server](server-side-session.md). |
