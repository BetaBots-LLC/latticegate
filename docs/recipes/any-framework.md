# Protect an API in any framework

**Use it when** your framework has no `requireAuth` of its own in this
package. The adapters are Hono, Express, Fastify, TanStack Start, Koa,
Elysia, NestJS, SvelteKit, H3 (Nitro and Nuxt server routes), Astro and
React Router: use those as [Protect an API](protect-an-api.md) and the
[package README](../../packages/latticegate/README.md#protect-an-api-in-five-minutes)
show (Koa, Elysia and NestJS since 0.1.1; SvelteKit, H3, Astro and React
Router from 0.2.0: with an earlier version, follow the three steps below in
your own code). `createAuthenticator` from
`latticegate/auth` takes a Fetch `Request` (or a Node.js request, or a
header object), so it works wherever one exists. It does everything the
adapters do: one `Authorization: Bearer` header, the ML-DSA token verified
against the issuer's published keys, issuer, audience, `typ: "at+jwt"`,
expiry, your scopes and your `claims` schema. The adapters are these same
calls.

Every framework needs the same three things:

1. **Create the authenticator once**, at module scope, so that its cached
   JWK Set is shared by every request: `const auth = createAuthenticator({ ... })`.
2. **Authenticate the request** where the framework runs code before your
   routes, and keep the result where it keeps per-request data:
   `await auth.authenticate(request)`.
3. **Answer a refusal** with `auth.failure(error)`, which is
   `{ status, headers, body }`: 401, 400, 403, 503 or 500, the
   `WWW-Authenticate` or `Retry-After` header and `Cache-Control: no-store`,
   and a body that never says why. The reason (an `ERR_*` code) goes to
   `onError`.

## A Fetch handler: Bun, Deno, Cloudflare Workers

The complete pattern, as `Bun.serve({ fetch })`, `Deno.serve(fetch)` and a
Cloudflare Worker's `export default { fetch }` take it:

```ts
import { createAuthenticator } from "latticegate/auth";
import { createIssuer } from "latticegate/issuer";

// 1. Once, at module scope: the remote JWK Set is fetched once and cached for every request.
const auth = createAuthenticator({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://id.example.com/.well-known/jwks.json",
  scopes: ["orders:read"],
  onError: (error) => console.warn(`refused: ${error.code}`), // why a request was refused: for your log only
});

const handler = {
  async fetch(request: Request): Promise<Response> {
    let claims;
    try {
      ({ claims } = await auth.authenticate(request)); // 2. the verified token
    } catch (error) {
      const { status, headers, body } = auth.failure(error); // 3. the refusal
      return Response.json(body, { status, headers });
    }
    return Response.json({ user: claims.sub });
  },
};

export default handler; // Workers. Bun: Bun.serve({ fetch: handler.fetch }). Deno: Deno.serve(handler.fetch).

// Try it, with a token from the issuer.
const issuer = await createIssuer({ issuer: "https://id.example.com", key: process.env.ISSUER_PRIVATE_JWK, audience: "orders-api" });
const token = await issuer.sign({ sub: "user-123", scope: "orders:read" });
const ok = await handler.fetch(new Request("https://api.example.com/orders", { headers: { authorization: `Bearer ${token}` } }));
console.log(ok.status, await ok.json()); // 200 { user: "user-123" }
const refused = await handler.fetch(new Request("https://api.example.com/orders"));
console.log(refused.status, refused.headers.get("www-authenticate")); // 401 Bearer
```

## Next.js route handlers

Where the two calls go in Next.js (App Router), checked against its
documentation as of 2026-12-05. This fragment is not run here (Next.js is
not installed in this project), unlike the block above; it assumes `auth`
is the authenticator of step 1, created once in a module of your app
(`lib/auth.ts`).

```ts no-run
// app/api/orders/route.ts. Create auth in a module of its own (lib/auth.ts), not per request.
export async function GET(request: Request) {
  try {
    const { claims } = await auth.authenticate(request);
    return Response.json({ user: claims.sub });
  } catch (error) {
    const { status, headers, body } = auth.failure(error);
    return Response.json(body, { status, headers });
  }
}
```

SvelteKit, H3 (Nitro, Nuxt), Astro and React Router have adapters, tested
against each framework's own request handling: `requireAuth` from
`latticegate/sveltekit` (a `handle` hook), `latticegate/h3` (middleware,
or `auth.protect(fn)` around one handler), `latticegate/astro` (an
`onRequest` middleware) and `latticegate/react-router` (`auth.protect(fn)`
around a loader or an action, or `auth.middleware`). In SvelteKit and
Astro, where one hook sees every request, `requireAuth(options).under("/api")`
is the hook for `/api` and the routes below it only (new in 0.2.1: 0.2.0 has
no `under`). The package's README says what such a prefix does not cover:
a route with a required parameter in front of it, and what the framework
serves at a path of its own or before any hook (Astro's actions and server
islands, prerendered pages, a cache in front of the app).

With a `claims` schema ([Typed claims](typed-claims.md)), the result has
its type in each of these. The adapters are these calls with the details
done: the request read so that two `Authorization` headers are noticed
where the framework lets them through, a value planted by earlier code
cleared, and the refusal answered before your handler reads the body.
To turn these lines into an adapter others can use, and test it with the
requests every adapter here passes, see [Write an adapter](write-an-adapter.md).

## Things to get right

- **Once, not per request.** An authenticator created inside a handler
  fetches the JWK Set on every request and loses the cool-down that limits
  refetches.
- **Protect by default.** Put the check where it covers every route under a
  prefix (a middleware, a hook, a guard), and leave public routes out
  explicitly. A check written into each handler is easy to forget in one.
- **By the route, not by the path as you read it.** A framework decodes
  and rewrites a path before it picks a route: `/%61pi/orders` is
  `/api/orders` to SvelteKit, `//api/orders` is `/api/orders` to Flask, and
  a base path or a rewrite changes it again. A condition of your own in
  front of the check, such as `url.pathname.startsWith("/api/")`, lets such
  a request past the check and on to the route. Put the check on the routes
  with the framework's routing (a router's prefix, a route group, a guard),
  or with what the adapter has for it (`under("/api")` in
  `latticegate/sveltekit` and `latticegate/astro`). And read the token in
  the route from what the adapter gives (`auth.from(...)`), which throws for
  a request nobody checked, where a property read gives `undefined`.
- **CORS before the check.** The check refuses every method, `OPTIONS`
  included; a browser's CORS preflight never carries the token.
- **Before the body is parsed.** Run the check in the earliest hook that
  sees the headers, before the framework's body parser, so that a request
  without a token gets 401 whatever body it sends, and costs no parsing.
  The adapters here do (Fastify's `onRequest`; with NestJS,
  `auth.middleware` in `main.ts` before the guard; with Elysia,
  `.onRequest(auth.onRequest)` before `.derive(auth)`).
- **Server bundles.** SvelteKit, Nuxt, Next.js, Astro and React Router
  bundle server code. If the first call fails with
  [`ERR_WASM_LOAD`](../errors.md#err_wasm_load), keep `latticegate`
  external to the server bundle or load the module with `init()`
  ([Server bundles](../../packages/latticegate/README.md#server-bundles)).
  The adapters' tests run these frameworks' request handling with the
  adapter loaded from the test process, not inlined in their server builds.

## What can go wrong

| Symptom | Code | Fix |
| --- | --- | --- |
| Every request gets 503 | [`ERR_JWKS_UNAVAILABLE`](../errors.md#err_jwks_unavailable) | The server cannot fetch `jwksUri`. |
| Every request gets 500 | [`ERR_WASM_LOAD`](../errors.md#err_wasm_load) | The framework bundled the package without its `.wasm` file: keep it external (above). |
| 401 for every token | [`ERR_JWT_TYPE_MISMATCH`](../errors.md#err_jwt_type_mismatch), [`ERR_JWT_AUDIENCE_MISMATCH`](../errors.md#err_jwt_audience_mismatch) | Issue tokens with `createIssuer`, for this API's `audience`. |
| `authenticate` throws `ERR_INVALID_ARGUMENT` | [`ERR_INVALID_ARGUMENT`](../errors.md#err_invalid_argument) | Pass the request (a Fetch `Request`, a Node.js request) or its headers, not the token. |
| A route answers although nobody sent a token | none | The route is outside the prefix the check covers, or a condition of your own let the request past the check (above: by the route, not by the path). |
