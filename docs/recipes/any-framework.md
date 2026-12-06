# Protect an API in any framework

**Use it when** your framework has no `requireAuth` of its own in this
package (the adapters are Hono, Express, Fastify and TanStack Start;
[Protect an API](protect-an-api.md)). `createAuthenticator` from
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

## Framework by framework

Where the two calls go, checked against each framework's documentation as
of 2026-12-05. The fragments are not run here (the frameworks are not
installed in this project), unlike the block above. The fragments below assume `auth` is the authenticator of
step 1, created once in a module of your app (`auth.server.ts`, `lib/auth.ts`).

| Framework | Where | The request | Keep the result in | Refuse with |
| --- | --- | --- | --- | --- |
| SvelteKit | `handle` in `src/hooks.server.ts` | `event.request` | `event.locals.auth` | `return Response.json(body, { status, headers })` instead of `resolve(event)` |
| React Router 7, Remix | each `loader` and `action` | `request` | a local | `throw Response.json(body, { status, headers })` |
| Astro | `onRequest` in `src/middleware.ts` | `context.request` | `context.locals.auth` | `return Response.json(...)` instead of `next()` |
| Nitro, H3 v2 (Nuxt server) | a middleware | `event.req` (H3 v1: `toWebRequest(event)`) | `event.context.auth` | `return Response.json(...)` |
| Elysia | `.derive(...)` | `request` | the returned `{ auth }` | `Object.assign(set.headers, headers); return status(code, body)` |
| Koa | `app.use(async (ctx, next) => ...)` | `ctx.req` | `ctx.state.auth` | `ctx.status = status; ctx.set(headers); ctx.body = body` |
| NestJS (Express platform) | a guard's `canActivate` | `context.switchToHttp().getRequest()` | `request.auth` | `response.set(headers); throw new HttpException(body, status)` |
| Next.js (App Router) | each route handler, `app/**/route.ts` | `request` | a local | `return Response.json(...)` |

### SvelteKit

```ts no-run
// src/hooks.server.ts. Declare auth in App.Locals (src/app.d.ts).
import type { Handle } from "@sveltejs/kit/hooks"; // SvelteKit 2: from "@sveltejs/kit"

export const handle: Handle = async ({ event, resolve }) => {
  if (!event.url.pathname.startsWith("/api/")) return resolve(event);
  try {
    event.locals.auth = await auth.authenticate(event.request);
  } catch (error) {
    const { status, headers, body } = auth.failure(error);
    return Response.json(body, { status, headers });
  }
  return resolve(event);
};
```

### React Router 7 and Remix

```ts no-run
// app/routes/orders.ts. Actions take the same request; so do Remix's loaders and actions.
export async function loader({ request }: Route.LoaderArgs) {
  const { claims } = await auth.authenticate(request).catch((error: unknown) => {
    const { status, headers, body } = auth.failure(error);
    throw Response.json(body, { status, headers });
  });
  return { user: claims.sub };
}
```

### Astro

```ts no-run
// src/middleware.ts. Declare auth in App.Locals (src/env.d.ts).
import { defineMiddleware } from "astro:middleware";

export const onRequest = defineMiddleware(async (context, next) => {
  if (!context.url.pathname.startsWith("/api/")) return next();
  try {
    context.locals.auth = await auth.authenticate(context.request);
  } catch (error) {
    const { status, headers, body } = auth.failure(error);
    return Response.json(body, { status, headers });
  }
  return next();
});
```

### Nitro and H3 (Nuxt server routes)

```ts no-run
// H3 v2 (Nitro 3): a middleware that returns a value ends the request with it.
app.use("/api/**", async (event) => {
  try {
    event.context.auth = await auth.authenticate(event.req); // H3 v1 (Nitro 2): toWebRequest(event)
  } catch (error) {
    const { status, headers, body } = auth.failure(error);
    return Response.json(body, { status, headers });
  }
});
```

### Elysia

```ts no-run
export const app = new Elysia()
  .derive(async ({ request, set, status }) => {
    try {
      return { auth: await auth.authenticate(request) };
    } catch (error) {
      const failure = auth.failure(error);
      Object.assign(set.headers, failure.headers);
      return status(failure.status, failure.body); // returned from derive: the request ends here
    }
  })
  .get("/api/orders", ({ auth }) => ({ user: auth.claims.sub }));
```

### Koa

```ts no-run
app.use(async (ctx, next) => {
  try {
    ctx.state.auth = await auth.authenticate(ctx.req); // the Node.js request: two Authorization headers are noticed
  } catch (error) {
    const { status, headers, body } = auth.failure(error);
    ctx.status = status;
    ctx.set(headers);
    ctx.body = body;
    return;
  }
  await next();
});
```

### NestJS

```ts no-run
@Injectable()
export class PostQuantumGuard implements CanActivate {
  async canActivate(context: ExecutionContext): Promise<boolean> {
    const http = context.switchToHttp();
    const request = http.getRequest<Request & { auth?: AuthResult }>();
    try {
      request.auth = await auth.authenticate(request);
      return true;
    } catch (error) {
      const { status, headers, body } = auth.failure(error);
      http.getResponse<Response>().set(headers); // Express platform: WWW-Authenticate, Retry-After
      throw new HttpException(body, status);
    }
  }
}
```

### Next.js route handlers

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

With a `claims` schema ([Typed claims](typed-claims.md)), the result has
its type in each of these. None of them is a subpath export of the package:
the lines above are all there is, and they need no update when the
framework releases.

## Things to get right

- **Once, not per request.** An authenticator created inside a handler
  fetches the JWK Set on every request and loses the cool-down that limits
  refetches.
- **Protect by default.** Put the check where it covers every route under a
  prefix (a middleware, a hook, a guard), and leave public routes out
  explicitly. A check written into each handler is easy to forget in one.
- **CORS before the check.** The check refuses every method, `OPTIONS`
  included; a browser's CORS preflight never carries the token.
- **Server bundles.** SvelteKit, Nuxt, Next.js and Astro bundle server code.
  If the first call fails with
  [`ERR_WASM_LOAD`](../errors.md#err_wasm_load), keep `latticegate`
  external to the server bundle or load the module with `init()`
  ([Server bundles](../../packages/latticegate/README.md#server-bundles)).
  These frameworks' server builds have not been tested.

## What can go wrong

| Symptom | Code | Fix |
| --- | --- | --- |
| Every request gets 503 | [`ERR_JWKS_UNAVAILABLE`](../errors.md#err_jwks_unavailable) | The server cannot fetch `jwksUri`. |
| Every request gets 500 | [`ERR_WASM_LOAD`](../errors.md#err_wasm_load) | The framework bundled the package without its `.wasm` file: keep it external (above). |
| 401 for every token | [`ERR_JWT_TYPE_MISMATCH`](../errors.md#err_jwt_type_mismatch), [`ERR_JWT_AUDIENCE_MISMATCH`](../errors.md#err_jwt_audience_mismatch) | Issue tokens with `createIssuer`, for this API's `audience`. |
| `authenticate` throws `ERR_INVALID_ARGUMENT` | [`ERR_INVALID_ARGUMENT`](../errors.md#err_invalid_argument) | Pass the request (a Fetch `Request`, a Node.js request) or its headers, not the token. |
| A route answers although nobody sent a token | none | The route is outside the prefix the check covers. |
