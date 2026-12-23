# latticegate

Post-quantum authentication for JavaScript and TypeScript: ML-DSA
signatures (FIPS 204), ML-KEM key encapsulation (FIPS 203), and JSON Web
Tokens and Keys as standardized in [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964),
with policy profiles that tell you which algorithms to accept and whether
your tokens fit through your cookies, headers and proxies, and the pieces
every application otherwise writes itself: an issuer with key rotation, a
cached JWK Set client, opaque session cookies, and middleware for Hono,
Express, Fastify, TanStack Start, Koa, Elysia, NestJS, SvelteKit, H3, Astro
and React Router. One package for
browsers, bundlers, Node.js, Deno, Bun and Cloudflare Workers.

> [!warning] Experimental and unaudited
> This package runs latticegate's own Rust implementations of ML-DSA and
> ML-KEM, compiled to WebAssembly. They implement FIPS 204 and FIPS 203 and
> are tested against NIST ACVP, Wycheproof and C2SP CCTV vectors and
> against independent implementations, but they have **not** been
> independently audited and are **not** FIPS 140-3 validated. WebAssembly
> gives **no timing guarantee**. Do not rely on this package to protect
> production secrets yet. See [What this build does not protect against](#what-this-build-does-not-protect-against).

**Coming from another library?** Side-by-side guides for
[`jsonwebtoken`](https://latticegate.dev/docs/recipes/migrate-from-jsonwebtoken)
and [`jose`](https://latticegate.dev/docs/recipes/migrate-from-jose) (and,
in Rust, the [`jsonwebtoken` crate](https://latticegate.dev/docs/recipes/migrate-from-jsonwebtoken-rust)):
each call and its replacement, what does not carry over, and how to accept
both kinds of token during the change.

## Contents

- [Install](#install)
- [Protect an API in five minutes](#protect-an-api-in-five-minutes)
- [Keep your identity provider, make everything behind it post-quantum](#keep-your-identity-provider-make-everything-behind-it-post-quantum)
- [Five-minute tour](#five-minute-tour)
- [Do you need post-quantum cryptography in the frontend?](#do-you-need-post-quantum-cryptography-in-the-frontend)
- [API reference](#api-reference)
- [Auth kit reference](#auth-kit-reference): [`latticegate/auth` and the adapters](#latticegateauth-and-the-framework-adapters), [`latticegate/jwks`](#latticegatejwks-remote-jwk-sets), [telemetry](#telemetry-opentelemetry-metrics-and-spans), [`latticegate/issuer`](#latticegateissuer-issuing-and-key-rotation), [`latticegate/session`](#latticegatesession-opaque-session-cookies), [`latticegate/exchange`](#latticegateexchange-exchange-provider-tokens-for-post-quantum-tokens), [`latticegate/better-auth`](#latticegatebetter-auth-post-quantum-tokens-for-better-auth), [`latticegate/testing`](#latticegatetesting-test-protected-routes-without-an-identity-provider), [`latticegate/client`](#latticegateclient-call-an-api-with-the-token); [typed claims](#typed-claims), [any other framework](#any-other-framework)
- [Where it runs](#where-it-runs)
- [Content-Security-Policy](#content-security-policy)
- [What this build does not protect against](#what-this-build-does-not-protect-against)
- [Sizes and speed](#sizes-and-speed)
- [Testing](#testing)
- [Building from source](#building-from-source)

## Install

```sh
npm install latticegate          # or: pnpm add / yarn add / bun add latticegate
deno add npm:latticegate
```

To build the package yourself from this repository, see
[Building from source](#building-from-source).

No configuration: the right build is picked by the `exports` conditions of
your runtime or bundler, and the WebAssembly module loads on first use.
Everything that signs, verifies, generates or fetches returns a Promise, and
so do `createIssuer`, which checks its key, and `createTestIssuer`
(`latticegate/testing`), which makes one. `createAuthenticator`,
`createRemoteJwkSet`, `createSessionManager`, `createMemorySessionStore`,
`createTokenExchange` (with its provider presets), `postQuantumTokens`,
`createAuthFetch` (`latticegate/client`) and the adapters' `requireAuth` are
synchronous, so that a mistake in their options throws at start-up; awaiting
them is harmless. (One exception to
"nothing to configure": a server bundle that inlines the package and is
deployed without `node_modules`; see [Server bundles](#server-bundles).)

## Protect an API in five minutes

An issuer that signs post-quantum access tokens, and an API that accepts
nothing else. The defaults are the protective choice and need no setting:
tokens are ML-DSA-65 access tokens typed as RFC 9068 defines (`typ: at+jwt`,
five minutes), the API accepts the algorithms the `pq-web` policy profile
allows, fetches and caches the issuer's keys within fixed limits, and
answers refused requests without saying why. Three options weaken these
defaults, and their names are meant to stand out in a review:
`anyAudience: true` (accept tokens for any audience),
`dangerouslyAllowHttp: true` (fetch keys over plain http from a host that
is not this machine) and `allowRedirects: true` (follow redirects for the
JWK Set, on its own origin). Raising `clockTolerance` (at most 600 s) or a
remote set's `maxAge` (at most one day) lengthens how long an expired token
or a withdrawn key is still accepted.

**1. Make the issuer's key**, once. This writes the private JWK to a new
file `issuer.jwk` that only you can read (mode 0600 on macOS and Linux; it
refuses to overwrite an existing file) and prints only the public JWK:

```sh
node -e "import('latticegate').then(async ({ jwk }) => { const key = await jwk.generate(); require('node:fs').writeFileSync('issuer.jwk', JSON.stringify(key) + '\n', { flag: 'wx', mode: 0o600 }); console.log(JSON.stringify(await jwk.toPublic(key))); console.error('private key written to issuer.jwk: move its content into your secret manager as ISSUER_PRIVATE_JWK, then delete the file'); })"
```

With the command-line tool, `latticegate keygen --out issuer.jwk` does the
same. Either way, move the file's content into your secret manager as
`ISSUER_PRIVATE_JWK` and delete the file; the private key never belongs in
the repository or in a log.

**2. Issue tokens and publish the public key**, on your auth server:

<!-- tested: examples/kit/issuer.ts -->
```ts
import { createIssuer } from "latticegate/issuer";

export const issuer = await createIssuer({
  issuer: "https://id.example.com",
  key: process.env.ISSUER_PRIVATE_JWK, // the JSON from step 1, from your secret manager
  audience: "orders-api",
});

// After your login succeeds: a five-minute ML-DSA access token for the orders API.
export const tokenFor = (userId: string) => issuer.sign({ sub: userId, scope: "orders:read" });

// GET /.well-known/jwks.json: the public keys your APIs fetch.
export const jwksRoute = () => issuer.jwksResponse();
```

**3. Protect the API.** With Hono:

<!-- tested: examples/kit/hono.ts -->
```ts
import { Hono } from "hono";
import { requireAuth } from "latticegate/hono";

export const app = new Hono()
  .use(
    "/api/*",
    requireAuth({
      issuer: "https://id.example.com",
      audience: "orders-api",
      jwksUri: "https://id.example.com/.well-known/jwks.json",
      scopes: ["orders:read"],
    }),
  )
  .get("/api/orders", (c) => c.json({ user: c.get("auth").claims.sub }));
```

With Express (5 or 4):

<!-- tested: examples/kit/express.ts -->
```ts
import express from "express";
import { requireAuth } from "latticegate/express";

export const app = express();

app.use(
  "/api",
  requireAuth({
    issuer: "https://id.example.com",
    audience: "orders-api",
    jwksUri: "https://id.example.com/.well-known/jwks.json",
    scopes: ["orders:read"],
  }),
);

app.get("/api/orders", (req, res) => {
  res.json({ user: req.auth?.claims.sub });
});
```

With Fastify (5):

<!-- tested: examples/kit/fastify.ts -->
```ts
import Fastify from "fastify";
import { requireAuth } from "latticegate/fastify";

export const app = Fastify();

const auth = requireAuth({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://id.example.com/.well-known/jwks.json",
  scopes: ["orders:read"],
});

app.get("/api/orders", { onRequest: auth }, async (request) => ({ user: request.auth?.claims.sub }));
```

With TanStack Start:

<!-- tested: examples/kit/tanstack-start.ts -->
```ts
import { createMiddleware, createServerFn } from "@tanstack/react-start";
import { requireAuth } from "latticegate/tanstack-start";

export const auth = createMiddleware().server(
  requireAuth({
    issuer: "https://id.example.com",
    audience: "orders-api",
    jwksUri: "https://id.example.com/.well-known/jwks.json",
    scopes: ["orders:read"],
  }),
);

// A server function behind it. For a server route, put auth in its
// server.middleware array; the handler gets the same context.auth.
export const listOrders = createServerFn()
  .middleware([auth])
  .handler(async ({ context }) => ({ user: context.auth.claims.sub }));
```

To test a protected route without a running Start app, `runRequestMiddleware`
runs the middleware (and those it depends on) against a `Request` the way
Start runs it for a server route, and returns the `Response`:

<!-- tested: examples/kit/tanstack-start-test.ts -->
```ts
import { runRequestMiddleware } from "latticegate/tanstack-start";
import { auth } from "./tanstack-start.js";

// In a test: the middleware against a Request, without a running Start server.
export const ordersAnswer = (request: Request) =>
  runRequestMiddleware(auth, request, ({ context }) => Response.json({ user: context.auth.claims.sub }));
```

`latticegate/koa`, `latticegate/elysia` and `latticegate/nestjs` are in
0.1.1 and later; `latticegate/sveltekit`, `latticegate/h3`,
`latticegate/astro` and `latticegate/react-router` (below) in 0.2.0 and
later.

With Koa (3 or 2):

<!-- tested: examples/kit/koa.ts -->
```ts
import Koa from "koa";
import { requireAuth } from "latticegate/koa";

export const app = new Koa()
  .use(
    requireAuth({
      issuer: "https://id.example.com",
      audience: "orders-api",
      jwksUri: "https://id.example.com/.well-known/jwks.json",
      scopes: ["orders:read"],
    }),
  )
  .use((ctx) => {
    ctx.body = { user: ctx.state.auth.claims.sub };
  });
```

With Elysia, as an `onRequest` hook, which refuses a request without a
valid token before Elysia parses its body, and a `derive` step, which gives
the handlers after it `auth`, typed (the token the hook verified). Elysia
runs `onRequest` for every request of the app, whatever the route, and
cannot limit it to some routes: serve what must stay public outside the app,
or call the hook only for some paths (see the reference below). `.derive(auth)`
alone, as in 0.1.1, still protects the routes after it, but after Elysia
parsed the body of a route that reads it (`auth.onRequest` is new in
0.2.0; with 0.1.1, write `.derive(requireAuth(options))` alone):

<!-- tested: examples/kit/elysia.ts -->
```ts
import { Elysia } from "elysia";
import { requireAuth } from "latticegate/elysia";

const auth = requireAuth({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://id.example.com/.well-known/jwks.json",
  scopes: ["orders:read"],
});

export const app = new Elysia()
  .onRequest(auth.onRequest) // every request of this app: refused before Elysia parses a body
  .derive(auth) // the handlers after it get auth, typed
  .get("/api/orders", ({ auth }) => ({ user: auth.claims.sub }));
```

With NestJS (on the Express or the Fastify platform), as a guard and its
middleware. Nest runs guards after the platform parsed the body; registered
in `main.ts` before `app.listen()`, `auth.middleware` refuses a request
without a valid token first, on either platform, and the guard takes the
token it verified. The guard alone, as in 0.1.1, still protects the route,
but after the body is parsed (`auth.middleware` is new in 0.2.0; with
0.1.1, use the guard alone):

<!-- tested: examples/kit/nestjs.ts -->
```ts
import { Controller, Get, Module, Req, UseGuards } from "@nestjs/common";
import { requireAuth } from "latticegate/nestjs";

export const auth = requireAuth({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://id.example.com/.well-known/jwks.json",
  scopes: ["orders:read"],
});

@Controller("api")
@UseGuards(auth) // or, for every route: app.useGlobalGuards(auth) after NestFactory.create
export class OrdersController {
  @Get("orders")
  list(@Req() req: object) {
    return { user: auth.from(req).claims.sub };
  }
}

@Module({ controllers: [OrdersController] })
export class AppModule {}

// main.ts, before app.listen(): refuses a request without a valid token before Nest parses its body.
// app.use("/api", auth.middleware);
```

With SvelteKit, as the `handle` hook (compose it with other hooks with
SvelteKit's `sequence`):

<!-- tested: examples/kit/sveltekit.ts -->
```ts
// src/hooks.server.ts: a +server.ts handler reads event.locals.auth.claims.sub
import { requireAuth } from "latticegate/sveltekit";

export const handle = requireAuth({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://id.example.com/.well-known/jwks.json",
  scopes: ["orders:read"],
});
```

That hook asks every request for a token. To ask only for a part of the
app, export `requireAuth({ ... }).under("/api")`: it covers `/api` and the
routes below it, by the route SvelteKit matched as well as by the path, so
that another spelling of the path (`/%61pi/orders`), a base path, a
`reroute` hook or an optional parameter in front (`[[lang]]/api/orders`)
does not go around it. Do not compare `event.url.pathname` yourself, and
read the token in a route with `auth.from(event)`, which throws for a
request the hook did not check. What `under` does not cover:

- A route with a required parameter in front of the prefix:
  `[lang]/api/orders` is `/en/api/orders`, which is not below `/api`.
  Naming values, `under("/en/api", "/de/api")`, covers those values only:
  `/fr/api/orders` reaches the same route, unless the parameter has a
  matcher that accepts nothing else. Put the fixed part in front
  (`api/[lang]/orders`), or use the hook for every request.
- A prerendered page and a file in `static/`, which the server sends before
  any hook runs, and what a cache in front of the app answers.
- With a `reroute` hook, a parameter whose matcher returns another value
  than the text it matched.

With remote functions on (`experimental.remoteFunctions`), `under` asks
every remote function call a client makes for a token, whatever the
prefixes: a call has no path of its own to go by. To leave them public, let
the calls past the hook: `(input) => input.event.isRemoteRequest ?
input.resolve(input.event) : handle(input)`. A form posted without
JavaScript (`?/remote=` in its address) is still asked, and must be: any
page can be requested with that parameter. A remote function that your
server code calls itself, in a `load` function or while a page renders, is
not a request: it runs for whoever may load that page.

> [!note] New in 0.2.1
> With 0.2.0, which has no `under(...)`, export the hook
> for every request, or keep your own condition and read the token in each
> protected route with `auth.from(event)` (never `event.locals.auth` alone),
> so that a request the condition let past the hook is refused there.

With H3 2 or 1, as middleware (`app.use`), or around one handler, as in a
Nitro or Nuxt server route:

<!-- tested: examples/kit/h3.ts -->
```ts
import { H3 } from "h3";
import { requireAuth } from "latticegate/h3";

const auth = requireAuth({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://id.example.com/.well-known/jwks.json",
  scopes: ["orders:read"],
});

// Nitro and Nuxt: export default defineEventHandler(auth.protect((event, token) => ...)) in a server route
export const app = new H3().use(auth).get("/api/orders", (event) => ({ user: auth.from(event).claims.sub }));
```

With Astro, as `onRequest` middleware:

<!-- tested: examples/kit/astro.ts -->
```ts
// src/middleware.ts: an endpoint rendered on demand reads context.locals.auth.claims.sub
import { requireAuth } from "latticegate/astro";

export const onRequest = requireAuth({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://id.example.com/.well-known/jwks.json",
  scopes: ["orders:read"],
});
```

That middleware asks every request for a token. To ask only for a part of
the site, export `requireAuth({ ... }).under("/api")`: it covers `/api` and
the routes below it, by the route Astro matched as well as by the path, so
that a `base`, a rewrite from a page or an endpoint, or a rest parameter in
front (`[...locale]/api/orders`) does not go around it. Write a prefix as
the route is named, without the `base`: `"/api"` and `"/_actions/admin"`,
not `"/app/api"` (a prefix with the base in it does not cover an action).
Do not compare `context.url.pathname` yourself (with a `base`, that
comparison protects nothing), and read the token in an endpoint with
`auth.from(context)`, which throws for a request the middleware did not
check. What `under` does not cover:

- Actions and server islands, which Astro serves at paths of their own. Add
  `"/_actions"` to ask every action call for a token (at `/_actions/<name>`
  and as a form posted to any page), and `"/_server-islands"` to ask every
  island. `"/_actions/admin"` covers the action `admin` and the actions
  grouped under it (`admin.drop`); name a group in a group with dots, as
  Astro does, or as a path (`"/_actions/admin.users"` or
  `"/_actions/admin/users"`). A browser fetches an island without a
  token: do not render in an island what the page's token protects.
- A route with a required parameter in front of the prefix
  (`[lang]/api/orders`). Naming values, `under("/en/api", "/de/api")`,
  covers those values only: `/fr/api/orders` reaches the same route. Put
  the fixed part in front (`api/[lang]/orders`), or use the middleware for
  every request.
- A rewrite that a later middleware of yours makes with `next("/api/...")`,
  and a prerendered page, which is a file.

A request that `under` lets through has no `locals.auth`, unless its token
has been verified already: by another `under` in the same `sequence()`, or
before a rewrite took the request out of the prefix.

Astro's route cache (`cache` in the configuration) answers by address, and
by nothing else of a request but the fields a stored answer names in
`Vary`: an answer it has stored goes to every later request for that
address, with any token or with none (unless the answer names
`Authorization` there). And in Astro's own order of handlers it answers
before any middleware runs. So, where the route cache is on, the middleware
works against a stored answer for each request it asks for a token, the
ones it refuses included: it turns the cache off for the request, makes a
later `cache.set(...)` for that request do nothing, and takes the header
fields the cache stores by (`CDN-Cache-Control`, `Cache-Tag`) off the
answer that passes through it. That covers a route that asks for the cache
in a rule of the configuration, with `cache.set`, with those fields, or
from a component that renders late, also through a rewrite and the i18n
fallback. It does not cover an answer that is made or stored where the
middleware cannot reach it:

- A public page or endpoint that asks for the cache and rewrites to a
  route behind the token while its answer streams (from a component that
  renders late, or from the stream an endpoint answers with): the answer
  has left before the middleware sees the rewrite.
- A `src/fetch.ts` of your own that runs `middleware()` outside `cache()`:
  the request has no cache yet when the middleware runs. Every request is
  asked for a token, but an answer a route asks to be cached goes to every
  later request with a valid token, whoever it was made for. Keep `cache()`
  outside `middleware()`, as Astro has it. In a pipeline of your own, an
  error page that sends the fields itself is stored as well.
- A middleware in front of this one (earlier in `sequence()`) that adds
  the fields afterwards.
- A cache provider of your own that stores by anything but those two
  fields (another field, or every answer), and a cache outside Astro (a
  CDN that a route addresses with `s-maxage` or a field of its own).

The rule that needs none of this: do not ask for the cache on a route
behind a token.

> [!note] New in 0.2.1
> With 0.2.0, which has no `under(...)`, export the
> middleware for every request, or keep your own condition and read the
> token in each protected endpoint with `auth.from(context)` (never
> `context.locals.auth` alone). The 0.2.0 middleware leaves the route cache
> on: do not cache a route behind it (`cache.set(...)`, a route rule, a
> `CDN-Cache-Control` field), or its stored answer goes to requests without
> a token.

With React Router (framework mode), around a loader or an action:

<!-- tested: examples/kit/react-router.ts -->
```ts
import { requireAuth } from "latticegate/react-router";

export const auth = requireAuth({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://id.example.com/.well-known/jwks.json",
  scopes: ["orders:read"],
});

// app/routes/api.orders.ts (also for an action; or export const middleware = [auth.middleware])
export const loader = auth.protect((_args, token) => Response.json({ user: token.claims.sub }));
```

With anything that takes a `Request` (Cloudflare Workers, Bun, Deno):

<!-- tested: examples/kit/fetch-handler.ts -->
```ts
import { createAuthenticator } from "latticegate/auth";

const auth = createAuthenticator({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://id.example.com/.well-known/jwks.json",
  scopes: ["orders:read"],
  onError: (error) => console.warn(error.code), // why a request was refused: for your log only
});

// Cloudflare Workers, Bun.serve, Deno.serve: anything that takes a Request.
export default {
  async fetch(request: Request): Promise<Response> {
    try {
      const { claims } = await auth.authenticate(request);
      return Response.json({ user: claims.sub });
    } catch (error) {
      const { status, headers, body } = auth.failure(error);
      return Response.json(body, { status, headers });
    }
  },
};
```

Next.js route handlers take the same two calls, placed as
[Any other framework](#any-other-framework) shows.

A request reaches your handler only with a token from your issuer, for your
API, unexpired, with the required scopes. Every other request is answered
here, as RFC 6750 (Section 3.1) says and exactly as the Rust layer
[`latticegate-tower`](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/tower) answers, and the answer never says
why; the reason (an `ERR_*` code) goes to `onError`:

| Request | Status | `WWW-Authenticate` | `onError` code |
| --- | --- | --- | --- |
| No `Authorization` header, another scheme (`Basic`, `DPoP`, …), or a token only in the URL | 401 | `Bearer` | `ERR_BEARER_MISSING` |
| Two `Authorization` headers, or two credentials in one | 400 | `Bearer error="invalid_request"` | `ERR_BEARER_MULTIPLE` |
| `Bearer` without a token; whitespace, a comma or another character outside `b64token` in the token; a tab before it; bytes that are not visible ASCII | 400 | `Bearer error="invalid_request"` | `ERR_BEARER_MALFORMED` |
| A malformed, tampered, expired or not-yet-valid token; another issuer, audience, key or `typ`; a classical algorithm (RS256, ES256, HS256, `none`); a `scope` claim that is not a string | 401 | `Bearer error="invalid_token"` | `ERR_JWT_*` |
| A valid token without a required scope | 403 | `Bearer error="insufficient_scope", scope="orders:read"` (every required scope) | `ERR_INSUFFICIENT_SCOPE` |
| The issuer's JWK Set cannot be fetched, or is not acceptable | 503 with `Retry-After`: the seconds until the next fetch attempt | none | `ERR_JWKS_UNAVAILABLE`, `ERR_JWKS_INVALID` |
| Anything else (a bug, a broken custom profile) | 500 | none | its code |

Bodies are generic: `{"error":"invalid_token","message":"The access token is not valid."}`
and the like. Every refusal carries `Cache-Control: no-store`. The
middleware protects every method, `OPTIONS` included: put your CORS
handling before it, since a CORS preflight never carries the token.

**Nothing is logged unless you pass `onError`.** While you set things up,
add `onError: (error) => console.warn(error.code, error.message)` to the
options: every refusal then says why, and its message what to change. A 503
for every request means the API cannot fetch `jwksUri` (the first request
fetches it, whatever its token).

**To try it on your machine,** run the issuer and the API as two servers
(Hono: `serve({ fetch: app.fetch, port })` from `@hono/node-server`;
Express: `app.listen(port)`), serve `jwksRoute()` at
`/.well-known/jwks.json` of the issuer's server, and use its local URL as
`issuer` in `createIssuer` and as `issuer` and `jwksUri` in `requireAuth`,
such as `http://localhost:3001` and `http://localhost:3001/.well-known/jwks.json`:
plain http is accepted for `localhost`, `127.0.0.0/8` and `[::1]` only.
Then send `Authorization: Bearer <await tokenFor("user-123")>` to the API.
To test routes without running an issuer at all, build the middleware
from its options and see
[`latticegate/testing`](#latticegatetesting-test-protected-routes-without-an-identity-provider).

Do not hand these tokens to page JavaScript, and never put one in a cookie:
an ML-DSA-65 token is about 4.7 KB and browsers only have to keep 4096 bytes
per cookie. Keep the token on the server and give the browser an opaque
session cookie ([`latticegate/session`](#latticegatesession-opaque-session-cookies)).
[`examples/tanstack-start-auth`](https://github.com/BetaBots-LLC/latticegate/tree/main/examples/tanstack-start-auth) is the
whole flow.

## Keep your identity provider, make everything behind it post-quantum

Clerk, Auth0, Supabase Auth, Okta and Microsoft Entra sign their access
tokens with RS256 or ES256, and their customers cannot change that. You do
not have to leave them. `latticegate/exchange` verifies the provider's token
once, at your edge, and exchanges it for a short-lived ML-DSA access token
for one of your services (an OAuth 2.0 token exchange,
[RFC 8693](https://www.rfc-editor.org/rfc/rfc8693)). Every service behind the
edge then accepts post-quantum tokens only, with the `requireAuth` of the
previous section.

> [!important] What stays classical
> The provider's sign-in and the provider's token are still RS256 or ES256.
> Anyone who can forge the provider's signature (with a large quantum
> computer, or with the provider's private key) gets a token that the
> exchange will exchange, and so reaches your services. The exchange does not
> make your login post-quantum. It moves every hop behind it to ML-DSA today,
> and it is the one place to change when your provider signs with ML-DSA.
> Every token it mints records where it came from in its
> `latticegate_upstream` claim, such as `{"iss": "https://clerk.example.com", "alg": "RS256"}`,
> so a service can tell it apart from a token an ML-DSA issuer signed
> directly.

No option turns a signature, issuer, audience or time check off: the
provider's algorithm, issuer, key set and audience rule come from a preset
(`clerk`, `auth0`, `supabase`, `workos`, `firebase`, `cognito`, `entra`,
`okta`, `keycloak`, or `oidc` for any other provider), never from the token; `none`, HMAC and keys named in the token are refused, and RSA keys
under 2048 bits are never used; tokens their provider restricted
(sender-constrained, ID tokens for a client) are refused rather than unbound; when someone
acts for the user (an impersonation), the minted token says so (`act`); a
minted token lives five minutes (at most a day, with `expiresIn`) and never
outlives the provider's token; it carries the provider token's `sub` and
nothing else unless you map more, is for exactly one of your services, and
grants no scope unless you allow it. Three options admit kinds of tokens
refused by default, and their names say so: `allowClientCredentials`
(machine tokens of Auth0, Amazon Cognito, Microsoft Entra ID and Okta),
`allowAnonymous` (anonymous users of Supabase and Firebase) and
`allowUntypedTokens` (`oidc` providers whose access tokens have no `typ`).

**1. Make the exchange's signing key** with the command of step 1 above, and
keep it in your secret manager as `EXCHANGE_PRIVATE_JWK` (the command names
its file `issuer.jwk` and suggests `ISSUER_PRIVATE_JWK`: the exchange is
the issuer of your services' tokens, under this name).

**2. Exchange Clerk session tokens at your edge:**

<!-- tested: examples/kit/exchange-clerk.ts -->
```ts
import { Hono } from "hono";
import { clerk, createTokenExchange } from "latticegate/exchange";

export const tokens = createTokenExchange({
  upstream: clerk({
    frontendApi: "https://clerk.example.com", // your Frontend API URL (Clerk Dashboard, API keys)
    authorizedParties: ["https://app.example.com"], // the origins of your app
  }),
  issuer: "https://edge.example.com", // the iss of the post-quantum tokens it mints
  key: process.env.EXCHANGE_PRIVATE_JWK, // an ML-DSA private JWK, made as in step 1 above
  audiences: ["orders-api"], // the services it mints tokens for
});

export const edge = new Hono()
  .post("/oauth/token", (c) => tokens.handler(c.req.raw)) // the RFC 8693 token endpoint
  .get("/.well-known/jwks.json", () => tokens.jwksResponse()); // the keys your services fetch
```

The Clerk preset accepts session tokens of your instance only: RS256, `iss`
your Frontend API URL, `azp` (the origin that requested the token) one of
`authorizedParties`, with an active session. A token without `azp`, a
JWT-template token and a session that is still pending are refused.

**3. Protect your services** as in
[Protect an API in five minutes](#protect-an-api-in-five-minutes), with the
exchange as their issuer:

<!-- tested: examples/kit/exchange-service.ts -->
```ts
import { Hono } from "hono";
import { requireAuth } from "latticegate/hono";

// Unchanged from "Protect an API in five minutes": the exchange is your services' issuer.
export const orders = new Hono()
  .use(
    "/api/*",
    requireAuth({
      issuer: "https://edge.example.com",
      audience: "orders-api",
      jwksUri: "https://edge.example.com/.well-known/jwks.json",
    }),
  )
  .get("/api/orders", (c) => c.json({ user: c.get("auth").claims.sub }));
```

**4. Call a service.** Server code that receives Clerk's session token (in
`Authorization: Bearer` from the browser, or in the `__session` cookie)
exchanges it and calls the service with the post-quantum token:

<!-- tested: examples/kit/exchange-call.ts -->
```ts
import { tokens } from "./exchange-clerk.js";

// Server code that received Clerk's session token (Authorization: Bearer from the browser,
// or the __session cookie) exchanges it, and calls the service with the ML-DSA token.
export async function listOrders(clerkSessionToken: string): Promise<Response> {
  const { accessToken } = await tokens.exchange(clerkSessionToken, { audience: "orders-api" });
  return fetch("https://orders.internal.example.com/api/orders", {
    headers: { authorization: `Bearer ${accessToken}` },
  });
}
```

From another process, the same exchange is one RFC 8693 request to the
edge (the body is one line, wrapped here):

```http
POST /oauth/token HTTP/1.1
Host: edge.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&subject_token=eyJhbGciOiJSUzI1NiIs…
  &subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token&audience=orders-api
```

```http
HTTP/1.1 200 OK
Content-Type: application/json; charset=utf-8
Cache-Control: no-store
Pragma: no-cache

{"access_token":"eyJhbGciOiJNTC1EU0EtNjUi…","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":53}
```

Clerk session tokens live 60 seconds, and a minted token never outlives the
token it was exchanged for: exchange once per request, or reuse the minted
token until shortly before `expires_in`. As with every ML-DSA token, keep it
on the server; never hand it to page JavaScript. Auth0 and Supabase work the
same way with their presets
([recipes](https://latticegate.dev/docs/recipes)); the options, every check and how
each failure is answered are in the reference,
[`latticegate/exchange`](#latticegateexchange-exchange-provider-tokens-for-post-quantum-tokens).

## Five-minute tour

Issue a post-quantum token on your auth server and verify it in your API.
This is [`examples/quickstart.ts`](examples/quickstart.ts), which runs as is.

```ts
import { jwk, jwt } from "latticegate";

// 1. Once: make a signing key. Keep the private JWK in your secret manager
//    (JSON.stringify it); give the public JWK to your APIs.
const privateKey = await jwk.generate(); // ML-DSA-65
const publicKey = await jwk.toPublic(privateKey);

// 2. Auth server: issue a token. It expires after five minutes by default.
const token = await jwt.sign(
  { iss: "https://id.example.com", sub: "user-123", aud: "orders-api" },
  privateKey,
);

// 3. API: verify it. The algorithm allow-list, the issuer and the audience
//    are required; there is no default to forget.
const { claims } = await jwt.verify(token, publicKey, {
  algorithms: ["ML-DSA-65"],
  issuer: "https://id.example.com",
  audience: "orders-api",
});
console.log(claims.sub); // "user-123"
```

Everything you did not choose is a safe default: ML-DSA-65 (the default of
the `pq-web` and `nist-default` profiles), hedged signing with fresh
randomness from `crypto.getRandomValues`, the 32-byte seed as the private
key, a key ID that is the key's RFC 9964 thumbprint, a five-minute lifetime,
and a verifier that never uses keys named or embedded in the token.

When something is wrong, the error says what to change:

```ts
import { LatticegateError } from "latticegate";

try {
  await jwt.verify(token, publicKey, { algorithms: ["ML-DSA-65"], issuer: "https://id.example.com", audience: "billing" });
} catch (error) {
  if (error instanceof LatticegateError && error.code === "ERR_JWT_AUDIENCE_MISMATCH") {
    // "token is not intended for this audience: none of its aud values is in the audience option"
  }
}
```

**Will the token fit?** Post-quantum signatures are large: an ML-DSA-65 JWT
is about 4.7 KB, more than the 4096 bytes browsers must store per cookie.
Check before you ship:

```ts
import { policy } from "latticegate";

const budget = await policy.tokenBudget("pq-web", { claims, transport: "cookie" });
budget.fits; // false
budget.findings[0]?.explanation;
// "4709 bytes with ML-DSA-65 exceeds 4096 by 613 bytes: Browsers are only required to
//  store cookies up to this size; a larger cookie may be dropped without any error."
```

Put an opaque session ID in the cookie and keep the token on the server, or
send the token in an `Authorization: Bearer` header.

**Lower level**: sign bytes with a context, or agree on a shared secret.

```ts
import { mldsa, mlkem } from "latticegate";

const keys = await mldsa.generateKeyPair("ML-DSA-65");
const signature = await mldsa.sign("ML-DSA-65", keys.privateKey, "approve payment 42", { context: "my-app/v1" });
await mldsa.verify("ML-DSA-65", keys.publicKey, "approve payment 42", signature, { context: "my-app/v1" });
// resolves to true, or rejects with ERR_SIGNATURE_INVALID: never false

const receiver = await mlkem.generateKeyPair("ML-KEM-768");
const { ciphertext, sharedSecret } = await mlkem.encapsulate("ML-KEM-768", receiver.publicKey);
const same = await mlkem.decapsulate("ML-KEM-768", receiver.privateKey, ciphertext); // equals sharedSecret
```

## Do you need post-quantum cryptography in the frontend?

Usually not, and the first steps are on the server.

| You want to | Do this | Frontend PQC? |
| --- | --- | --- |
| Protect traffic between browsers and your servers from "harvest now, decrypt later" | Turn on hybrid key exchange (`X25519MLKEM768`) in TLS on your servers, load balancers and CDN. Chrome, Edge, Firefox and Safari 26 already offer it. | **No** |
| Make your login tokens post-quantum | Sign tokens on the server with `createIssuer` (`latticegate/issuer`), verify them on the server with `requireAuth` from your framework's adapter (or `createAuthenticator`), and give the browser an opaque session cookie (`createSessionManager`, `latticegate/session`). | **No**: this package, on the server |
| Check a token in the browser | Only as a convenience: the server must verify anyway. | Rarely |
| Sign in the browser (document signing, transaction approval, device-bound requests) | ML-DSA in the client, with the key stored as well as the platform allows (see below). | **Yes** |
| End-to-end encryption, where the server must not read the data | ML-KEM (ideally in a hybrid) in the client. | **Yes** |
| Post-quantum passkeys or WebAuthn | Not possible yet: authenticators do not offer ML-DSA. | Not yet |

Long-term private keys belong on a server or in a platform authenticator
(Secure Enclave, Android Keystore, a hardware security module). A key in a
web page is only as safe as every script that runs in that page.

## API reference

```ts
import { mldsa, mlkem, jwt, jwk, policy, info, init, LatticegateError } from "latticegate";
```

All byte strings are `Uint8Array` (a Node.js `Buffer` is one). Messages and
contexts may also be strings, which are encoded as UTF-8. Private keys are
always **seeds**: 32 bytes for ML-DSA, 64 for ML-KEM, the format of RFC 9964
JWKs and of WebCrypto's `raw-seed`. Expanded private keys (2,560 to 4,896
bytes for ML-DSA, as some libraries export them) are refused with a message
that says so.

### `mldsa`: signatures (FIPS 204)

| Function | Returns |
| --- | --- |
| `mldsa.generateKeyPair(algorithm = "ML-DSA-65")` | `{ algorithm, publicKey, privateKey }` |
| `mldsa.getPublicKey(algorithm, privateKey)` | `publicKey` |
| `mldsa.sign(algorithm, privateKey, message, { context? })` | `signature` (hedged: two signatures of one message differ; both verify) |
| `mldsa.verify(algorithm, publicKey, message, signature, { context? })` | `true`; rejects with `ERR_SIGNATURE_INVALID` if the signature does not verify |
| `mldsa.algorithms`, `mldsa.defaultAlgorithm`, `mldsa.sizes` | constants |

`algorithm` is `"ML-DSA-44"`, `"ML-DSA-65"` or `"ML-DSA-87"` (CNSA 2.0). The
`context` (at most 255 bytes) binds a signature to one use of a key: a
signature verifies only with the context it was made with; a misspelt
option name (`ctx`) is refused rather than read as "no context".

`verify` never resolves to `false`. It resolves to `true`, or rejects with
`ERR_SIGNATURE_INVALID` (kind `signature`) for any signature that does not
verify, and with another code for arguments that cannot be right (unknown
algorithm, public key of the wrong length, context over 255 bytes). So
`await mldsa.verify(...)` on its own is an assertion, like `jwt.verify`, and
an unchecked result cannot let a forgery through:

```ts
try {
  await mldsa.verify("ML-DSA-65", publicKey, message, signature);
} catch (error) {
  if (error instanceof LatticegateError && error.code === "ERR_SIGNATURE_INVALID") return reject();
  throw error;
}
```

> [!warning]
> Remember the `await`. `if (mldsa.verify(...))` tests a Promise, which is
> always truthy, so that branch runs for every signature (and the rejection
> surfaces later as an unhandled rejection). No asynchronous function can
> prevent this at run time. TypeScript reports it (TS2801) only with
> `strictNullChecks`, which `strict` turns on; in JavaScript, or in
> TypeScript without `strict`, use a linter rule such as typescript-eslint's
> `no-misused-promises`.

### `mlkem`: key encapsulation (FIPS 203)

| Function | Returns |
| --- | --- |
| `mlkem.generateKeyPair(algorithm = "ML-KEM-768")` | `{ algorithm, publicKey, privateKey }` |
| `mlkem.getPublicKey(algorithm, privateKey)` | `publicKey` |
| `mlkem.encapsulate(algorithm, publicKey)` | `{ ciphertext, sharedSecret }` |
| `mlkem.decapsulate(algorithm, privateKey, ciphertext)` | `sharedSecret` (32 bytes) |
| `mlkem.algorithms`, `mlkem.defaultAlgorithm`, `mlkem.sizes` | constants |

`algorithm` is `"ML-KEM-512"`, `"ML-KEM-768"` (NIST's recommended default)
or `"ML-KEM-1024"` (CNSA 2.0). `encapsulate` checks the public key first
(FIPS 203, Section 7.2) and rejects a bad one with `ERR_INVALID_PUBLIC_KEY`.
A ciphertext modified in transit does not make `decapsulate` fail: it
yields an unrelated secret (implicit rejection), so authenticate what you
derive from it. Derive keys from the shared secret with a KDF (HKDF) and use
an AEAD cipher; prefer a fresh key pair per exchange where the protocol
allows it.

### `jwk`: ML-DSA keys as JSON Web Keys (RFC 9964 `AKP`)

| Function | Returns |
| --- | --- |
| `jwk.generate(algorithm = "ML-DSA-65")` | private JWK `{ kty: "AKP", alg, kid, pub, priv }` |
| `jwk.toPublic(privateJwk)` | public JWK `{ kty, alg, kid, pub }` |
| `jwk.thumbprint(jwk)` | the RFC 7638 thumbprint (RFC 9964, Section 6) |
| `jwk.keySet(publicJwks)` | `{ keys: [...] }` for your `jwks_uri`; private keys are refused |
| `jwk.fromKeyPair({ algorithm, privateKey, publicKey? }, { kid? })` | private JWK of a raw key pair |
| `jwk.fromPublicKey(algorithm, publicKey, { kid? })` | public JWK of a raw public key |
| `jwk.toKeyPair(privateJwk)` | `{ algorithm, publicKey, privateKey, kid }` |
| `jwk.toPublicKey(publicJwk)` | `{ algorithm, publicKey, kid }` |

JWKs can be passed as objects or JSON text. Imports check everything RFC
9964 allows: `alg` required and an ML-DSA name, `pub` of the exact length,
`priv` exactly the 32-byte seed, `pub` matching `priv` (Section 7.4), no
members of other key types, `use` and `key_ops` consistent.

### `jwt`: tokens

```ts
jwt.sign(claims, privateJwk, { expiresIn?, type?, currentDate? }): Promise<string>
jwt.verify(token, publicKeys, options): Promise<{ claims, header, algorithm, postQuantum, issuer, keyId }>
```

`jwt.sign` adds `iat` and `exp` (`expiresIn` seconds later; default 300, at
most 86,400) unless the claims set `exp`, and uses the header
`{"alg", "kid", "typ": "JWT"}` (`type: "at+jwt"` for OAuth access tokens).
Times are seconds since 1970, not milliseconds; a millisecond value is
refused.

`jwt.verify` takes the issuer's public JWK, an array of them, its JWK Set,
or a remote JWK Set from [`latticegate/jwks`](#latticegatejwks-remote-jwk-sets)
(fetched, cached and refreshed for you), and these options:

| Option | Required | Meaning |
| --- | --- | --- |
| `algorithms` | yes | The algorithms you accept, e.g. `["ML-DSA-65"]`. No default. `none` and HMAC are never accepted. |
| `issuer` | yes | The `iss` your identity provider uses. |
| `audience` | yes, or `anyAudience: true` | The `aud` value(s) that name this service. `anyAudience` is for an issuer that issues tokens for this service alone; the two exclude each other. |
| `clockTolerance` | no | Clock skew in seconds, default 60, at most 600. |
| `maxTokenLength` | no | Bytes, default 16,384; checked before any work. |
| `typ` | no | Require this `typ` header, e.g. `"at+jwt"` (RFC 8725, Section 3.11). |
| `currentDate` | no | The time to check against (tests, replays). |
| `claims` | no | A Standard Schema of the claims (zod, valibot, arktype, ...), run last; the result's `claims` then have its output type. See [Typed claims](#typed-claims). |

Any other option is refused with `ERR_CONFIGURATION`, so that a check you
asked for can never be skipped silently. Options of other JWT libraries that
this one does not implement (`subject`, `maxTokenAge`, `requiredClaims`)
get a message saying what to do instead: compare `claims.sub` or
`claims.iat` yourself after `verify` resolves, and describe any claim you
need beyond `exp`, `iss` and `aud`, which are always required, in a
`claims` schema. A misspelt name
(`clockTolerence`) gets the closest correct one. `jwt.sign` refuses unknown
options the same way, with `ERR_INVALID_ARGUMENT`.

Checks run in this order, and the first failure decides the error code:
length; three canonical base64url parts; header (`alg` in `algorithms`,
`crit`, `b64`, `typ`); claims JSON (no duplicate names); `iss` equals
`issuer`; the key, chosen only among the keys you passed whose own
algorithm equals `alg`, by `kid` if present (keys named or embedded in the
token, `jwk`, `jku`, `x5u`, are never used); the signature (empty context,
RFC 9964, Section 5); `exp` (required), `nbf`, `iat` not in the future;
`aud`; a `latticegate_test_token` claim (`ERR_JWT_TEST_TOKEN`: only the
keys of a test issuer's `authenticatorOptions()` accept one); last, the
`claims` schema (`ERR_JWT_CLAIMS_REJECTED`).

### `policy`: profiles and size budgets

```ts
policy.check(profile, algorithm, use, { date? }): Promise<PolicyDecision>
policy.tokenBudget(profile, token, { date? }): Promise<TokenBudget>
policy.describe(profile): Promise<ProfileSummary>
policy.profiles // ["cnsa2-strict", "cnsa2-transitional", "nist-default", "eu-hybrid", "pq-web", "compat"]
```

`profile` is a built-in name or `{ toml: "..." }` for your own profile file
(format in [docs/profiles.md](https://latticegate.dev/docs/reference/profiles)). `use` is `"sign"`,
`"verify"` or `"key-establishment"`. Decisions are `allowed`, `deprecated`
(still accepted, with the last day in `until`) or `denied`, with a `reason`,
whether the algorithm is quantum-vulnerable, and the published sources
(`basis`) behind the rule. Every query takes a date (default today, UTC), so
you can ask today what breaks in 2031:

```ts
await policy.check("nist-default", "ES256", "verify", { date: "2031-06-01" });
// { decision: "deprecated", until: "2035-12-31", quantum: "vulnerable", basis: [NIST IR 8547, ...], ... }
```

`tokenBudget` takes `{ claims }` (or `{ payloadBytes }`), `transport`
(`"bearer"` by default, `"dpop"` or `"cookie"`) and optional header and
request sizes, computes the worst case over every algorithm the profile
accepts, and checks it against documented limits (the RFC 6265 cookie
floor, nginx, Apache httpd, Node.js, HAProxy, Envoy, AWS, Cloudflare,
HTTP/2) and the profile's own maximum. Its sizes are exact for tokens made
by `jwt.sign`.

The profiles are the latticegate project's reading of published guidance.
Adopting one does not make a product compliant with, approved under, or
certified against any of the documents they cite.

### `info()`, `init()` and errors

`info()` resolves to `{ backend, crypto, primitives, implementation:
"latticegate-rust", maturity: "experimental — unaudited", audited: false,
validated: false, constantTime: false, version, coreVersion, algorithms,
components, warnings }`. `primitives` says, per parameter set (`"ML-DSA-44"`
… `"ML-KEM-1024"`), where it runs and why: `{ path, implementation, reason,
contexts?, selfTest? }`, `path` being `"runtime"` (the JavaScript runtime's
own implementation, after it passed a known-answer self-test), `"wasm"`
(latticegate's Rust core compiled to WebAssembly) or `"none"` (forced to a
runtime that cannot run it); `backend` sums that up as `"wasm"`, `"runtime"`,
`"none"` or `"mixed"`, and `crypto` is the setting that chose it.
`implementation` names the code compiled to WebAssembly, which runs
everything else (tokens, keys, policy). Calling `info()` runs the self-tests
not yet run. Show the `warnings` to whoever decides to use this package.

`init(source?)` loads the WebAssembly module now instead of on first use;
pass a `URL`, the bytes, a `Response` or a compiled `WebAssembly.Module` if
you serve the file yourself (`latticegate/latticegate.wasm` is exported for
that). `init({ crypto, wasm })` also chooses where ML-DSA and ML-KEM run:
`"auto"` (the default), `"wasm"` or `"runtime"`; see
[The runtime's own ML-DSA and ML-KEM](#the-runtimes-own-ml-dsa-and-ml-kem).

Every rejection is a `LatticegateError` with a stable `code` and a `kind`
(`argument`, `configuration`, `key`, `malformed`, `policy`, `signature`,
`request`, `unavailable`, `client`, `random`, `runtime`, `internal`), including for values JSON cannot represent
(a `BigInt` claim, a cycle) and for option names a function does not
implement. Match on `code`; messages may improve. Every error also has
`docs`, the URL of its code's entry in the
[error reference](https://latticegate.dev/docs/reference/errors)
(what it means, the likely cause, what to change), built from the code:
`error.docs` of an expired token is
`https://latticegate.dev/docs/reference/errors#err_jwt_expired`.
The message and `toString()` do not include it; log it next to the code.

| Codes | When |
| --- | --- |
| `ERR_INVALID_ARGUMENT`, `ERR_INVALID_LENGTH`, `ERR_UNKNOWN_ALGORITHM`, `ERR_WRONG_ALGORITHM_KIND`, `ERR_ALGORITHM_NOT_ENABLED`, `ERR_CONTEXT_TOO_LONG` | A value passed in cannot be right, or an option name is not one the function supports. Unknown names come with a suggestion, the same as the Rust API's and the CLI's (`"mldsa65"`: did you mean `"ML-DSA-65"`?); none for a name as close to two algorithms (`"ML-DSA-64"`) or for `HS256` and `ES256K`. |
| `ERR_CONFIGURATION` | Options are missing, unknown, or contradict each other (also static keys that no accepted algorithm fits). Also: `LATTICEGATE_CRYPTO` has a value other than `auto`, `wasm` or `runtime`; `runtime` is forced and the runtime cannot make the call (a parameter set it lacks or that failed its self-test, a context it cannot pass, a private JWK it cannot be given without WebAssembly, a call it threw on; the message says why); or `init({ crypto })` comes after the first operation with another value. |
| `ERR_COOKIE_TOO_LARGE` | Kind `configuration` (`latticegate/session`): the session cookie would exceed the 4096 bytes browsers must keep. |
| `ERR_SESSION_GONE` | Kind `policy` (`latticegate/session`): `update` or `rotate` of a session that has ended (destroyed, rotated, expired) meanwhile; nothing was changed. Answer with `clearCookie` and a new sign-in. |
| `ERR_INVALID_PUBLIC_KEY`, `ERR_INVALID_PRIVATE_KEY`, `ERR_UNEXPECTED_ALGORITHM`, `ERR_JWK_INVALID` | A key could not be imported. |
| `ERR_JWT_TOO_LARGE`, `ERR_JWT_MALFORMED`, `ERR_JWT_INVALID_CLAIM` | Kind `malformed`: the token is not well formed (`ERR_JWT_TOO_LARGE` also for an `Authorization` value over 16,448 characters). |
| `ERR_JWT_ALGORITHM_NOT_ALLOWED`, `ERR_JWT_CRITICAL_HEADER`, `ERR_JWT_UNENCODED_PAYLOAD`, `ERR_JWT_TYPE_MISMATCH`, `ERR_JWT_MISSING_CLAIM`, `ERR_JWT_UNKNOWN_ISSUER`, `ERR_JWT_KEY_NOT_FOUND`, `ERR_JWT_AMBIGUOUS_KEY`, `ERR_JWT_EXPIRED`, `ERR_JWT_NOT_YET_VALID`, `ERR_JWT_ISSUED_IN_FUTURE`, `ERR_JWT_AUDIENCE_MISMATCH` | Kind `policy`: a well-formed token your options reject. |
| `ERR_JWT_CLAIMS_REJECTED` | Kind `policy`: a valid token whose claims your `claims` schema refuses; answered 401 `invalid_token`. The message names the paths, never the values. |
| `ERR_JWT_TEST_TOKEN` | Kind `policy`: a token of `latticegate/testing` (it carries `latticegate_test_token`) at a verifier not built from that test issuer's `authenticatorOptions()`; answered 401 `invalid_token`. A test issuer reached a real verifier: remove it. |
| `ERR_INSUFFICIENT_SCOPE` | Kind `policy` (`latticegate/auth`): a valid token without a required scope; answered 403. |
| `ERR_BEARER_MISSING`, `ERR_BEARER_MULTIPLE`, `ERR_BEARER_MALFORMED` | Kind `request` (`latticegate/auth`): no bearer token (401), or more than one, or a malformed `Authorization` header (400). Nothing was verified. |
| `ERR_JWKS_UNAVAILABLE`, `ERR_JWKS_INVALID` | Kind `unavailable` (`latticegate/jwks`): the issuer's JWK Set cannot be fetched or used; answered 503. Nothing about the token was decided. |
| `ERR_EXCHANGE_REQUEST`, `ERR_EXCHANGE_GRANT_TYPE` | Kind `request` (`latticegate/exchange`): not a valid RFC 8693 token-exchange request (`invalid_request`, `unsupported_grant_type`). Nothing was verified. |
| `ERR_EXCHANGE_TARGET`, `ERR_EXCHANGE_SCOPE`, `ERR_EXCHANGE_TOKEN_KIND`, `ERR_EXCHANGE_DENIED` | Kind `policy` (`latticegate/exchange`): an audience or scope your policy does not allow (`invalid_target`, `invalid_scope`), a provider token of a kind the preset refuses, or a subject your `mapClaims` refused (`invalid_request`). |
| `ERR_JWT_SIGNATURE_INVALID`, `ERR_SIGNATURE_INVALID` | Kind `signature`: the only codes that say a token (`jwt.verify`) or a message (`mldsa.verify`) may have been forged or tampered with. |
| `ERR_UNKNOWN_PROFILE`, `ERR_PROFILE_INVALID`, `ERR_TOKEN_BUDGET` | Policy inputs. |
| `ERR_CLIENT_TOKEN_FAILED`, `ERR_CLIENT_REFRESH_FAILED`, `ERR_CLIENT_BODY_NOT_REPLAYABLE`, `ERR_CLIENT_REDIRECT_REFUSED` | Kind `client` (`latticegate/client`): `getToken` or `refresh` failed, a body could not be sent again, or a redirect was refused. The token was sent nowhere it should not go. |
| `ERR_RANDOM_SOURCE` | `crypto.getRandomValues` failed. Nothing was generated; there is no fallback. |
| `ERR_WASM_LOAD` | The module could not be loaded; the message names the likely cause (usually the [CSP](#content-security-policy)). |
| `ERR_PAIRWISE_CONSISTENCY`, `ERR_INTERNAL` | A bug or a hardware fault. Please report it. |

## Auth kit reference

Each part is a subpath of this one package. The frameworks are optional peer
dependencies; the adapters import only types from them, and nothing
framework-specific is loaded by `import "latticegate"`. Every option name is
checked: one the module does not implement is refused (`ERR_CONFIGURATION`),
with the right name when you used another library's.

### `latticegate/auth` and the framework adapters

`createAuthenticator(options)` returns `{ authenticate(request), failure(error), ready() }`.
`authenticate` takes a Fetch `Request` or `Headers`, a Node.js request
(Express's `req`, Fastify's `request.raw`, Koa's `ctx.req`) or a header
object, and resolves to the verified token (`claims`, `header`, `algorithm`,
`keyId`, `issuer`, `postQuantum`, and the granted `scopes`) or rejects with
a `LatticegateError`. `failure(error)` is the HTTP answer for that error,
`{ status, headers, body }`, as in the table above. `ready()` resolves once
the configuration is known to work (the policy profile loaded, static keys
of an accepted algorithm) and rejects with `ERR_CONFIGURATION` otherwise;
`await` it at start-up to fail there rather than answer 500 to every
request. Such a failure is also passed to `onError` (with `request`
undefined) as soon as the authenticator is created, and `algorithms` that
the static keys can never satisfy throw at once. The adapters are those
calls, and each returned middleware has the same `ready()`:

| Import | Use | The verified token |
| --- | --- | --- |
| `latticegate/hono` | `app.use(path, requireAuth(options))` | `c.get("auth")`, typed |
| `latticegate/express` | `app.use(path, requireAuth(options))`, Express 5 or 4 | `req.auth` (added to Express's `Request` type); typed claims with `auth.from(req)` |
| `latticegate/fastify` | `{ onRequest: requireAuth(options) }` on a route, or `await app.register(authPlugin, options)` (or `await app.register(auth.plugin)` with `const auth = requireAuth(options)`) for every route of a scope (registration fails on a configuration that would refuse every request); either way the hook runs in `onRequest`, before Fastify reads and parses the body. `{ preHandler: auth }`, as written for 0.1, still compiles and protects the route, but runs after body parsing: a request without a token and with a body Fastify cannot parse gets 415 or 400, not 401 | `request.auth`; typed claims with `auth.from(request)` |
| `latticegate/tanstack-start` | `createMiddleware().server(requireAuth(options))` on server routes (`server.middleware`) and server functions (`.middleware([auth])`); `runRequestMiddleware(middleware, request, handler)` runs it in tests | `context.auth`, typed |
| `latticegate/koa` | `app.use(requireAuth(options))`, Koa 3 or 2: the middleware after it runs only for a verified request | `ctx.state.auth`, typed in middleware chained after it (`app.use(auth).use(...)`); typed claims anywhere with `auth.from(ctx)` |
| `latticegate/elysia` | `.onRequest(auth.onRequest).derive(auth)` with `const auth = requireAuth(options)`, the recommended form for routes that take a body: the hook refuses before Elysia parses anything, and `derive` gives the routes registered after it the token the hook verified (or verifies the request itself where the hook did not run). Elysia runs `onRequest` for every request of the app, before routing, wherever it is added (a plugin included) and for routes registered before it; to check only some paths, call it for them from an `async` function (Elysia awaits an `onRequest` hook only when it takes it for asynchronous): `.onRequest(async (context) => { if (new URL(context.request.url).pathname.startsWith("/api/")) return auth.onRequest(context); })`. The `derive` form alone, `.derive(requireAuth(options))`, covers the routes after it on that instance (Elysia's scopes apply: `.derive({ as: "scoped" }, auth)` in a plugin) and answers before validation and the handler, but Elysia parses the body before `derive` on a route that reads it or has a schema for it, so there a request without a token and with JSON that does not parse gets Elysia's 400 | `auth` in the handler's context, typed |
| `latticegate/nestjs` | `app.useGlobalGuards(auth)`, or `@UseGuards(auth)` on a controller or a handler, with `const auth = requireAuth(options)`, on the Express or the Fastify platform; the guard answers a refusal itself and returns `false`, so a catch-all exception filter of your own must leave a response that was already sent alone, as Nest's own does. For routes that take a body, also `app.use(auth.middleware)` (or `app.use("/api", auth.middleware)`) in `main.ts`, before `app.listen()`: it refuses before the platform parses the body, and the guard takes the token it verified (a route with the guard where it did not run is verified by the guard). In a module, `consumer.apply(auth.middleware)` runs before parsing on Fastify, but on Express after Nest's body parsers. With CORS, call `app.enableCors()` before it. The guard form alone runs after the platform parsed the body, so there a request without a token whose body does not parse gets the platform's 415 or 400 (Fastify; Express: 400 for JSON only) | `request.auth` (added to Express's `Request` type); typed claims with `auth.from(req)` |
| `latticegate/sveltekit` | `export const handle = requireAuth(options)` in `src/hooks.server.ts`, or in SvelteKit's `sequence(...)`; SvelteKit 3. `requireAuth(options).under("/api")` is the hook for `/api` and the routes below it only (by the matched route, not by `event.url.pathname` as the client wrote it), and for every remote function call a client makes. The hook answers a refusal itself, before any route, `load` or form action. In production SvelteKit's CSRF check answers a `POST`, `PUT`, `PATCH` or `DELETE` without a `Content-Type` from another origin (403) before any hook; behind adapter-node it reads `event.platform.req`, so two `Authorization` fields are refused | `event.locals.auth` (added to `App.Locals`); typed claims with `auth.from(event)` |
| `latticegate/h3` | `app.use(auth)` (H3 2, Nitro 3), `app.use(defineEventHandler(auth))` (H3 1), `export default defineEventHandler(auth)` in a Nitro or Nuxt `server/middleware/` file, or `defineEventHandler(auth.protect((event, token) => ...))` around one handler (a Nitro or Nuxt server route), with `const auth = requireAuth(options)` | `event.context.auth`; typed with `auth.from(event)`, or `token`, the second argument of `auth.protect`'s handler |
| `latticegate/astro` | `export const onRequest = requireAuth(options)` in `src/middleware.ts`, or in Astro's `sequence(...)`; Astro 7, routes rendered on demand. `requireAuth(options).under("/api")` is the middleware for `/api` and the routes below it only (by the matched route as well as the path; actions and server islands have paths of their own). Where Astro's route cache is on, it is turned off for a request that is asked for a token, and the fields it stores by are taken off the answer (the section below says what that does not cover). On Node.js, Astro builds the request from Node's `req.headers`, which keeps only the first of two `Authorization` fields | `context.locals.auth` (added to `App.Locals`); typed claims with `auth.from(context)` |
| `latticegate/react-router` | `auth.protect((args, token) => ...)` as a route's `loader` or `action`, or `export const middleware = [auth.middleware]` for a route and its children, with `const auth = requireAuth(options)`; React Router 8, framework mode. `protect` throws the refusal (a resource route sends it as it is; a page route shows its `ErrorBoundary`); the middleware returns it | `token`, the second argument of `protect`'s function, typed; behind the middleware, `auth.from(context)`, typed (`context.get(auth.context)`) |

| Option | Default | Meaning |
| --- | --- | --- |
| `issuer` | required | The `iss` of your tokens. |
| `audience` | required, or `anyAudience: true` | The `aud` value(s) that name this API. `anyAudience` only if the issuer issues tokens for this API alone. |
| `jwksUri` or `keys` | one is required | The issuer's JWK Set URL (a [remote set](#latticegatejwks-remote-jwk-sets) with its defaults), or the keys: a public JWK, several, a JWK Set, or a remote set you made. Private keys are refused. |
| `algorithms` or `profile` | the `pq-web` profile | Without either, the ML-DSA algorithms that `policy.describe("pq-web")` lists and `policy.check("pq-web", algorithm, "verify")` permits on the current date: today `["ML-DSA-44", "ML-DSA-65"]`. `profile: "cnsa2-strict"` gives `["ML-DSA-87"]`; a profile is re-evaluated each UTC day. Classical algorithms, HMAC and `none` are refused in `algorithms`. |
| `typ` | `"at+jwt"` | The required `typ` header (RFC 8725, Section 3.11). |
| `clockTolerance` | 60 | Seconds of clock skew, at most 600. |
| `scopes` | none | Scopes the token's `scope` claim (one space-separated string, RFC 9068) must all grant; otherwise 403. With `scopes`, a `scope` claim that is not a string is an invalid token (401). |
| `onError` | none | `(error, request) => void`, called with every refusal before it is answered, and with `request` undefined when a refetch of a `jwksUri` set fails while the cached set is still in use. Its own exceptions are ignored. |
| `claims` | none | A Standard Schema of the claims your routes rely on (zod, valibot, arktype, ...): a token whose claims it refuses is answered 401; `claims` then have its output type. See [Typed claims](#typed-claims). |

The bearer token is read from the `Authorization` header only (RFC 6750,
Section 2.1), never from a query parameter, a cookie or the body, with the
rules of `latticegate-tower`: the field holds visible ASCII, spaces and tabs
only; the scheme is matched case-insensitively; then one or more spaces (not
a tab); then exactly one token of `b64token` characters with `=` only at the
end. A Fetch `Headers` joins two header fields with `", "`, so a second
Bearer credential is recognized there too; Node.js keeps only the first
`Authorization` header in `req.headers`, so the Express, Fastify, Koa and
NestJS adapters read `headersDistinct`.

#### Typed claims

Give `claims` a schema of the claims your routes rely on, from any library
that implements [Standard Schema](https://standardschema.dev) (zod 3.24 and
later, valibot 1.0 and later, arktype 2.0 and later; nothing is installed
for it). The verified token's `claims` then have the schema's output type,
and a token whose claims do not match is refused like any invalid token:

<!-- tested: examples/kit/typed-claims.ts -->
```ts
import { Hono } from "hono";
import { requireAuth } from "latticegate/hono";
import { z } from "zod";

// The claims this API relies on, beyond those every verified token has (iss, sub, aud, exp, ...).
const Claims = z.object({
  orgId: z.string(),
  roles: z.array(z.enum(["admin", "member"])),
});

export const app = new Hono()
  .use(
    "/api/*",
    requireAuth({
      issuer: "https://id.example.com",
      audience: "orders-api",
      jwksUri: "https://id.example.com/.well-known/jwks.json",
      claims: Claims, // a token without a valid orgId and roles is answered 401
    }),
  )
  .get("/api/orders", (c) => {
    const { orgId, roles, sub } = c.get("auth").claims; // string, ("admin" | "member")[], string | undefined
    return c.json({ orgId, admin: roles.includes("admin"), user: sub });
  });
```

- **When it runs:** after every check of the token has passed (signature,
  issuer, audience, expiry, `typ`) and before the scopes, so a token whose
  claims it refuses is answered 401 `invalid_token`, never 403. `onError`
  gets `ERR_JWT_CLAIMS_REJECTED`, whose message names the paths of the
  schema's issues (`orgId, roles.1`), never the values or the schema's own
  messages, which may quote them.
- **It cannot weaken a check or invent a fact.** The claims the token
  decides are always the token's own: the registered claims (`iss`, `sub`,
  `aud`, `exp`, `nbf`, `iat`, `jti`), `scope`, `client_id`, `act`,
  `may_act`, how and when the user authenticated (`auth_time`, `acr`,
  `amr`), what they may do (`roles`, `groups`, `entitlements`), `azp`,
  `sid`, `cnf`, and this package's `latticegate_upstream` and
  `latticegate_test_token`. For these a schema may require and narrow
  (refuse tokens), never supply or change: an output that changes one, or
  adds one the token lacks (a `.default`, a `.catch`, a coercion), is
  refused with `ERR_CONFIGURATION` (answered 500: the schema is wrong, not
  the token), and an output that leaves one out (zod and valibot drop
  undeclared members) gets it back from the token. Put a transformed value
  under another name: `.transform((c) => ({ ...c, userId: c.sub.toLowerCase() }))`.
  Every other claim is what the schema's output says.
- **Asynchronous schemas** (an async refinement) are supported and awaited
  for at most 5 seconds; a schema that has not answered by then is a
  configuration error (500), never a request left waiting. There is no
  setting: an authentication step that needs longer belongs outside the
  schema.
- **The schema is read once**, `validate` included, when the middleware is
  created; something that is not a Standard Schema is refused then
  (`ERR_CONFIGURATION`). A schema that throws, also from a getter of its
  result, is `ERR_CONFIGURATION`.
- `jwt.verify(token, keys, { ..., claims })` takes the same option.

Hono, TanStack Start and Elysia carry the schema's type to the handler
(`c.get("auth")`, `context.auth`, `auth`), and Koa to the middleware
chained after it. Express, Fastify and NestJS cannot carry a type from
`app.use` (or a hook, or a guard) to the route, so `req.auth` keeps the
general claims type there. The middleware's `from(req)` returns the verified
token with the schema's type, and throws for a request the middleware did
not let through, so a route that is not behind it cannot read claims nobody
verified:

<!-- tested: examples/kit/typed-claims-express.ts -->
```ts
import express from "express";
import { requireAuth } from "latticegate/express";
import { z } from "zod";

const auth = requireAuth({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://id.example.com/.well-known/jwks.json",
  claims: z.object({ orgId: z.string() }),
});

export const app = express();

app.get("/api/orders", auth, (req, res) => {
  // Typed by the schema; throws (a 500) if this route were not behind auth.
  res.json({ orgId: auth.from(req).claims.orgId });
});
```

Fastify: `requireAuth(options).from(request)` in a route with
`{ onRequest: auth }`, or, for every route of a scope,
`await app.register(auth.plugin)` with the same `auth`. Koa:
`auth.from(ctx)`. NestJS: `auth.from(req)`, with the request of `@Req()`,
on either platform. SvelteKit: `auth.from(event)`. H3: `auth.from(event)`,
or the second argument of `auth.protect`'s handler. Astro:
`auth.from(context)` (`auth.from(Astro)` in a page). React Router: the
second argument of `auth.protect`'s function, or `auth.from(context)`
behind `auth.middleware`.

#### Any other framework

`createAuthenticator` takes a Fetch `Request` (or a Node.js request), so it
works wherever one exists: call `auth.authenticate(request)`, keep the
result where the framework keeps per-request data, and answer a refusal with
`auth.failure(error)`, which is `{ status, headers, body }`. Create the
authenticator once, at module scope, not per request. The calls (the
Next.js row checked against its documentation as of 2026-12-05 but not run
in this project's tests); complete code is in the recipe
[Protect an API in any framework](https://latticegate.dev/docs/recipes/any-framework):

| Framework | Where | The request | Keep the result in | Refuse with |
| --- | --- | --- | --- | --- |
| Bun, Deno, Cloudflare Workers | `fetch(request)` | `request` | a local | `return Response.json(body, { status, headers })` |
| Next.js (App Router) | each route handler, `app/**/route.ts` | `request` | a local | `return Response.json(...)` |

These are not subpath exports: two or three lines over `createAuthenticator`
in your own code, with nothing to keep in step with the framework's
releases. With a `claims` schema, the result has its type in each of them.
Hono, Express, Fastify, TanStack Start, Koa, Elysia, NestJS, SvelteKit,
H3 (Nitro, Nuxt), Astro and React Router have the adapters above. To write a reusable adapter of your own and test it with
the requests every adapter here passes, see
[the adapter kit](#the-adapter-kit) and the recipe
[Write an adapter](https://latticegate.dev/docs/recipes/write-an-adapter).

### `latticegate/jwks`: remote JWK Sets

<!-- tested: examples/kit/remote-jwks.ts -->
```ts
import { jwt } from "latticegate";
import { createRemoteJwkSet } from "latticegate/jwks";

const keys = createRemoteJwkSet("https://id.example.com/.well-known/jwks.json");

export async function verifyAccessToken(token: string) {
  const { claims } = await jwt.verify(token, keys, {
    algorithms: ["ML-DSA-65"],
    issuer: "https://id.example.com",
    audience: "orders-api",
    typ: "at+jwt",
  });
  return claims;
}
```

`createRemoteJwkSet(url, options?)` returns a key source that `jwt.verify`
and `createAuthenticator` accept wherever they accept a JWK Set. Creating it
fetches nothing; the first verification does.

- **https only.** `http:` is accepted for exactly `localhost`,
  `127.0.0.0/8` and `[::1]` (not `*.localhost` or `localhost.`, which a
  resolver may send anywhere); for anything else only with
  `dangerouslyAllowHttp: true`. No user name or password in the URL.
  Redirects are refused unless `allowRedirects: true`, and then followed one
  hop at a time (at most 5), each on the configured origin only: never from
  https to http, never to another host or port. Error messages show a URL
  without its query string, which may carry an API key.
- **One fetch at a time.** Concurrent requests share the fetch in flight: 20
  requests at a cold start make one fetch.
- **Cache.** A fetched set is used for `maxAge` seconds (default 300) and
  never longer. During its last part (from `maxAge - min(2 × cooldown,
  maxAge / 2)`, 240 s with the defaults) one request refreshes it and waits
  for that fetch (at most `timeout`) while the others keep using the set, so
  a short outage of the issuer is retried twice before the set expires. If
  the refresh fails, that request is verified with the set only if the set
  is still within `maxAge` when the fetch ends; otherwise it fails closed.
- **Rotation and made-up key IDs.** A token whose key is not in the set makes
  the set be fetched again, then verified once more. Such fetches happen at
  most once per `cooldown` (default 30 s), and fetches that fail count
  toward the cool-down too, so tokens with invented `kid`s or an issuer that
  is down cause at most one fetch every 30 seconds. Tokens from another
  issuer or with an algorithm you do not accept are refused before any key is
  looked up and never cause a refetch. (With no set cached yet, the first
  verification fetches it whatever the token, as `jwt.verify` loads the
  current set before it parses the token.)
- **Fail closed, no stale keys.** A fetch that fails or takes longer than
  `timeout` (default 5 s; the `AbortSignal` passed to `fetch` aborts it), an
  answer other than 200, more than 128 KiB or more than 32 keys, anything but
  a JSON object with a `keys` array, any private or symmetric key material
  (the whole set is then refused: the issuer has published a secret), two
  keys with one `kid`, or a set without a usable ML-DSA key is refused. With
  no current set cached, verification then rejects with
  `ERR_JWKS_UNAVAILABLE` or `ERR_JWKS_INVALID`, which the authenticator
  answers with 503 and a `Retry-After` of the seconds until the next fetch
  attempt. A refetch that fails or is refused never replaces a cached set
  that is still current: tokens of known keys keep verifying, without
  waiting for the refetch, and the failure goes to `onError`. The 128 KiB
  are counted while the body is read, after any decompression the runtime's
  `fetch` does (Node.js, Deno, Bun and Workers decompress gzip and brotli
  transparently), so a compression bomb is cut off there. Keys are never used past
  `maxAge`: a stale-if-error grace would extend the time a key the issuer
  withdrew (a compromised one) is still accepted, by however long an attacker
  can keep the issuer unreachable. If your issuer is often unreachable, raise
  `maxAge`, which bounds that time explicitly. Entries this package cannot
  use (other algorithms such as RSA, EC or OKP, `use: "enc"`, ML-DSA keys
  that do not import, entries that are not objects) are skipped, as
  RFC 7517, Section 5 asks and `latticegate-jose` does.
- **No background work.** Nothing runs between requests: no timers or
  intervals that would keep Node.js alive or outlive a Cloudflare Workers
  request.

Options, all optional: `maxAge` (at most 86,400), `cooldown` (at least 1,
at most 300 and at most `maxAge`), `timeout` (at most `cooldown`), all in
seconds; `allowRedirects`, `dangerouslyAllowHttp`; `onError(error)`, for
refetches that fail or are refused while the cached set is still in use
(`createAuthenticator` with `jwksUri` passes these to its own `onError`
with `request` undefined); `fetch` (default `globalThis.fetch`, looked up at
each fetch); `now` (a clock in milliseconds, for tests). The returned object has `url`, `cooldown` and
`current()`, the set a token would be verified with now.

### Telemetry: OpenTelemetry metrics and spans

<!-- tested: examples/kit/telemetry.ts -->
```ts
import { metrics, trace } from "@opentelemetry/api";
import { createAuthenticator } from "latticegate/auth";

export const auth = createAuthenticator({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://id.example.com/.well-known/jwks.json",
  // The meter and tracer of your OpenTelemetry SDK; requireAuth takes the same option.
  telemetry: { meter: metrics.getMeter("latticegate"), tracer: trace.getTracer("latticegate") },
});
```

`telemetry: { meter, tracer }` (either or both), on `createAuthenticator`,
every adapter's `requireAuth` and `createRemoteJwkSet`, records what the
middleware does, under names that are API and the same in the Rust layer:

- `latticegate.verifications`, a counter of requests by
  `latticegate.verification.outcome` (`accepted`, `refused`, `unavailable`,
  `error`), `latticegate.algorithm.name` (`ML-DSA-65`, `ES256`, ... or
  `other`), `latticegate.algorithm.class` (`post-quantum`, `classical`,
  `symmetric`, `none`, `unknown`) and, for a refusal, `error.type` (the
  error code); the share of classical tokens during a migration is one query
  over it ([Watch a migration](https://latticegate.dev/docs/recipes/watch-a-migration));
- `latticegate.verification.duration`, a histogram in seconds;
- `latticegate.jwks.fetches`, a counter of JWK Set fetches by outcome
  (`fetched`, `failed`, `refused`) and cause (`load`, `refresh`,
  `unknown_kid`), recorded by the key set that `jwksUri` makes (or pass the
  option to `createRemoteJwkSet` yourself);
- a span `latticegate.verify` per request and `latticegate.jwks.fetch` per
  fetch, with the same attributes and the status `ERROR` unless accepted or
  fetched.

Every attribute value comes from a closed set: never the token, a claim, a
`kid`, a key, the JWK Set URL or an error message, and an `alg` this package
does not name is `other`, so a client cannot create a time series. The
package does not depend on OpenTelemetry: the option takes any object with
the methods of a `Meter` and a `Tracer` of `@opentelemetry/api`. Whatever
they or an exporter throw is ignored. Every name, unit, value and the
cardinality bound are in the
[telemetry reference](https://latticegate.dev/docs/reference/telemetry).

### `latticegate/issuer`: issuing and key rotation

`await createIssuer({ issuer, key, audience, expiresIn?, previousKeys?, nextKeys? })`
validates the private JWK (`key`, an object or its JSON text, so
`process.env.ISSUER_PRIVATE_JWK` works as is; a missing one is refused with
the command that makes one) and returns:

| Member | What it is |
| --- | --- |
| `sign(claims, { expiresIn?, currentDate? }?)` | A token for one plain copy of `claims` (an object literal; a class instance or an array is refused, and a `toJSON`, a getter or a Proxy is read once, so what is checked is what is signed), which must have `sub` (a non-empty string: RFC 9068, Section 2.2) and may have `scope` (scope names separated by single spaces: RFC 6749, Section 3.3; anything else is refused). The issuer adds `iss` (this issuer), `aud` (the `audience` option, which is required: an issuer is made for one API, or one list of APIs, and creating it without `audience` fails at start-up), `iat` (now, or `currentDate`), `exp` (`iat` plus `expiresIn`: default 300 s, at most 86,400) and a random `jti`, with header `typ: "at+jwt"` (access tokens only; for another kind of token, `jwt.sign`). `iss`, `aud`, `exp`, `iat`, `nbf` and `jti` in the claims are refused (`ERR_INVALID_ARGUMENT`), even with the value the issuer would set: the issuer sets them, so no call can mint a token for another API, one that outlives the 86,400-second limit, or one with a `jti` of its choosing. `latticegate_test_token` is refused too: it marks the tokens of `latticegate/testing`, which every real verifier refuses. `expiresIn` (at most the 86,400-second limit) and `currentDate` per call exist for the token exchange, whose tokens never outlive the provider's. |
| `jwks()` | The public JWK Set: the signing key, then `nextKeys`, then `previousKeys`. |
| `jwksResponse()` | That set as a `Response` with `jwksHeaders`: `application/json`, `Cache-Control: public, max-age=300`, `X-Content-Type-Options: nosniff`. |
| `keyId`, `algorithm`, `publicKey`, `issuer` | The signing key's `kid` (its RFC 9964 thumbprint), algorithm and public JWK. |

`previousKeys` and `nextKeys` take public JWKs; an entry with private
material, or a key published twice, is refused at start-up.

**A key in a key-management service** (from 0.2.0): pass a
`signer` instead of `key`, for example `await createAwsKmsSigner({ client,
kmsKeyId })` from the package
[`latticegate-aws-kms`](https://github.com/BetaBots-LLC/latticegate/tree/main/packages/aws-kms)
([recipe](https://latticegate.dev/docs/recipes/sign-with-aws-kms),
[ADR 0019](https://latticegate.dev/docs/project/decisions/0019-remote-signers)).
The issuer reads the signer's `algorithm`, `publicKey` and
`maxMessageLength` once and checks that they agree; for every token it
sends the signing input (the token's header and claims) to `sign(message,
{ signal })`, waits at most `signerTimeout` seconds (default 5, at most
60) and for at most `maxSignaturesInFlight` signatures at once (default
128; one more is refused at once), and verifies the signature with that public key through `jwt.verify`
before it returns the token. A signer that throws or times out is
`ERR_SIGNER_UNAVAILABLE`, a service that refuses `ERR_SIGNER_REFUSED`, and
a signature that is wrong, of the wrong length or by another key
`ERR_SIGNER_SIGNATURE_INVALID`; no token is returned. The `Signer` type is
exported by `latticegate/issuer` for signers of other services.

**One issuer serves one audience.** Every token an issuer signs has the
`aud` of its `audience` option, and `sign` refuses an `aud` in the claims
(`ERR_INVALID_ARGUMENT`), so a token minted for one API can never be
replayed against another. A service that calls several APIs creates one
issuer per API, with the same key and the same `issuer`; they publish the
same JWK Set, so verifiers see one issuer:

<!-- tested: examples/kit/two-audiences.ts -->
```ts
import { createIssuer } from "latticegate/issuer";

// One issuer serves one audience: sign() refuses another aud. For a second API, a second
// issuer with the same key and the same iss; both publish the same JWK Set.
const options = { issuer: "https://id.example.com", key: process.env.ISSUER_PRIVATE_JWK };
export const orders = await createIssuer({ ...options, audience: "orders-api" });
export const billing = await createIssuer({ ...options, audience: "billing-api" });

export const tokensFor = async (userId: string) => ({
  orders: await orders.sign({ sub: userId, scope: "orders:read" }),
  billing: await billing.sign({ sub: userId, scope: "invoices:read" }),
});
```

An `audience` list (`["orders-api", "billing-api"]`) makes one token valid
for every API in it; prefer one issuer per API unless the APIs must accept
the same token.

#### Key rotation

Rotate without refusing a single token by publishing the next key before
signing with it:

<!-- tested: examples/kit/rotation.ts -->
```ts
import { jwk, type PrivateJwk } from "latticegate";
import { createIssuer } from "latticegate/issuer";

const issuer = "https://id.example.com";
const audience = "orders-api";

// 1. Publish the next key next to the current one. Nothing signs with it yet.
export const publishNext = async (current: PrivateJwk, next: PrivateJwk) =>
  createIssuer({ issuer, audience, key: current, nextKeys: [await jwk.toPublic(next)] });

// 2. Once every verifier has the new set (10 minutes with the default caches):
//    sign with the next key; keep the old public key so its tokens still verify.
export const switchKeys = async (current: PrivateJwk, next: PrivateJwk) =>
  createIssuer({ issuer, audience, key: next, previousKeys: [await jwk.toPublic(current)] });

// 3. Once the old key's last token has expired (6 minutes with the defaults):
//    stop publishing it, and delete the old private key.
export const retireOld = async (next: PrivateJwk) => createIssuer({ issuer, audience, key: next });
```

Deploy step 1, wait until every verifier has fetched the new set (the JWK
Set's `max-age` of 300 s plus a verifier's `maxAge` of 300 s), deploy step 2,
wait until the last token of the old key has expired (its lifetime plus the
verifiers' clock tolerance), deploy step 3. If you skip step 1, verifiers
still pick up the new key with one refetch the first time a token names it,
unless they refetched because of an unknown `kid` (or failed to fetch) within
the last `cooldown` seconds: then they refuse tokens of the new key until the
cool-down ends.

### `latticegate/session`: opaque session cookies

<!-- tested: examples/kit/session.ts -->
```ts
import { createMemorySessionStore, createSessionManager } from "latticegate/session";

const sessions = createSessionManager<{ userId: string; accessToken: string }>({
  secret: process.env.SESSION_SECRET, // 32+ random bytes, base64url
  store: createMemorySessionStore(), // development only: Redis or a database in production
});

// After login: the token stays on the server; the browser gets an opaque reference.
export async function signIn(userId: string, accessToken: string): Promise<Response> {
  const { setCookie } = await sessions.create({ userId, accessToken });
  return new Response(null, { status: 204, headers: { "set-cookie": setCookie } });
}

// On each request: the session, or null for a missing, forged or expired cookie.
export async function currentUser(request: Request): Promise<string | null> {
  const session = await sessions.read(request);
  return session?.data.userId ?? null;
}

// After a privilege change (re-authentication, a new role): a new session ID.
export async function elevate(request: Request): Promise<Response> {
  const session = await sessions.read(request);
  if (session === null) return new Response(null, { status: 401 });
  const { setCookie } = await sessions.rotate(session);
  return new Response(null, { status: 204, headers: { "set-cookie": setCookie } });
}

// Sign-out: the session ends and the cookie is cleared.
export async function signOut(request: Request): Promise<Response> {
  return new Response(null, { status: 204, headers: { "set-cookie": await sessions.destroy(request) } });
}
```

`createSessionManager({ secret, store, name?, maxAge?, sameSite? })` keeps
session data, the access token included, in `store` on the server, and gives
the browser `__Host-session=v1.<id>.<tag>; Max-Age=<seconds>; Path=/; HttpOnly; Secure; SameSite=Lax`
(the browser sends 105 bytes: the name and a 90-byte value; the
`Set-Cookie` line with the default attributes is 160 bytes). `<id>` is 32 bytes from `crypto.getRandomValues`; `<tag>`
is the HMAC-SHA-256 under `secret` of `latticegate-session/v1`, a NUL byte,
the cookie name, a NUL byte and `<id>`, checked with `crypto.subtle.verify`;
only the canonical base64url spelling is accepted. Binding the cookie name
means two managers that share a secret and a store refuse each other's
cookies. The Cookie header is read strictly: pairs are split on `;` only, so
a comma, a quote or an `=` inside another cookie's value (which a sibling
subdomain can set) never starts a pair; names are compared exactly; two
cookies of the name make `read` return `null`. This relies on browsers
refusing a cookie without a name whose value starts with `__Host-`, as
RFC 6265bis requires. The `__Host-` prefix
makes browsers refuse the cookie unless it is `Secure`, has `Path=/` and no
`Domain`. There is no option to drop `HttpOnly` or `Secure`, `sameSite` is
`"Lax"` or `"Strict"`, and options that would put a value in the cookie are
refused with an explanation of this pattern; a cookie over the 4096-byte
floor is refused (`ERR_COOKIE_TOO_LARGE`).

- `secret`: at least 32 random bytes, base64url text or a `Uint8Array`;
  shorter ones are refused with the command that makes one
  (`node -e "console.log(require('node:crypto').randomBytes(32).toString('base64url'))"`).
  To rotate it without signing anyone out, give a list (at most four):
  the first signs new cookies, and a cookie verifies under any of them. The
  tag is checked under every secret, whichever matches, so the time taken
  does not reveal which secret signed a cookie; every secret in the list
  must be at least 32 bytes, and a missing (`undefined`) or repeated entry
  is refused. See [Rotating the secret](#rotating-the-session-secret).
- `maxAge`: the absolute lifetime in seconds (default 28,800, eight hours);
  a session is refused from then on, whatever happens before.
- `read(request)` returns the session or `null`: no cookie, two cookies of
  that name, a malformed or forged one, an unknown or expired session. It
  never throws for anything the client sent.
- A session object carries `id`, its key in the store (safe to log; it
  cannot be turned into a cookie), so `update`, `rotate` and `destroy` work
  from a copy of it too (after `structuredClone` or JSON).
- `update(session, data)` keeps the ID and the expiry, which it takes from
  the store, and writes with `store.replace`: if the session was destroyed,
  rotated or expired meanwhile, nothing is written and it rejects with
  `ERR_SESSION_GONE`: answer with `clearCookie` and ask the user to sign in
  again.
- `rotate(session, data?)` gives the session a new ID (call it on every
  privilege change). It deletes the old ID first, so of two concurrent
  rotations exactly one succeeds (the other, and the rotation of a session
  that has ended, rejects with `ERR_SESSION_GONE`). If `store.delete` fails, it rejects and
  issues nothing (the old ID may still be valid); if `store.add` then fails,
  it rejects and neither ID is valid. On a rejection, send `clearCookie` and
  ask the user to sign in again.
- `destroy(sessionOrRequest)` deletes the session and returns the
  `Set-Cookie` value that clears the cookie; if the store cannot delete, it
  rejects rather than return that value. Sign-out is idempotent: a session
  (object or cookie) that has already ended, two concurrent sign-outs, no
  cookie or a forged one all resolve with the clearing cookie.
- `store`: `{ get(id), add(id, session, ttlSeconds), replace(id, session,
  ttlSeconds), delete(id) }`, all asynchronous, over Redis, a database or a
  key-value service. `add` stores only if `id` is free, `replace` only if it
  is taken, and both resolve whether they did; `delete` resolves whether
  there was something to delete. **A store must make each of these three
  atomic**: Redis `SET … NX EX`, `SET … XX EX` and `DEL`; SQL `INSERT`,
  `UPDATE … WHERE id = ?` and `DELETE … WHERE id = ?` with their row counts.
  A store that implements `replace` as a read and then a write leaves a
  window in which an update racing a sign-out brings the session back. `id`
  is a SHA-256 of the session ID and the cookie name, so a copy of the store
  holds no working cookie; values are plain JSON.
- `createMemorySessionStore({ maxSessions })` keeps sessions in this
  process's memory, at most 10,000, the oldest ending first, so anyone who
  can create sessions (by signing in repeatedly) can evict everyone else's.
  For development and tests only: it also forgets everything on restart and
  is not shared between servers.

#### Rotating the session secret

<!-- tested: examples/kit/session-secrets.ts -->
```ts
import { createMemorySessionStore, createSessionManager } from "latticegate/session";

// During a rotation: new cookies are signed with the first secret; cookies signed with
// the second still verify. Once maxAge (8 hours by default) has passed, remove the second.
export const sessions = createSessionManager<{ userId: string }>({
  secret: [process.env.SESSION_SECRET, process.env.SESSION_SECRET_PREVIOUS],
  store: createMemorySessionStore(), // development only
});
```

1. With several servers, first deploy `[old, new]` everywhere: the new
   secret verifies but does not sign yet. With one server, skip this step.
2. Deploy `[new, old]`: new cookies are signed with the new secret; cookies
   signed with the old one keep verifying.
3. Once `maxAge` (eight hours by default) has passed since step 2 was
   everywhere, every session signed with the old secret has ended: deploy
   `[new]` (or `secret: new`) and delete the old secret. A cookie signed
   with it no longer verifies.

A session keeps its ID and its expiry across the rotation; only the tag of
cookies issued from step 2 on changes. If a secret leaked, skip the wait:
drop it at once (its sessions end).

HMAC-SHA-256 with a 256-bit key is a symmetric primitive. NIST IR 8547
(Section 4.1.3) says that approved symmetric primitives with at least 128 bits
of classical security "are believed to meet the requirements of at least
Category 1 security"; on that basis the cookie does not carry an ML-DSA
signature. (NIST IR 8547 does not name HMAC in that section; applying it to
HMAC is this project's reading.)

### `latticegate/exchange`: exchange provider tokens for post-quantum tokens

`createTokenExchange(options)` is synchronous and checks its options at once
(`ERR_CONFIGURATION`); the signing key is checked asynchronously, so `await
tokens.ready()` at start-up. It fetches nothing until the first exchange.

| Option | Default | Meaning |
| --- | --- | --- |
| `upstream` | required | The provider: `clerk(...)`, `auth0(...)`, `supabase(...)`, `workos(...)`, `firebase(...)`, `cognito(...)`, `entra(...)`, `okta(...)`, `keycloak(...)` or `oidc(...)`. A description written by hand is refused, so that no provider rule can be left out. |
| `issuer` | required | The `iss` of the tokens it mints, which your services name in `requireAuth`. Must differ from the provider's issuer. |
| `key` | required | The ML-DSA private JWK that signs minted tokens (an object or its JSON text). |
| `audiences` | required | The services a caller may request a token for. Each minted token is for exactly one of them. |
| `expiresIn` | 300 | Lifetime of minted tokens in seconds, at most 86,400, and never past the provider token's `exp`. |
| `scopes` | none | The scopes a caller may be granted: an array, or a function of the provider token's claims (for example the scopes in an Auth0 token's `scope`). Nothing is granted that was not requested. |
| `mapClaims` | none | `(claims) => object`: claims to add from the provider token's. It may not return `iss`, `sub`, `aud`, `exp`, `iat`, `nbf`, `jti`, `scope`, `act`, `may_act`, `cnf`, `typ`, `alg`, `kid` or `latticegate_upstream` (`ERR_CONFIGURATION`), and at most 4096 bytes of JSON. If it throws, the exchange is refused (`ERR_EXCHANGE_DENIED`): throw to refuse a subject. |
| `clockTolerance` | 60 | Seconds of clock skew for the provider token's `nbf` and `iat`, at most 600. (Its `exp` gets none in effect: a minted token cannot outlive it.) |
| `actors` | `"carry"` | A provider token in which someone acts for the subject (`act`: an impersonation, an agent session): `"carry"` mints `act: { sub: <the actor> }`, so the token tells the truth about who is acting; `"refuse"` does not exchange it (`ERR_EXCHANGE_TOKEN_KIND`), for services that do not read `act`. |
| `onExchange` | none | `(event) => void`, called once per accepted exchange before signing, with `{ id, issuer, subject, actor, audience, expiresAt }`. Throw to refuse (`ERR_EXCHANGE_DENIED`): for example when `id` was seen before (see Replay, below). |
| `previousKeys`, `nextKeys` | none | Published keys for [key rotation](#key-rotation), as in `createIssuer`. |
| `onError` | none | `(error, request) => void`: every refusal, a start-up failure, and refetches of the provider's keys that fail while the cached set is still in use. |
| `fetch`, `now` | `globalThis.fetch`, `Date.now` | For tests. |

| Member | What it does |
| --- | --- |
| `exchange(subjectToken, { audience?, scope? })` | Verifies the provider's token and resolves to `{ accessToken, tokenType: "Bearer", issuedTokenType, expiresIn, expiresAt, audience, scope, subject, actor, upstream }`, or rejects with a `LatticegateError`. `audience` may be left out when `audiences` has one entry. |
| `handler(request)` | The RFC 8693 token endpoint as a Fetch handler. Never rejects for anything a client sends. |
| `nodeHandler(req, res)` | The same for Node.js `(req, res)` servers (Express, Fastify's raw request and reply, `node:http`). Never rejects; writes nothing if something else answered first (a timeout middleware) or the client is gone. |
| `failure(error)` | `{ status, headers, body }` for an error `exchange` rejected with, as in the table below. |
| `jwks()`, `jwksResponse()` | The public JWK Set of minted tokens, to serve where your services' `jwksUri` points. |
| `ready()` | Resolves once the key works (and, for EdDSA, once WebCrypto here has Ed25519). |

Presets: each accepts one kind of token and refuses the others it can tell
apart. They are data, shared with the Rust crate `latticegate-tower`
(feature `exchange`): `crates/tower/src/exchange/presets.json` in the
repository, where the facts behind each are cited next to the value they
justify, from the provider's documentation as of 2026-12-05 (Clerk, Auth0,
Supabase) and 2026-12-08 (the six added since). Each provider's recipe
states its quirks with the citations: [WorkOS](https://latticegate.dev/docs/recipes/exchange-workos-token),
[Firebase](https://latticegate.dev/docs/recipes/exchange-firebase-token),
[Amazon Cognito](https://latticegate.dev/docs/recipes/exchange-cognito-token),
[Microsoft Entra ID](https://latticegate.dev/docs/recipes/exchange-entra-token),
[Okta](https://latticegate.dev/docs/recipes/exchange-okta-token),
[Keycloak](https://latticegate.dev/docs/recipes/exchange-keycloak-token).

| Preset | Accepts | Refuses | Keys from |
| --- | --- | --- | --- |
| `clerk({ frontendApi, authorizedParties })` | Clerk session tokens: RS256, `iss` equal to `frontendApi`, `azp` one of `authorizedParties` (origins, compared exactly), `sid` present, `sts` absent or `"active"`, `typ` absent or `JWT` | Tokens without `azp` (Clerk's own SDK lets them through; here they are refused), JWT-template tokens (no `sid`), pending sessions | `<frontendApi>/.well-known/jwks.json` |
| `auth0({ domain, audience, allowClientCredentials? })` | Auth0 access tokens of signed-in users for your API: RS256, `iss` `https://<domain>/` (trailing slash included), `aud` containing `audience` (your API Identifier, exact), `typ` `JWT` (Auth0 profile) or `at+jwt` (RFC 9068 profile). Machine-to-machine tokens only with `allowClientCredentials: true` (default `false`: a machine is another kind of subject, which a service may take for a user) | ID tokens (their `aud` is a client ID), tokens for other APIs, APIs signing with HS256 or PS256, client-credentials tokens (`gty` `client-credentials` or a `sub` ending in `@clients`; Auth0's RFC 9068 profile has no `gty`, so some cannot be told apart) | `https://<domain>/.well-known/jwks.json` |
| `supabase({ projectUrl, allowAnonymous? })` | Supabase Auth access tokens of users with a session: ES256 or RS256 from the project's asymmetric signing keys, `iss` `<projectUrl>/auth/v1`, `aud` `"authenticated"`, a `session_id`, `typ` absent or `JWT`. Anonymous users (`is_anonymous`) only with `allowAnonymous: true` (default `false`: anyone can start an anonymous session where the project allows them, so a service would get a subject nobody vouched for) | Projects still on the shared HS256 secret (the error says to switch to asymmetric JWT signing keys), API keys (`anon`, `service_role`), tokens of Supabase's OAuth server for third-party clients (`client_id`), anonymous users by default, EdDSA (which Supabase lists as coming soon) | `<projectUrl>/auth/v1/.well-known/jwks.json` |
| `workos({ clientId, issuer, algorithms })` | WorkOS AuthKit session access tokens: `iss` equal to `issuer` (required: WorkOS has several issuer modes), `algorithms` (required: WorkOS does not document it), `client_id` equal to `clientId` (AuthKit access tokens have no `aud`), a session (`sid`), `typ` absent, `JWT` or `at+jwt` | Tokens issued to another application or environment, tokens without `sid` (WorkOS Connect and machine-to-machine tokens), tokens with an `aud` (from a JWT template; the preset cannot check it) | `https://api.workos.com/sso/jwks/<clientId>` |
| `firebase({ projectId, allowAnonymous? })` | Firebase Authentication ID tokens, the tokens Firebase tells servers to verify: RS256, `iss` `https://securetoken.google.com/<projectId>`, `aud` the project ID, `auth_time` present, a number and not later than now plus the clock tolerance, `typ` absent or `JWT`. Anonymous users (`firebase.sign_in_provider` `"anonymous"`) only with `allowAnonymous: true` | Other projects, session cookies (`iss` `https://session.firebase.google.com/<projectId>`, with advice to send an ID token), custom tokens, tokens without `auth_time` or with one in the future, users of Identity Platform tenants (`firebase.tenant`), anonymous users by default | `https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com` |
| `cognito({ region, userPoolId, clientId, updatedIssuer?, allowClientCredentials? })` | Amazon Cognito access tokens of signed-in users: RS256, `iss` `https://cognito-idp.<region>.amazonaws.com/<userPoolId>` (`https://issuer-cognito-idp...` with `updatedIssuer: true`), `client_id` one of `clientId` (access tokens have no `aud`), `token_use` `"access"`, `typ` absent or `JWT`. Machine-to-machine tokens (no `username`) only with `allowClientCredentials: true` | ID tokens (`token_use` `"id"`, `aud` instead of `client_id`), other user pools and app clients, tokens bound to a resource server (`aud`), the other issuer form (with advice to set or leave out `updatedIssuer`) | `<issuer>/.well-known/jwks.json` |
| `entra({ tenantId, audience, allowClientCredentials? })` | Microsoft Entra ID v2.0 access tokens for your API: RS256, `typ` `JWT`, `iss` `https://login.microsoftonline.com/<tenantId>/v2.0` (`tenantId` a GUID: `common`, `organizations` and `consumers` are refused), `aud` your API's Application (client) ID, `scp` present. Application tokens (`roles` without `scp`) only with `allowClientCredentials: true` | Other tenants, v1.0 tokens (`iss` `https://sts.windows.net/<tenantId>/`, with advice to set `requestedAccessTokenVersion` to 2), tokens for Microsoft Graph or other APIs, tokens with neither `scp` nor `roles` (ID tokens) | `https://login.microsoftonline.com/<tenantId>/discovery/v2.0/keys` (keys without `alg`) |
| `okta({ domain, audience, authorizationServerId?, allowClientCredentials? })` | Okta access tokens of a custom authorization server (`authorizationServerId`, default `"default"`): RS256, `iss` `https://<domain>/oauth2/<authorizationServerId>`, `aud` containing `audience`, `cid` present, `typ` absent, `JWT` or `at+jwt`. Tokens with no user (no `uid`: client credentials) only with `allowClientCredentials: true` | The org authorization server's tokens (`iss` `https://<domain>`: only Okta may validate them), other authorization servers and audiences, ID tokens (no `cid`) | `https://<domain>/oauth2/<authorizationServerId>/v1/keys` |
| `keycloak({ url, realm, audience, algorithms })` | Keycloak access tokens of one realm: `iss` `<url>/realms/<realm>` (`url` may have a path, such as `/auth`), `algorithms` (required: a realm setting), `aud` containing `audience` (your service's client ID, added by an Audience mapper), `typ` absent, `JWT` or `at+jwt` | `audience: "account"` (at start-up: nearly every user's token names the Account Console), tokens without your service in `aud` (lightweight tokens included), other realms, HMAC | `<url>/realms/<realm>/protocol/openid-connect/certs` (encryption keys skipped) |
| `oidc({ issuer, jwksUri, algorithms, audience, typ?, allowUntypedTokens? })` | JWT access tokens of any other provider: `iss` equal to `issuer`, `algorithms` some of RS256, ES256, EdDSA (required), `aud` containing `audience`, `typ` `at+jwt` (or the `typ` you name). Providers whose access tokens are untyped need `allowUntypedTokens: true`, which also accepts no `typ` or `JWT`; their ID tokens are untyped too, so `audience` must then be your API's identifier, never a client ID | Tokens whose `typ` names another kind (`logout+jwt`, `secevent+jwt`, ...), untyped tokens by default, HMAC, `none`, PS256. Google sign-in cannot be used: its access tokens are opaque, not JWTs, and its JWTs are ID tokens for a client (Firebase Authentication has its own preset) | `jwksUri` (https; http only for a loopback host) |

What is checked, in order, before a token is minted: the provider token's
length (16 KiB at most); exactly three canonical base64url parts; a UTF-8
JSON header and payload without duplicate member names, nested 32 levels at
most; `alg` in the preset's list (`none`, `HS*` and everything else refused,
before any key is fetched); no `crit`, no `b64`; `typ`; `iss`, compared
exactly; the key, chosen by `kid` among the provider's keys only (a `jwk`,
`jku`, `x5u` or `x5c` in the header is never used; an unknown `kid` makes one
refetch at most per 30-second cool-down); the signature, with WebCrypto
(`crypto.subtle`: RSASSA-PKCS1-v1_5 with SHA-256, ECDSA P-256 with SHA-256,
Ed25519); `exp` (required), `nbf`, `iat`; the audience rule; `sub`
(required); the claims that restrict a token (below); `act`; the preset's
kind rules; the requested audience and scope against your policy;
`mapClaims` and `onExchange`. (The `firebase` preset also checks `auth_time`, right after `iat`: present, a number, not in the future.) The provider's JWK Set is fetched, cached and refreshed
by the same code as [`createRemoteJwkSet`](#latticegatejwks-remote-jwk-sets),
with the same limits, and validated for classical keys: an entry is used only
if its `kty`, `crv`, `alg`, `use` and `key_ops` agree with an algorithm the
preset allows, an RSA modulus has 2048 to 8192 bits and the exponent 65537,
coordinates have the right length, a P-256 point is on the curve, and an
Ed25519 key is neither of small order nor non-canonically encoded (runtimes
differ there: on Bun and Deno a signature with R = identity and S = 0
verifies under such a key for any message); private or symmetric key
material anywhere refuses the whole set. Those keys are never usable by `jwt.verify`
or `requireAuth`, which refuse the exchange's key set by name and accept
ML-DSA keys only.

Claims that restrict how a token may be used, or say who uses it, are
handled as this table says (it is `RESTRICTING_CLAIMS` in the code). A
restriction the exchange cannot enforce or carry is refused, never dropped:
exchanging such a token for a plain bearer token would remove what its
issuer required.

| Claim | Registered in | What the exchange does |
| --- | --- | --- |
| `iss` | RFC 7519, Section 4.1.1 | **checked**: compared exactly with the preset's issuer |
| `aud` | RFC 7519, Section 4.1.3 | **checked**: must contain the preset's audience (Clerk: azp instead; Amazon Cognito and WorkOS: client_id instead) |
| `azp` | OpenID Connect Core, Section 2 | **checked**: Clerk: must be one of `authorizedParties`; other presets ignore it |
| `exp` | RFC 7519, Section 4.1.4 | **checked**: required; a minted token never outlives it |
| `nbf` | RFC 7519, Section 4.1.5 | **checked**: not before, with the clock tolerance |
| `iat` | RFC 7519, Section 4.1.6 | **checked**: not in the future, with the clock tolerance |
| `sub` | RFC 7519, Section 4.1.2 | **carried**: required; it is the minted token's sub |
| `cnf` | RFC 7800; DPoP (RFC 9449, jkt); mutual TLS (RFC 8705, x5t#S256) | **refused**: the token is bound to a key its holder must prove; the exchange cannot check that proof, so it will not unbind the token |
| `authorization_details` | RFC 9396 | **refused**: limits what the token may be used for in a form the exchange cannot carry or enforce |
| `act` | RFC 8693, Section 4.1 | **carried**: someone acts for the subject (impersonation, an agent): the minted token says so with `act.sub`, or the exchange refuses it (`actors: "refuse"`) |
| `may_act` | RFC 8693, Section 4.4 | **ignored**: it authorizes a delegation the exchange never performs (`actor_token` is refused); it is not copied |
| `scope` | RFC 8693, Section 4.2; RFC 9068 | **ignored**: not copied: the exchange's scopes policy decides (a scopes function can pass the provider's through) |
| `client_id` | RFC 9068, Section 2.2 | **checked**: Amazon Cognito and WorkOS: must be one of the preset's client IDs; Supabase: a token with it is refused; other presets ignore it. Never copied |
| `nonce`, `at_hash`, `c_hash`, `s_hash` | OpenID Connect Core (nonce, at_hash, c_hash); FAPI 1.0 Advanced (s_hash) | **refused**: only ID tokens carry them, and ID tokens for a client are never exchanged (Firebase ID tokens, which the firebase preset accepts, carry none of them) |
| `jti` | RFC 7519, Section 4.1.7 | **ignored**: not copied (minted tokens get their own); it identifies the token to `onExchange` |
| `auth_time` | OpenID Connect Core, Section 2; RFC 9470 | **checked**: Firebase: required, and not later than now plus the clock tolerance; other presets ignore it. Not copied; map it with `mapClaims` if services need it |
| `acr`, `amr` | OpenID Connect Core, Section 2; RFC 9470 | **ignored**: not copied; map them with `mapClaims` if services need them |

**Not supported: DPoP- and mutual-TLS-bound subject tokens.** A token with
`cnf` can only be used by whoever proves possession of the bound key (a DPoP
proof, RFC 9449, or the client certificate, RFC 8705). The exchange's
endpoint checks no such proof, so it refuses these tokens
(`ERR_EXCHANGE_TOKEN_KIND`) rather than turn them into tokens anyone holding
them could use.

Every minted token is an access token signed with your ML-DSA key: `typ`
`at+jwt`, `iss` your `issuer`, `sub` the provider's, `act: { sub }` when
someone acts for the subject, `aud` the one requested, `iat`, `exp` (at most
`expiresIn` later, never past the provider token's `exp`), a random `jti`,
the granted `scope` if any, your mapped claims, and `latticegate_upstream`:
`{ "iss": <the provider's issuer>, "alg": <the provider token's algorithm> }`.
Every `alg` that claim can hold is quantum-vulnerable. It is a private claim
(RFC 7519, Section 4.3).

**Replay.** Three facts to design for. A provider's token can be exchanged
any number of times until it expires: the endpoint authenticates no client,
so whoever holds the token can exchange it. A minted token stays valid until
it expires even if the provider's session is revoked after the exchange
(five minutes by default; Clerk tokens give at most 60 seconds). And an
ES256 token has two valid signatures, (r, s) and (r, n − s), both accepted
because providers' signers (Go's `crypto/ecdsa`, which Supabase Auth uses,
and WebCrypto) produce either: a replay check keyed on the token's text can
be bypassed with the other one. To refuse reuse, remember `onExchange`'s
`id` until `expiresAt` and throw when it comes again; `id` is derived from
the validated claims (issuer and `jti`, or `sid` and `iat`, or a SHA-256 of
the signed part), so both spellings of a signature give the same `id`.

The token endpoint takes `POST` with `application/x-www-form-urlencoded`
(`charset=utf-8` allowed), at most 32 KiB, arriving within 10 seconds:
`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`,
`subject_token`, `subject_token_type`
(`urn:ietf:params:oauth:token-type:access_token`, or `…:jwt`), and
optionally `audience`, `scope` and `requested_token_type` (only
`…:access_token`). Parameters it does not know are ignored and parameters
without a value count as omitted, as RFC 6749 (Section 3.2) requires; a
parameter given twice is refused. It answers RFC 8693 (Section 2.2.1) with
`access_token`, `issued_token_type`, `token_type` `Bearer`, `expires_in` and
`scope` when one was granted, and RFC 6749 (Section 5.2) errors, all with
`Cache-Control: no-store` and `Pragma: no-cache`. The body never says why;
the reason goes to `onError`:

| Failure | `onError` code | Status | `error` |
| --- | --- | --- | --- |
| A method other than `POST` | `ERR_EXCHANGE_REQUEST` | 405, `Allow: POST` | `invalid_request` |
| Another content type; an `Authorization` header (clients are not authenticated here); a missing or repeated parameter; another `subject_token_type` (an ID token, a refresh token, SAML) or `requested_token_type`; `actor_token`, `client_secret` or `client_assertion`; a body over 32 KiB, malformed, or not arriving within 10 s | `ERR_EXCHANGE_REQUEST` | 400 | `invalid_request` |
| A `grant_type` other than token exchange | `ERR_EXCHANGE_GRANT_TYPE` | 400 | `unsupported_grant_type` |
| An audience outside `audiences`, none when there are several, more than one; a `resource` | `ERR_EXCHANGE_TARGET` | 400 | `invalid_target` |
| A malformed scope, or one outside the scopes policy | `ERR_EXCHANGE_SCOPE` | 400 | `invalid_scope` |
| A provider token that is malformed, forged, expired or not yet valid; another issuer, audience, `azp`, key, `typ` or algorithm | `ERR_JWT_*` | 400 | `invalid_request` |
| A valid provider token the exchange will not exchange: another kind (an ID token, a JWT-template token, an API key; machine or anonymous subjects by default), sender-constrained (`cnf`), with `authorization_details`, or with an actor under `actors: "refuse"` | `ERR_EXCHANGE_TOKEN_KIND` | 400 | `invalid_request` |
| `mapClaims`, a `scopes` function or `onExchange` threw, or a `scopes` function returned something other than scope names | `ERR_EXCHANGE_DENIED` | 400 | `invalid_request` |
| The provider's JWK Set cannot be fetched or used (a Supabase project still on HS256 publishes none) | `ERR_JWKS_UNAVAILABLE`, `ERR_JWKS_INVALID` | 503, `Retry-After` | `temporarily_unavailable` |
| A key that does not work, `mapClaims` returning a claim it may not set, a body parser in front of `nodeHandler`, a bug | `ERR_CONFIGURATION`, `ERR_INTERNAL` | 500 | `server_error` |

An invalid subject token is `invalid_request`, never `invalid_grant`:
RFC 8693 (Section 2.2.2) requires that code "if either the subject_token or
actor_token are invalid for any reason, or are unacceptable based on
policy". `temporarily_unavailable`, 405 and 500 go beyond RFC 6749's list
for the token endpoint, as RFC 8693 allows ("Other error codes may also be
used, as appropriate").

The endpoint does not authenticate clients: the provider's token is the
credential, as it already is for your API. Expose it to your own servers (or
behind a gateway that authenticates callers), over TLS, which RFC 6749
requires of a token endpoint. Mounted in each framework:

<!-- tested: examples/kit/exchange-mount.ts -->
```ts
import express from "express";
import Fastify from "fastify";
import { Hono } from "hono";
import { tokens } from "./exchange-clerk.js";

// Hono, and anything that hands you a Request (Cloudflare Workers, Bun, Deno):
export const hono = new Hono().post("/oauth/token", (c) => tokens.handler(c.req.raw));

// Express 5 or 4: mounted before any body parser, which would consume the form.
export const app = express();
app.post("/oauth/token", tokens.nodeHandler);

// Fastify 5: a scope that leaves the request body to the exchange.
export const fastify = Fastify();
fastify.register(async (scope) => {
  scope.removeAllContentTypeParsers();
  scope.addContentTypeParser("*", (_request, _payload, done) => done(null));
  scope.post("/oauth/token", async (request, reply) => {
    reply.hijack();
    await tokens.nodeHandler(request.raw, reply.raw);
  });
});

// TanStack Start: a server route, in src/routes/oauth/token.ts
// (https://tanstack.com/start/latest/docs/framework/react/guide/server-routes):
//
//   export const Route = createFileRoute("/oauth/token")({
//     server: { handlers: { POST: ({ request }) => tokens.handler(request) } },
//   });
```

Express's and Fastify's own body parsers would read the form before the
exchange can check it for repeated parameters and its size; `nodeHandler`
answers 500 and reports `ERR_CONFIGURATION` if one ran first.

### `latticegate/better-auth`: post-quantum tokens for Better Auth

A [Better Auth](https://www.better-auth.com) server plugin that signs ML-DSA
access tokens for the signed-in user, with the defaults of `createIssuer`
(`typ` `at+jwt`, five minutes, a random `jti`, `aud` from your options
only), and serves their JWK Set. Better Auth is an optional peer
dependency (1.7 or later).

<!-- tested: examples/kit/better-auth.ts -->
```ts
import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { postQuantumTokens } from "latticegate/better-auth";

export const auth = betterAuth({
  baseURL: "https://app.example.com",
  database: memoryAdapter({ user: [], session: [], account: [], verification: [] }), // yours in production
  emailAndPassword: { enabled: true },
  plugins: [
    postQuantumTokens({
      issuer: "https://app.example.com",
      key: process.env.ISSUER_PRIVATE_JWK, // an ML-DSA private JWK, from your secret manager
      audience: "orders-api",
    }),
  ],
});

// On your server, for the signed-in user of a request: a five-minute ML-DSA token for the orders API.
// There is no HTTP route for it, so the browser never receives it.
export const ordersToken = async (request: Request) =>
  (await auth.api.postQuantumToken({ headers: request.headers })).token;

// The orders API verifies it with requireAuth({ issuer: "https://app.example.com", audience: "orders-api",
//   jwksUri: "https://app.example.com/api/auth/latticegate/jwks" }).
```

- `auth.api.postQuantumToken({ headers })` resolves to `{ token, expiresIn }`
  for the user whose session cookie is in `headers`. It is server-only: it
  has no HTTP route, so no browser can obtain a token. It reads the session
  from Better Auth's database (or secondary storage), never from its cookie
  cache, so a revoked session gets no token; Better Auth without a database
  or secondary storage (stateless, where a session is only its signed
  cookie) is refused when it starts. Signed out, it rejects with Better
  Auth's 401. It takes no parameters (any is refused with 400): the audience
  and the lifetime are the plugin's options, so a session cookie can never
  obtain a token for another service.
- An impersonated session (Better Auth's admin plugin marks it with
  `impersonatedBy`) gets a token with the user's `sub` and `act: { sub:
  <the administrator's user ID> }`, so the token tells the truth about who
  is acting; `actors: "refuse"` issues none for such a session (403).
- `GET <basePath>/latticegate/jwks` (`/api/auth/latticegate/jwks` by default)
  serves the public JWK Set, with the headers of `jwksResponse()`.
- Options: those of `createIssuer` (`issuer`, `key`, `audience`, `expiresIn`,
  `previousKeys`, `nextKeys`), checked at once; `actors`; and `mapClaims({
  user, session })` to add claims, which receives copies without the
  session's `token` (the secret its cookie carries) and may not set `iss`,
  `sub`, `aud`, `exp`, `iat`, `nbf`, `jti`, `act`, `may_act` or `cnf`; by
  default a token carries the user's ID as `sub` and nothing else of the
  user record. A key that does not work stops Better Auth when it
  initialises its plugins.

Why a plugin of its own rather than Better Auth's `jwt` plugin with a custom
`jwt.sign` ([its documentation](https://www.better-auth.com/docs/plugins/jwt)):
delegating signing there requires naming a classical algorithm in
`jwks.keyPairConfig.alg`, which the plugin advertises in OpenID metadata;
it turns off the plugin's JWK Set endpoint (`jwks.remoteUrl` is required),
its server-side `verifyJWT` looks keys up in its own table, which would be
empty, its default payload is the whole user record, and its `/token`
endpoint and `set-auth-jwt` header hand tokens to the browser. A separate
plugin leaves the `jwt` plugin, if you use it, honest about its algorithm.

### `latticegate/testing`: test protected routes without an identity provider

**For tests only.** `createTestIssuer` makes an issuer with a fresh ML-DSA
key that exists only in the memory of the test process, the tokens your
tests need, and the options for the `requireAuth` under test. It is not a
development login and not an issuer for anything real, and three things
keep it out of production. `createTestIssuer` runs only in a test run:
when `NODE_ENV` is exactly `test` (Jest and `bun test` set it) or a test
runner's own variable is set (`VITEST`, `JEST_WORKER_ID`, `NODE_TEST_CONTEXT`
of `node --test`); anywhere else, including where the environment cannot be
read (Deno without `--allow-env`, Cloudflare Workers, a browser), it rejects
with `ERR_CONFIGURATION` and says how to mark a test run (an end-to-end test
of a production build can pass `dangerouslyAllowOutsideTests: true`). Every
token it makes carries `latticegate_test_token: true`, which `createIssuer`
refuses to set; and every verifier
refuses such a token (`ERR_JWT_TEST_TOKEN`, answered 401 `invalid_token`)
unless it was built from that test issuer's `authenticatorOptions()`, even
a verifier that trusts the test issuer's key. A test issuer wired into a
real app by mistake fails loudly.

`await createTestIssuer({ issuer?, audience, algorithm? })` (`issuer`, an
https URL, http only for a loopback host, defaults to
`https://issuer.test`; `algorithm` to `"ML-DSA-65"`) returns:

| Member | What it is |
| --- | --- |
| `tokenFor(claims, options?)` | An access token for one plain copy of `claims` (with a `sub`), signed by `createIssuer`'s rules (`typ` `at+jwt`, `iss`, `aud`, `iat`, `exp`, a random `jti`), and marked `latticegate_test_token: true`. `options.expiresIn` sets the lifetime. One failure option at a time gives a token a verifier must refuse: `expired` (an hour ago: `ERR_JWT_EXPIRED`), `wrongAudience` (`ERR_JWT_AUDIENCE_MISMATCH`), `wrongIssuer` (`ERR_JWT_UNKNOWN_ISSUER`), `tampered` (its payload changed after signing: `ERR_JWT_SIGNATURE_INVALID`), `classical` (a header that names RS256 and random bytes as signature, since nothing here signs with RS256: `ERR_JWT_ALGORITHM_NOT_ALLOWED`). |
| `authenticatorOptions()` | `{ issuer, audience, keys }` for a `requireAuth`, `createAuthenticator` or `jwt.verify` under test; spread your own options (`scopes`, `claims`) into it. Its `keys` are the only key set whose verifiers accept the test issuer's tokens. |
| `fetch(input, init?)` | Answers `GET <issuer>/.well-known/jwks.json` (`jwksUri`) with the public JWK Set and rejects every other request (`ERR_CONFIGURATION`, naming the URL it serves): what the keys of `authenticatorOptions()` fetch with. A verifier you build with it yourself still refuses test tokens. |
| `jwks()`, `jwksUri`, `issuer`, `audience`, `algorithm`, `keyId` | The public JWK Set, where `fetch` serves it, and the issuer's settings. |

So build your middleware from its options, as one function your app calls
with its production options (`{ issuer, audience, jwksUri }`), and give it
`issuer.authenticatorOptions()` in tests. Hono, with
[Vitest](https://vitest.dev):

<!-- tested: examples/kit/testing-hono.ts -->
```ts
import { Hono } from "hono";
import { type AuthenticatorOptions, requireAuth } from "latticegate/hono";
import { createTestIssuer } from "latticegate/testing";
import { describe, expect, it } from "vitest";

// The app, built from its auth options (in your code, its own module). In production:
// createApp({ issuer: "https://id.example.com", audience: "orders-api", jwksUri: "https://id.example.com/.well-known/jwks.json" })
function createApp(auth: AuthenticatorOptions) {
  return new Hono()
    .use("/api/*", requireAuth({ ...auth, scopes: ["orders:read"] }))
    .get("/api/orders", (c) => c.json({ user: c.get("auth").claims.sub }));
}

const issuer = await createTestIssuer({ audience: "orders-api" });
const app = createApp(issuer.authenticatorOptions());
const get = async (token: string) => app.request("/api/orders", { headers: { authorization: `Bearer ${token}` } });

describe("GET /api/orders (Hono)", () => {
  it("answers a token with the orders:read scope", async () => {
    const response = await get(await issuer.tokenFor({ sub: "user-123", scope: "orders:read" }));
    expect(await response.json()).toEqual({ user: "user-123" });
  });

  it("refuses an expired token, one for another API, and one without the scope", async () => {
    const claims = { sub: "user-123", scope: "orders:read" };
    expect((await get(await issuer.tokenFor(claims, { expired: true }))).status).toBe(401);
    expect((await get(await issuer.tokenFor(claims, { wrongAudience: true }))).status).toBe(401);
    expect((await get(await issuer.tokenFor({ sub: "user-123" }))).status).toBe(403);
  });
});
```

Express, over a real socket:

<!-- tested: examples/kit/testing-express.ts -->
```ts
import type { AddressInfo } from "node:net";
import express from "express";
import { type AuthenticatorOptions, requireAuth } from "latticegate/express";
import { createTestIssuer } from "latticegate/testing";
import { describe, expect, it } from "vitest";

// An app built from its auth options (in your code, its own module): production passes
// { issuer, audience, jwksUri }.
function createApp(auth: AuthenticatorOptions) {
  const app = express();
  app.use("/api", requireAuth({ ...auth, scopes: ["orders:read"] }));
  app.get("/api/orders", (req, res) => {
    res.json({ user: req.auth?.claims.sub });
  });
  return app;
}

describe("GET /api/orders (Express)", () => {
  it("answers a valid token and refuses a tampered one", async () => {
    const issuer = await createTestIssuer({ audience: "orders-api" });
    const server = createApp(issuer.authenticatorOptions()).listen(0, "127.0.0.1");
    await new Promise((resolve) => server.once("listening", resolve));
    const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/api/orders`;
    const get = (token: string) => fetch(url, { headers: { authorization: `Bearer ${token}` } });
    try {
      const claims = { sub: "user-123", scope: "orders:read" };
      expect(await (await get(await issuer.tokenFor(claims))).json()).toEqual({ user: "user-123" });
      expect((await get(await issuer.tokenFor(claims, { tampered: true }))).status).toBe(401);
    } finally {
      server.close();
    }
  });
});
```

A TanStack Start server function: run the middleware in front of it,
made with the test issuer's options, with `runRequestMiddleware`, and the
server function's body as the handler, which sees `context.auth` typed and
present:

<!-- tested: examples/kit/testing-tanstack-start.ts -->
```ts
import { createMiddleware } from "@tanstack/react-start";
import { requireAuth, runRequestMiddleware } from "latticegate/tanstack-start";
import { createTestIssuer } from "latticegate/testing";
import { describe, expect, it } from "vitest";

// The middleware in front of listOrders, as your app makes it, with the test issuer's options.
const issuer = await createTestIssuer({ audience: "orders-api" });
const auth = createMiddleware().server(requireAuth({ ...issuer.authenticatorOptions(), scopes: ["orders:read"] }));

// What listOrders sees: the middleware run against a Request, then the server function's body.
const listOrders = async (token: string) =>
  runRequestMiddleware(
    auth,
    new Request("https://app.example/_serverFn/listOrders", { headers: { authorization: `Bearer ${token}` } }),
    ({ context }) => Response.json({ user: context.auth.claims.sub }),
  );

describe("listOrders (TanStack Start)", () => {
  it("runs for a valid token and is refused a classical one", async () => {
    const claims = { sub: "user-123", scope: "orders:read" };
    expect(await (await listOrders(await issuer.tokenFor(claims))).json()).toEqual({ user: "user-123" });
    expect((await listOrders(await issuer.tokenFor(claims, { classical: true }))).status).toBe(401);
  });
});
```

The recipe
[Test protected routes](https://latticegate.dev/docs/recipes/test-protected-routes)
does the same with Node.js's own test runner.

#### The adapter kit

The requests every protected route must answer correctly, which every
adapter of this package is tested with, published for an adapter you write
yourself. `checkAdapter` sends each case through your `send` (one request
to the route under test, as `{ method, path, headers }`, and `body` in the
two cases about the body) and reports what
each answer got wrong; it resolves to a report and asserts nothing, so it
works with any test runner. The recipe
[Write an adapter](https://latticegate.dev/docs/recipes/write-an-adapter)
builds one for Node.js `http` in about thirty lines and tests it, and lists
the cases and the adapters maintained elsewhere that pass them.

| Export | What it is |
| --- | --- |
| `await createAdapterFixture({ dangerouslyAllowOutsideTests? }?)` | An issuer with a fresh ML-DSA key in memory and its JWK Set behind a remote key set the kit can take offline; the test-run rule and the `latticegate_test_token` marker of `createTestIssuer`. Its `authenticatorOptions()` are `{ issuer, audience, keys, scopes, onError }` to build the adapter under test from (`issuer` `https://issuer.test`, `audience` `orders-api`, `scopes` `["orders:read"]`; keep its `onError`, through which the kit sees each code). `path` (`/api/orders`) and `subject` (`alice`) are what the route serves and answers: `{ user: auth.claims.sub }`. |
| `await adapterCases(fixture)` | The 57 cases (`AdapterCase`): `name`, `request` (`method`, `path` with the query string, `headers` as `[name, value]` pairs in which a name may appear twice, `plant` in the five cases about a value planted before the adapter, and `body` in the two `POST` requests without a token whose body the framework cannot parse, which must be refused with 401 before it is parsed), and the answer it must get: `status`, `headers` (exact values; `null` for a header that must be absent), the JSON `body` (`undefined` for `HEAD`) and the `code` `onError` must receive once (`null`: the route runs). |
| `await checkAdapter({ fixture, send, cases? })` | Runs every case, or `cases` from `adapterCases(fixture)`, one at a time through `send(request)`, which resolves to `{ status, headers, body }` (Fetch `Headers` or Node.js `res.headers`; the body as text or parsed JSON) and, for a request with `plant`, `auth`: what is where the adapter keeps its result once the answer is written. Checks the status, `WWW-Authenticate`, `Cache-Control: no-store` and `Retry-After`, the body, that a refusal says nothing about why and repeats nothing of the request, the code, and the planted value. Resolves to `{ ok, results, failed, summary }`: one `AdapterCaseResult` (`name`, `ok`, `problems`, `answer`, `codes`) per case, and a summary with one line per case for a failed assertion. Rejects with `ERR_INVALID_ARGUMENT` only for wrong options. |

A new case comes only in a minor release, and an adapter that passed must
be run against it ([Versioning](https://latticegate.dev/docs/concepts/versioning#the-adapter-kit)).

### `latticegate/client`: call an API with the token

The calling side of `requireAuth`: a `fetch` that attaches the access token to
the origins you list and to no other, gets a new token once when the API
answers that it is no longer valid, however many requests are waiting, and
sends each of them again once. Nothing in it is specific to post-quantum
tokens: it sends whatever bearer token you give it, so that the same thirty
lines are not written again, and wrong, in each project. It has no
dependency and loads neither the WebAssembly module nor any cryptography: a
browser app that imports only `latticegate/client` bundles about 15 KB of
minified JavaScript (under 6 KB gzipped) and no `.wasm`
(`scripts/test-exports.mjs` builds one and checks). It uses only `fetch`,
`Request`, `Response`, `Headers`, `URL` and `AbortSignal`, and runs in
browsers, Node.js 20 or later, Deno, Bun and Cloudflare Workers.

<!-- tested: examples/kit/client.ts -->
```ts
import { createAuthFetch } from "latticegate/client";

// Where your app keeps its access token, and how it gets a new one, are yours.
export const ordersApi = (session: { token: string | null; renew(): Promise<string | null> }) =>
  createAuthFetch({
    origins: ["https://api.example.com"], // the token goes to this origin, and to no other
    getToken: () => session.token, // null: the request goes without a token
    refresh: () => session.renew(), // after 401 invalid_token: once, however many requests wait
  });
```

`createAuthFetch(options)` is synchronous, checks its options at once
(`ERR_CONFIGURATION`, naming what to change), and returns a function with the
signature of `fetch`: `await api(input, init?)`.

| Option | Default | Meaning |
| --- | --- | --- |
| `origins` | required | The origins the token is sent to, exactly: scheme, host and port (`"https://api.example.com"`, a `URL`, a trailing `/` allowed). No wildcards, no paths, no default (not even the page's own origin). `http:` only for `localhost`, `127.0.0.0/8` and `[::1]`. |
| `getToken` | required | `() => token \| null`, may be async; called once for each request to a listed origin. `null` or `undefined`: the request is sent without a token, and its 401 is returned as it is. |
| `refresh` | none: every 401 is returned as it is | `() => newToken \| null`, may be async. Called after a 401 whose `WWW-Authenticate` has a `Bearer` challenge with `error="invalid_token"`, once however many requests are waiting. Keep the new token where `getToken` finds it. `null`: the session is over, and each waiting request gets its 401. |
| `fetch` | `globalThis.fetch`, looked up at each call | The `fetch` to call, with one `Request`. It must honour `redirect: "manual"`, as every standard `fetch` does. |
| `maxReplayBytes` | 1,048,576 (1 MiB) | The largest body kept to be sent again, after a refresh or to follow a 307 or 308 redirect. |

What it does with a request:

- **To an origin that is not listed**: passed to `fetch` as it is; `getToken`
  is not called. The origin is the one `fetch` would use: a relative URL is
  resolved against the page (in Node.js, where there is no page, it is
  refused as `fetch` refuses it), and `URL`s and `Request` objects are read
  the same way. `https://api.example.com.`, `https://api.example.com:8443`
  and `http://api.example.com` are other origins.
- **To a listed origin**: `Authorization: Bearer <token>`, sent with
  `redirect: "manual"`, so that no runtime forwards the header anywhere. A
  redirect is followed by the client itself, with the token, only to a
  listed origin and at most 5 times (301 and 302 after a `POST`, and 303,
  become a `GET` without the body, as `fetch` does). A browser hides the
  target of a manual redirect, so there every redirect of a request with the
  token is refused. Pass `redirect: "manual"` to get the redirect itself.
- **401 with `Bearer error="invalid_token"`**: one call of `refresh` for all
  the requests refused while it runs; each is sent again once with the new
  token, and its answer, a second 401 included, is the answer: never a loop
  (a `refresh` that gives back the very token refused gets the 401 back).
  A request sent before a refresh ended and refused after it takes that
  refresh's outcome (its token, the end of the session or its error) and
  starts no other. A 401 without that challenge, a 403
  (`insufficient_scope`), a 400 and a 503 are returned without a refresh,
  and so is any answer to a request sent without a token.
- **Bodies**: read alongside the first send, up to `maxReplayBytes`, then
  sent again as bytes, with the same headers. A larger body is sent once;
  if it must be sent again, the request rejects with
  `ERR_CLIENT_BODY_NOT_REPLAYABLE` (after the refresh, so that sending it
  again carries the new token).
- **Abort**: the request's `signal` is honoured throughout; an aborted
  request that was waiting for a refresh rejects with the signal's reason,
  and the refresh goes on for the others.
- **The token** is in no error message or property, and the returned
  function has no property but `name` and `length`; nothing is logged.

What is refused:

| Case | Answer |
| --- | --- |
| An origin with `*`, a path, a query, a user name, another scheme, or `http:` to a host other than `localhost`, `127.0.0.0/8` and `[::1]`; an unknown option | `ERR_CONFIGURATION`, when `createAuthFetch` is called |
| A request to a listed origin that already has an `Authorization` header (it is never replaced, and never sent) | `ERR_INVALID_ARGUMENT`; nothing is sent |
| `mode: "no-cors"` to a listed origin, where the browser would drop the header | `ERR_INVALID_ARGUMENT`; nothing is sent |
| A redirect to an origin that is not listed, a sixth redirect, a `Location` that is not http(s) or has a user name, any redirect in a browser, `redirect: "error"` | `ERR_CLIENT_REDIRECT_REFUSED`; nothing is sent to the target |
| A body over `maxReplayBytes` that must be sent again | `ERR_CLIENT_BODY_NOT_REPLAYABLE` |
| `getToken` throws or returns something other than a token (RFC 6750 characters) or `null` | `ERR_CLIENT_TOKEN_FAILED`, with its error as `cause`; nothing is sent |
| `refresh` throws or resolves to something other than a token or `null` | `ERR_CLIENT_REFRESH_FAILED`, one error for every request refused before it ended; the next refused request calls `refresh` again |
| A relative URL where there is no page, a URL with a user name or password | `TypeError`, as `fetch`; nothing is sent |

`await readAuthFailure(response)` reads a refusal of `latticegate/auth` (or
of any API that answers as RFC 6750 says) into `{ status, error, message,
scopes, retryAfter, challenge }`: `error` is one of `unauthorized`,
`invalid_request`, `invalid_token`, `insufficient_scope`,
`temporarily_unavailable` and `server_error`, from the `Bearer` challenge or
the JSON body, else `null`; `message` is the body's `message`; `scopes` are
the scopes a 403 names; `retryAfter` the seconds of a 503's `Retry-After`;
`challenge` the `Bearer` challenge's parameters. It resolves to `null` below
400, never throws because of what the server sent (a body that is not
latticegate's leaves `message` `null`), and leaves the body readable.

Where the token lives is yours. In a browser, keep it in memory rather than
in `localStorage`, where every script of the page can read it; better still,
keep it on the server behind an opaque session cookie
([`latticegate/session`](#latticegatesession-opaque-session-cookies)) and use
this client on the server, as the
[TanStack Start example](https://github.com/BetaBots-LLC/latticegate/tree/main/examples/tanstack-start-auth)
does for its backend-for-frontend's calls. The recipe
[Call an API with the token](https://latticegate.dev/docs/recipes/call-an-api)
runs it against a protected API.

### Differences from the Rust layer

Every shared behaviour and every remaining difference, issuer, middleware,
remote JWK Set and test helpers alike, is listed in
[Rust and TypeScript: the same behaviour](https://latticegate.dev/docs/concepts/parity).
In short:

[`latticegate-tower`](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/tower) answers every row of the table in
[Protect an API in five minutes](#protect-an-api-in-five-minutes) with the
same status, `WWW-Authenticate` and JSON body, reads the `Authorization`
header by the same rules in the same order, sends `Cache-Control: no-store`
on every refusal, and follows the same cache, cool-down and early-refresh
rules; its axum, actix-web and tonic adapters run this package's adapter
kit (`vectors/adapter-cases/cases.json`). What still differs:

- A clock that goes back: both stop trusting a cached set whose fetch time
  is then in the future. The Rust layer keeps a cool-down in progress; the
  kit, on the wall clock, ends it within one cool-down of the step, so that a
  time correction cannot block the next fetch for longer. A clock that
  goes back again and again costs the kit one fetch each time; nothing a
  client sends causes one. (In 0.2.0 the kit goes on using such
  a set until the clock has caught up.)
- A refetch that fails while the cached set is still current is reported to
  `onError` here; the Rust layer reports only the requests it affects.
- A fetched set whose keys fit none of the configured algorithms (for
  example only ML-DSA-87 keys under the `pq-web` default): the Rust layer
  keeps the previous set; the kit installs it, and each request then gets a
  500 (`ERR_CONFIGURATION`) until the issuer or the configuration changes.
- Duplicate member names in a JWK Set document: the Rust layer refuses the
  document; the kit parses it once with `JSON.parse`, which keeps the last
  value, and verifies with exactly what it parsed.
- `latticegate/better-auth`, `claims` schemas and the `docs` link of
  errors exist in TypeScript only. `latticegate/testing` has its Rust
  counterpart in `TestIssuer` (feature `testing`); the Rust issuer is
  `AccessTokenIssuer`; `latticegate/exchange` has its counterpart in the
  `exchange` feature (`TokenExchange`, the same presets from the same data,
  the same codes and HTTP answers, checked by shared cases and a
  differential test).

## Where it runs

| Runtime or tool | How the module loads | Tested here |
| --- | --- | --- |
| Node.js | `exports` condition `node`: read from disk next to `dist/node.js` | Node.js 26.13.0. `engines` says `>=20` (needs `globalThis.crypto`); versions before 26 are not tested. |
| Deno | condition `deno`: same file | Deno 2.7.12 (`--allow-read`) |
| Bun | condition `bun`: same file | Bun 1.2.2 |
| Browsers, without a bundler | condition `browser`: `fetch` of `new URL("./wasm/latticegate_bg.wasm", import.meta.url)`, streaming compilation when served as `application/wasm` | Chrome 158 (headless) |
| Vite | `browser` condition; `vite build` emits the `.wasm` as a separate asset | Vite 8.3.8 build and dev server, in Chrome 158 |
| Cloudflare Workers | condition `workerd`: the `.wasm` is imported as a module, which Wrangler compiles at deploy time (Workers refuse to compile WebAssembly at run time) | Wrangler 4.177.0, `wrangler dev` with local workerd 2026-12-17 |
| Anything else | `init(urlOrBytesOrModule)` | — |

### Server bundles

When a server build inlines the package into its own bundle (Vite SSR with
`ssr.noExternal`, which serverless and edge presets use; esbuild or Rollup
single-file bundles), the bundler does not copy the `.wasm` file, because
Node.js reads it from disk rather than importing it. The Node.js entry then
looks for it in two places: next to its own code, and through the package's
export `latticegate/latticegate.wasm` resolved from the bundle (which works
wherever `node_modules/latticegate` of the same version is installed). If
neither exists, the first call rejects with `ERR_WASM_LOAD` and a message
naming the fixes:

- keep the package external to the server bundle (Vite:
  `ssr: { external: ["latticegate"] }`), so that it is installed and loaded
  from `node_modules`; or
- load the file yourself before the first call:

```ts
import { readFile } from "node:fs/promises";
import { init } from "latticegate";

await init(await readFile("/srv/app/latticegate_bg.wasm")); // copied there by your deploy step
```

`scripts/test-exports.mjs` checks all three cases with a Vite SSR build.
Nitro and TanStack Start presets have not been tested.

On Cloudflare Workers, generate keys and sign inside a request handler:
Workers refuse to produce random values in the global scope, which this
package reports as `ERR_RANDOM_SOURCE`.

Not tested: Firefox, Safari, webpack, Rollup, esbuild and Parcel on their
own, Next.js, Nitro/TanStack Start server presets, Vercel Edge, Deno Deploy,
Node.js before 26. React Native's Hermes engine has no WebAssembly; use a
native module there.

### The runtime's own ML-DSA and ML-KEM

Where the JavaScript runtime has ML-DSA or ML-KEM in its own WebCrypto (the
WICG "Modern Algorithms in the Web Cryptography API" draft, with `raw-seed`
keys), each operation runs there instead of in WebAssembly, behind the same
functions, with the same results and the same errors
([decision record 0014](https://latticegate.dev/docs/project/decisions/0014-runtime-cryptography-in-javascript)).
A parameter set is used on the runtime only after it passes a known-answer
self-test at its first use in the process: NIST ACVP key-generation and
signature vectors, an ACVP encapsulation key that must be refused, Wycheproof
decapsulation and implicit-rejection answers, and signatures and
ciphertexts that must cross to latticegate's own implementation and back.
Anything that fails, or that the runtime lacks, runs in WebAssembly, and
`info().primitives` says which path each parameter set took and why. Only
the primitive runs on the runtime: tokens, keys and policy stay in the Rust
core, which also decides every refusal.

What each runtime gets, measured with this package's tests in December 2026:

| Runtime | ML-DSA-44/65/87 | ML-KEM-512 | ML-KEM-768/1024 | Notes |
| --- | --- | --- | --- | --- |
| Node.js 26.13.0 (OpenSSL 3.5.9) | runtime | runtime | runtime | ML-KEM-512 makes Node.js print `ExperimentalWarning` once per process |
| Chrome 158 | runtime | WebAssembly (Chrome has no ML-KEM-512) | runtime | also with a Vite build under a strict CSP |
| Deno 2.7.12 | WebAssembly | WebAssembly | WebAssembly | no `raw-seed`; Deno 2.9 added ML-DSA and ML-KEM (not tried here: its ML-DSA refuses non-empty contexts, which would then run in WebAssembly per call) |
| Bun 1.2.2 | WebAssembly | WebAssembly | WebAssembly | Bun 1.4 has ML-DSA in `crypto.subtle` (not tried here) |
| Firefox 147, Safari 26.5 | WebAssembly | WebAssembly | WebAssembly | neither has them |
| Cloudflare Workers | WebAssembly (expected) | WebAssembly | not tried | workerd has ML-DSA and ML-KEM-768/1024 behind the `webcrypto_modern_algorithms` compatibility flag; `scripts/test-workerd.mjs` reports what its self-test decides (`WORKERD_MODERN_ALGORITHMS=1`) |

The self-test costs 9 to 12 ms per ML-DSA parameter set and 1.4 to 2.7 ms
per ML-KEM set, once (Node.js 26.13.0, Apple M-series); then signing is
about 1.3 to 1.6 times, verification and decapsulation about 2 times faster
than in WebAssembly, and encapsulation the same (table under
[Sizes and speed](#sizes-and-speed)).

To choose the path yourself:

```ts
import { init } from "latticegate";

await init({ crypto: "wasm" }); // always latticegate's WebAssembly; "runtime" forces the runtime's own
```

In Node.js, Deno and Bun the environment variable `LATTICEGATE_CRYPTO`
(`auto`, `wasm` or `runtime`) does the same; `init({ crypto })` takes
precedence, and must come before any other call. With `runtime`, the
primitive runs in the runtime or the call fails with `ERR_CONFIGURATION`,
saying why: a parameter set the runtime lacks or that failed its self-test,
a context string it cannot pass, a call it threw on (that call only), a
private JWK whose `priv` is written with escapes or occurs twice in its
text. Inputs the core refuses on their name or length get the core's own
error, as everywhere.

A call the runtime throws on is made again in WebAssembly under `auto`, and
the parameter set stays on the runtime; only a runtime that contradicts
itself (a key it made failing its own pairwise test) is not used again.

The runtime's `crypto.subtle` functions are captured when a parameter set
is first used, before its self-test, and only those are used afterwards:
replacing `crypto.subtle`, its methods or `globalThis.crypto` later changes
nothing. Code in the same realm that runs before that first use can replace
them first; nothing in JavaScript prevents that. Where such code may run
first, use `init({ crypto: "wasm" })`.

On the runtime path, seeds go to the runtime only, as non-extractable keys
that live for one call, and do not enter WebAssembly memory: in `mldsa`,
`mlkem`, `jwk.generate`, `jwk.fromKeyPair`, `jwk.toPublic`, `jwk.toKeyPair`,
`jwk.thumbprint` and `jwt.sign`, for calls that succeed and calls that are
refused (the core checks the private JWK with the seed's value removed).
They do in three cases: a call the runtime threw on, which WebAssembly then
makes; a private JWK whose `priv` is written with escapes or occurs twice in
its text, which only WebAssembly can check (`auto` only); and text that is
not JSON, which the core refuses. Keys are not offered as non-extractable
`CryptoKey` objects: every function takes and returns seeds.

## Content-Security-Policy

Pages that send a `Content-Security-Policy` header must allow WebAssembly
compilation, or loading fails with `ERR_WASM_LOAD`:

```http
Content-Security-Policy: script-src 'self' 'wasm-unsafe-eval'
```

`'wasm-unsafe-eval'` allows compiling WebAssembly only; unlike
`'unsafe-eval'` it does not allow `eval()` of JavaScript. If the `.wasm` file
is served from another origin, that origin must also be allowed by
`connect-src`. Serve it as `application/wasm` for streaming compilation.

## What this build does not protect against

- **Timing.** The Rust code avoids secret-dependent branches, memory
  accesses and divisions, and is checked for that on native binaries. None
  of that carries over to WebAssembly: the engine's JIT compiler recompiles
  the code, and no WebAssembly engine promises constant-time execution.
  Treat signing and decapsulation in this build as observable by code that
  can time them, and do not describe it as constant-time. Where
  `info().primitives` says `"runtime"`, the operation runs in the runtime's
  own implementation (OpenSSL in Node.js, BoringSSL in Chrome), which this
  project has not reviewed and about whose timing it says nothing beyond
  what that runtime documents.
- **Other scripts in the same origin.** Keys in WebAssembly or JavaScript
  memory can be read by any script running in the page's origin: an XSS
  bug or one compromised dependency is enough. Wiping is best effort. The
  module copies seeds, shared secrets and JWK text into buffers it zeroes,
  takes JWK text as bytes rather than strings (so the wasm-bindgen glue
  makes no unwiped copy, even of a private JWK passed where a public one
  belongs), and overwrites the dead stack below each call that handled a
  secret, where the compiler leaves copies of values it moved between
  functions. A test scans the module's whole memory after every such call
  and finds no copy, but Rust does not specify stack layout, so this is a
  measurement of this build, not a guarantee. JavaScript strings (such as a
  JWK's `priv`), copies the engine makes and garbage-collected arrays cannot
  be wiped. Zero your own `Uint8Array`s with `.fill(0)` when you are done;
  even that is best effort. A function reads its byte arguments when it is
  called and works on copies of its own, which it zeroes when its promise
  settles: you may wipe or reuse your array right after the call, and what
  the function checked is what it used. Up to 0.2.0 the arrays were read
  after the first `await`, so there `await` the call before you touch them.
- **A replaced random source.** Key generation, hedged signing and
  encapsulation use `globalThis.crypto.getRandomValues`, looked up at the
  time of each call. A missing or failing function is reported as
  `ERR_RANDOM_SOURCE`, but a replaced one is not detectable: any script in
  the same realm (a test mock, a polyfill, a compromised dependency) can
  substitute its own function and so choose your keys and signing
  randomness without any error. Never shim `crypto` in a process or page
  that makes real keys.
- **Key custody.** Keep long-term private keys on a server, in a key
  management service, or in a platform authenticator. If a browser must
  hold a key, prefer a native non-extractable `CryptoKey` where the browser
  supports the algorithm, or store the seed encrypted under one.
- **Assurance.** Unaudited; not FIPS 140-3 validated; maturity
  `experimental — unaudited` in `info()`. If you need validated
  cryptography, see [docs/compliance.md](https://latticegate.dev/docs/concepts/compliance).
- **Not in this build.** `jwt.verify`, `latticegate/auth` and the
  framework adapters verify post-quantum tokens only; classical algorithms
  (ES256, RS256 and the others a migration must accept) are in the Rust crate
  `latticegate-jose`, behind an off-by-default `classical` feature. The one
  place this package accepts a classical signature is
  [`latticegate/exchange`](#latticegateexchange-exchange-provider-tokens-for-post-quantum-tokens),
  which verifies an identity provider's RS256, ES256 or EdDSA token with
  WebCrypto, once, to exchange it for an ML-DSA token; its classical keys
  are never usable by the post-quantum verifiers. Hybrid KEMs
  (X25519MLKEM768, X-Wing), PKCS#8/SPKI/PEM encodings, JWE, DPoP proof
  validation, verifier metrics and multi-issuer verifiers are not exposed
  either.

## Sizes and speed

Files of version 0.2.1 as built on one machine (`node scripts/size.mjs`).
The published files differ a little: the module holds the paths of the
source files it was built from, and the published one of 0.2.0 has 934,321
bytes where this table said 933,972.

| File | Bytes | gzip -9 |
| --- | ---: | ---: |
| WebAssembly module (`dist/wasm/latticegate_bg.wasm`) | 936,349 | 335,094 |
| wasm-bindgen glue (`dist/wasm/latticegate.js`) | 36,092 | 5,673 |
| TypeScript wrapper (`dist/*.js`, 47 files, unminified) | 619,280 | 191,612 |

| Entry point (Node.js) | JavaScript it loads | gzip -9 |
| --- | ---: | ---: |
| `latticegate` (18 modules, plus the glue and the module above) | 122,849 | 34,034 |
| `latticegate/jwks`: in addition (jwks.js, http.js, keycache.js, telemetry.js) | +53,526 | +16,360 |
| `latticegate/issuer`: in addition (issuer.js, http.js) | +46,114 | +13,860 |
| `latticegate/session`: in addition (session.js, http.js) | +34,785 | +11,203 |
| `latticegate/auth`: in addition (auth.js, http.js, jwks.js, keycache.js, telemetry.js) | +74,586 | +22,048 |
| `latticegate/hono`: in addition (hono.js, auth.js, http.js, jwks.js, keycache.js, telemetry.js) | +76,243 | +22,512 |
| `latticegate/express`: in addition (express.js, auth.js, http.js, jwks.js, keycache.js, telemetry.js) | +77,201 | +22,798 |
| `latticegate/fastify`: in addition (fastify.js, auth.js, http.js, jwks.js, keycache.js, telemetry.js) | +79,554 | +23,532 |
| `latticegate/tanstack-start`: in addition (tanstack-start.js, auth.js, http.js, jwks.js, keycache.js, telemetry.js) | +79,001 | +23,292 |
| `latticegate/koa`: in addition (koa.js, auth.js, http.js, jwks.js, keycache.js, telemetry.js) | +77,276 | +22,830 |
| `latticegate/elysia`: in addition (elysia.js, auth.js, http.js, jwks.js, keycache.js, telemetry.js) | +80,725 | +23,802 |
| `latticegate/nestjs`: in addition (nestjs.js, auth.js, http.js, jwks.js, keycache.js, telemetry.js) | +84,691 | +24,932 |
| `latticegate/sveltekit`: in addition (sveltekit.js, auth.js, http.js, jwks.js, keycache.js, telemetry.js, paths.js) | +98,683 | +29,407 |
| `latticegate/h3`: in addition (h3.js, auth.js, http.js, jwks.js, keycache.js, telemetry.js) | +81,606 | +23,900 |
| `latticegate/astro`: in addition (astro.js, auth.js, http.js, jwks.js, keycache.js, telemetry.js, paths.js) | +105,061 | +31,404 |
| `latticegate/react-router`: in addition (react-router.js, auth.js, http.js, jwks.js, keycache.js, telemetry.js) | +80,804 | +23,648 |
| `latticegate/exchange`: in addition (exchange.js, classical.js, http.js, keycache.js, exchange-preset.js, issuer.js, exchange-presets.js) | +206,064 | +54,425 |
| `latticegate/better-auth`: in addition (better-auth.js, http.js, issuer.js) | +56,042 | +16,385 |
| `latticegate/testing`: in addition (testing.js, http.js, issuer.js, jwks.js, keycache.js, telemetry.js) | +128,085 | +35,921 |
| `latticegate`, where the runtime has ML-DSA or ML-KEM: the self-test vectors (selftest-vectors.js, loaded on first use) | +52,372 | +34,577 |
| `latticegate/client` alone (client.js, errors.js; no root entry, no glue, no module) | 38,301 | 11,303 |

The auth kit's subpaths are loaded only when imported; `import "latticegate"`
loads none of them (`scripts/test-exports.mjs` checks this). Their sizes are
unminified, with comments. `latticegate/client` is the one subpath that does
not load the root entry: a Vite production build of a browser app that
imports only it emitted 14,775 bytes of minified JavaScript (5,698 gzip -9)
and no `.wasm` file.

The module is one file for everything (ML-DSA, ML-KEM, JOSE, the policy
engine with its six profiles and limits table); it is not split per
algorithm, and it is never inlined into JavaScript. A Vite production build
of the browser test page, which uses the root entry, emitted 111,239 bytes
of minified JavaScript, all chunks together, plus the `.wasm` asset
(`scripts/test-browser.mjs` prints both). Load it lazily (a dynamic
`import()`) on pages that do not need it.

The module and the glue include the functions that split token signing
and verification around the runtime's primitive (the runtime path, new in
0.2.0). The module is still loaded where the runtime's own ML-DSA and
ML-KEM are used, because tokens, keys and policy run in it and the
self-test compares the runtime with it; so nothing is smaller to load, and
operations are faster.

Time per operation on the runtime path, `LATTICEGATE_CRYPTO=runtime` against
`wasm`, Node.js 26.13.0 on an Apple M-series machine, mean of 300 to 500
runs after warm-up, in milliseconds (measured on `main` before the 0.2.0 release):

| | Key generation | Sign / encapsulate | Verify / decapsulate | `jwt.sign` | `jwt.verify` |
| --- | ---: | ---: | ---: | ---: | ---: |
| ML-DSA-44 | 0.59 (0.78) | 0.43 (0.63) | 0.10 (0.19) | 0.54 (0.66) | 0.19 (0.25) |
| ML-DSA-65 | 0.83 (1.32) | 0.70 (0.96) | 0.14 (0.31) | 0.80 (1.04) | 0.24 (0.39) |
| ML-DSA-87 | 1.06 (1.76) | 0.78 (1.23) | 0.21 (0.51) | 0.95 (1.27) | 0.33 (0.62) |
| ML-KEM-512 | 0.13 (0.17) | 0.071 (0.071) | 0.075 (0.119) | | |
| ML-KEM-768 | 0.16 (0.24) | 0.104 (0.111) | 0.097 (0.177) | | |
| ML-KEM-1024 | 0.21 (0.34) | 0.152 (0.162) | 0.129 (0.256) | | |

Encapsulation gains nothing: the core checks the key first (FIPS 203,
Section 7.2), which costs about what the runtime saves.

The self-test at the first use of each parameter set: ML-DSA-44 12.3 ms,
ML-DSA-65 8.8 ms, ML-DSA-87 9.7 ms, ML-KEM-512 2.7 ms, ML-KEM-768 1.4 ms,
ML-KEM-1024 2.0 ms (the first includes loading the vectors).

Time per operation of version 0.1.1 (WebAssembly only), Node.js 26.13.0 on
an Apple M-series machine, mean of 200 runs, in milliseconds. Signing and
decapsulation include deriving the key from its seed:

| | Key generation | Sign / encapsulate | Verify / decapsulate |
| --- | ---: | ---: | ---: |
| ML-DSA-44 | 0.80 | 0.63 | 0.18 |
| ML-DSA-65 | 1.27 | 1.00 | 0.30 |
| ML-DSA-87 | 1.74 | 1.27 | 0.50 |
| ML-KEM-512 | — | 0.08 | 0.12 |
| ML-KEM-768 | — | 0.11 | 0.17 |
| ML-KEM-1024 | — | 0.16 | 0.25 |

The table was measured before the stack scrub described under
[What this build does not protect against](#what-this-build-does-not-protect-against)
was added; its cost was within measurement noise (ML-KEM-512
encapsulation about 0.07 ms with and without it, 3,000 runs).

The build favours size (`opt-level = "s"`, `wasm-opt -Oz`): 22% smaller
compressed than a speed build, which was 1.4 to 2 times faster.

Token sizes, for a typical OpenID Connect claims set: ML-DSA-44 about
3.8 KB, ML-DSA-65 about 5.0 KB, ML-DSA-87 about 6.7 KB; ES256 about 0.7 KB
(exact table in the [`latticegate-jose` README](https://latticegate.dev/docs/guides/rust-tokens#token-sizes)).

## Testing

| Suite | What it checks |
| --- | --- |
| `test/mldsa.test.ts` | Round trips for ML-DSA-44/65/87; contexts; every way a signature fails to verify; every argument error. Official vectors: NIST ACVP ML-DSA keyGen (75 cases) and sigVer, external pure interface (45 cases), from `vectors/acvp` at the commit in `vectors/PINS.txt`; RFC 9964, Appendix A.1. |
| `test/mlkem.test.ts` | Round trips for ML-KEM-512/768/1024; implicit rejection; argument errors. NIST ACVP ML-KEM keyGen (75 cases) and encapsulation-key check (30 cases). |
| `test/node-crosscheck.test.ts` | Against Node.js's native ML-DSA and ML-KEM (WebCrypto and `node:crypto`, OpenSSL 3.5), both directions, every parameter set: same seed gives the same public key; signatures with and without contexts; encapsulation; JWTs issued here verify there and the reverse. |
| `test/jwt.test.ts` | Issue and verify for all three parameter sets; every rejection path of the verifier (length, base64url canonicity, JWE, duplicate members, `none`, HMAC, unknown and disallowed algorithms, `crit`, `b64`, `typ`, claim types, missing `iss`/`exp`/`aud`, unknown issuer, `kid` and algorithm binding, ambiguous keys, embedded `jwk`/`jku` ignored, tampering of each part, truncations, `exp`/`nbf`/`iat` with leeway boundaries, audience); every option check. |
| `test/jwk.test.ts` | RFC 9964 Appendix A.1 keys and thumbprints; import and export; JWK Sets; every rejection path. |
| `test/inputs.test.ts` | Byte arguments are read at the call: for `mldsa`, `mlkem`, `jwk.fromKeyPair` and `jwk.fromPublicKey`, an array wiped or overwritten before the promise settles changes nothing (a seed, a message, a context, a signature, a public key that another valid key or an invalid one replaces); each function zeroes its copy of a seed, also when it refuses, and never writes the caller's array; a view into a larger buffer, a Node.js `Buffer` and an array whose buffer was transferred. |
| `test/policy.test.ts` | Suggestions for unknown algorithm names that never lead to another parameter set or a classical algorithm (`ML-DSA-45`, `-64`, `-84`, `HS256`, `HS384`, `ES256K`, `RS257` get none; `mldsa65`, `ML_DSA_65` get `ML-DSA-65`), none on a tie. Every cell of the decisions table in [docs/profiles.md](https://latticegate.dev/docs/reference/profiles) (36 algorithms × 6 profiles); dated decisions; budgets equal real token lengths. |
| `test/robustness.test.ts` | 1,500 rounds of random and mutated input through every parsing entry point: every failure is a `LatticegateError`, nothing traps, no mutated token verifies. Then 25 kinds of JavaScript value (numbers, `BigInt`, arrays, objects, symbols, functions, invalid dates) in every argument and every option member of every function: never a trap, a `TypeError` or `ERR_INTERNAL`. |
| `test/memory-residue.test.ts` | Scans the module's whole linear memory after every call that handled a secret (ML-KEM seeds and shared secrets, ML-DSA seeds, JWK `priv` text, including a private JWK passed where a public one belongs): no copy remains. |
| `test/info.test.ts` | The honest-labelling fields. |
| `test/jwks.test.ts` | The remote JWK Set: 20 concurrent cold requests make one fetch; 20 tokens with made-up key IDs share one refetch, then none inside the cool-down, one after it; 20 concurrent tokens of a just-rotated key wait for one refetch and all verify; tokens of cached keys never wait for someone else's refetch and get no 503 while it cools down; an early refresh that fails after `maxAge` has passed fails closed, and only the request that started it waits; failed, throwing (synchronously too) and hanging fetches (fake timers, no sleeping) are aborted, rate-limited, never leave a request hanging and never answered with stale keys; a refused refetch (two keys with one `kid`) keeps the cached set, is reported, and a fix is picked up after the cool-down; early refresh; oversized bodies (by `Content-Length`, an endless stream stopped at the limit with no time passing and the fetch aborted, a gzip bomb over real HTTP), 33 keys, wrong content, non-200 answers; private or symmetric key material refusing the whole set; skipped and unusable keys; redirects in every form, same-origin hops followed, https to http, cross-origin and a sixth hop refused; query strings and user information never in an error; http, credentials and other URL rules (exactly `localhost`, `127.0.0.0/8` and `[::1]`: `*.localhost`, `localhost.` and `127.0.0.1.evil.example` refused); a real HTTP server; every option check. |
| `test/issuer.test.ts` | Token shape (`typ`, `iss`, `aud`, `jti`, lifetimes), refused claims and options (`iss`, `aud`, `exp`, `iat`, `nbf` and `jti` from the caller, even with the issuer's own values; a missing, empty or non-string `sub`; a `scope` that is not an RFC 6749 scope string, refused in linear time), missing or wrong keys, `previousKeys` and `nextKeys` (private material and duplicates refused), JWK Set headers, and both rotation procedures end to end through a remote JWK Set. |
| `test/claims.test.ts` | The `claims` option with real zod and valibot schemas and hand-written Standard Schema objects (synchronous and asynchronous): the output type in `jwt.verify` and in each adapter (`c.get("auth")`, `auth.from(req)` in Express, Fastify and NestJS, `ctx.state.auth` and `auth.from(ctx)` in Koa, `context.auth` in TanStack Start and `runRequestMiddleware`; Elysia's in `test/elysia.test.ts`); refused tokens answered 401 before the scope check (403), with the issue paths and never a value or a schema message in the error; the schema never called for an expired, forged, tampered, classical or misaddressed token; an output that changes `sub` or `exp`, adds a `sub` default or a `scope`, or is not an object refused (`ERR_CONFIGURATION`, 500), one that drops protected claims given them back, the schema's input a copy; a throwing schema; non-schemas refused at creation; the schema read once; `from()` refusing a request the middleware did not verify, a planted `auth` included. |
| `test/testing.test.ts` | `latticegate/testing`: tokens a `requireAuth` built from `authenticatorOptions()` accepts, marked `latticegate_test_token`; each failure option refused with its code (the expired one beyond a 600-second tolerance); one failure per token, unknown options with a suggestion; its `fetch` serving the set at `jwksUri` only (string, `URL`, `Request`; other URLs, methods and query strings refused, a secret in a query never echoed); `createTestIssuer` only in a test run (`NODE_ENV` exactly `test`, `VITEST`, `JEST_WORKER_ID`, `NODE_TEST_CONTEXT`), refused for every other `NODE_ENV` (`Production`, `prod`, `production `, none), an environment that throws (Deno without `--allow-env`) or is missing (Workers, browsers), and `dangerouslyAllowOutsideTests`; issuer URLs normalised (`https://Issuer.Test:443`) and http only for loopback; claims copied once (a `toJSON` can neither drop the marker nor add `aud`); two test issuers never sharing a key. A test token at every other verifier (`jwt.verify` with the issuer's JWK Set, its JSON, one key, a remote set over its `fetch`; an app with `jwksUri` whose global `fetch` is the test issuer's): `ERR_JWT_TEST_TOKEN`, 401 `invalid_token`, nothing in the body; the marker refused whatever its value and from a real issuer, and only after the signature and times were checked. |
| `test/advice.test.ts`, `test/advice.ts` | No error message recommends an option that weakens a check (`anyAudience`, `allowUntypedTokens`, `dangerouslyAllowHttp`, `allowRedirects`, `allowClientCredentials`, `allowAnonymous`, `dangerouslyAllowOutsideTests`, and "add it to the algorithms option", "change the typ, audience or issuer option", "raise maxTokenLength") as its first advice or without a condition; a did-you-mean of such an option says "only if": the helpers that assert a refusal (`rejects`, `rejectsWith`, `throws`, the session tests' `configError`) and the `onError` collector of the 35 request cases scan every message the suite produces, and this file triggers each message that names such an option, the verifier's own messages from the WebAssembly binding included. |
| `test/errors.test.ts` | `error.docs` of every code of `ErrorCode` is an anchor `docs/errors.md` really has (as GitHub makes anchors of its headings), on errors from TypeScript and from the WebAssembly module; `message` and `toString()` unchanged. |
| `test/session.test.ts` | Exact cookie attributes; no way to drop `HttpOnly`, `Secure` or `__Host-`; the 4096-byte refusal; secrets (length, repeated bytes, encoding); four request shapes; duplicate cookies; `crypto.subtle.verify`; seeded fuzzing of 1,500+ random, mutated and well-formed forged cookies (`FUZZ_SEED` to replay); absolute expiry; store eviction; hashed IDs; rotation, update and destroy; `ERR_SESSION_GONE` for `update` and `rotate` of a session after a destroy, a rotation and its expiry; `destroy` idempotent (after a destroy, a rotation, an expiry, and twice at once); a rotated secret (a cookie of the old secret verifying while it is listed and not once it is removed; the tag checked under every secret whatever matches, counted through `crypto.subtle.verify`; short, missing, repeated and a fifth secret refused; every copy wiped, a refused one's and those made before a refused entry included). Strict Cookie parsing: the reviewer's comma injection (`pref=x,__Host-session=…`), exact names, no unquoting, duplicates refused, seeded fuzzing with attacker-chosen sibling cookies around the genuine one, 64 KiB headers parsed in linear time. Races with a store that has injected latency and failures: an update racing a sign-out, two concurrent rotations, a failing `delete` or `add` during a rotation, a failing `destroy`. Copies of session objects; the tag bound to the cookie name (two managers sharing a secret refuse each other's cookies; the earlier tag input refused); the manager's copy of the secret wiped after import. |
| `test/auth.test.ts` | The 57 cases of the adapter kit (`checkAdapter`, `latticegate/testing`: scheme spellings, no header, other schemes, a token in the URL, two headers, two credentials in one, two joined by a comma, empty, whitespace, a second word, tab, non-ASCII, comma and padding in tokens, a tampered signature and claims changed after signing, wrong audience, issuer, key and `typ`, expired, RS256, ES256, `none`, HS256, ML-DSA-87 outside the default allow-list, missing scopes, every method with and without a token, a body that does not parse, a planted value, a JWK Set outage) through four request shapes, each checked for status, `WWW-Authenticate`, `Retry-After`, a body that names no reason and echoes nothing the client sent, and the code `onError` receives, whose message must not advise weakening a check; the `pq-web` default and other profiles; `Retry-After` timing; scopes that could inject into `WWW-Authenticate` refused; `onError` for refetches nobody sees; no error message carrying a token, a cookie value or the session secret; 64 KiB hostile `Authorization` values (space and tab runs, commas, padding) answered in under 50 ms, and an over-long one refused before parsing; the order of the `Authorization` checks, as in `latticegate-tower` and Go (two credentials found before the first is read); a transient policy failure not kept; a key source from another copy of the package refused at creation; every configuration error. |
| `test/adapter-kit.test.ts` | The adapter kit itself: its 57 cases and the answers they expect; a reference adapter passes, once and twice on one fixture, case by case too (the outage alone included); an adapter that reads one `Authorization` field, takes a token from the URL, protects GET only, parses the body before the check, keeps a planted value, says why, echoes a header or the body of the request, drops `Cache-Control` or `Retry-After`, answers 401 to every refusal, adds `WWW-Authenticate` to a 503, replaces the fixture's `onError` or keys fails the cases about it, with a problem that says what to change; a `send` that throws or resolves to something else fails its case only; Fetch `Headers`, Node.js headers, text and bytes accepted; fixtures, cases and options from elsewhere refused; the fixture only in a test run. |
| `test/adapters.test.ts` | The adapter kit's 57 cases through Hono (`app.request`, and `@hono/node-server` over a real socket), Express 5 and Express 4, Fastify (route `onRequest` and `authPlugin`), Koa 3 and Koa 2, and NestJS 12 on its Express and its Fastify platform over real sockets (`auth.middleware` with `app.use` and `@UseGuards` or `app.useGlobalGuards`, passing all 57; with `consumer.apply`; the guard form with `@UseGuards` and `app.useGlobalGuards`), and TanStack Start (`createMiddleware().server(requireAuth(...))` as for routes and server functions), each app planting a value where its adapter keeps the result; the gaps that are documented, each case named with the status the framework answers instead: Fastify's route `preHandler` of 0.1 (415 and 400 for the two body cases), the guard form of NestJS (Fastify platform: 415 and 400; Express platform: 400 for JSON that does not parse), also on a route whose guard finds no token of `auth.middleware`, which ran for another path only, and `consumer.apply(auth.middleware)` on Express (400 for JSON that does not parse), and NestJS on either platform with `latticegate/fastify` or `latticegate/express` in front of its body parsing passing all 57; the guard taking the token `auth.middleware` verified (one verification, also with the guard twice), `from(req)` behind the middleware alone, a middleware refusal answered once without the handler and without Nest logging anything; no body in a HEAD answer over a real socket; typed `c.get("auth")`, `req.auth`, `request.auth`, `ctx.state.auth`, `context.auth`; an exception after authentication left to Koa's error handling; a NestJS refusal answered once, with its own status and headers, without the handler running and without Nest logging anything, also behind an asynchronous Fastify `onSend` hook; the guard refusing a context other than HTTP (`ws`) and a platform whose response it cannot write, and `auth.middleware` refusing what is not a Node.js request and response. TanStack Start's real request handler is exercised by the example's end-to-end tests. |
| `test/elysia.test.ts` | The adapter kit's 57 cases through Elysia 1.4 with `app.handle`: the early form, `.onRequest(auth.onRequest).derive(auth)` before a route that reads its body, all 57 (a value planted by an earlier `onRequest` hook and an earlier derive, read from the context once `app.handle` has answered), and with the hook called for a path prefix only, all 57 there and the other paths left alone; the derive form, `.derive(requireAuth(...))` before an `.all()` route (a value planted by an earlier derive and read in `onAfterResponse`), and before a route that reads its body, where Elysia parses JSON before `derive` (the documented gap: Elysia's 400 for JSON that does not parse), also where the hook ran for another prefix only; `derive` taking the token the hook verified (one verification), and refusing before parsing and validation; `auth` typed in the handler, with a claims schema too, and through a plugin's `{ as: "scoped" }` derive; a request without a token refused (401) before body validation (422) and the handler; `.use(requireAuth(...))` by mistake refused at start-up with the line to write instead. Type-checked with `test/tsconfig.elysia.json`, which skips the library check: Elysia 1.4's own declarations do not pass TypeScript 7's (nor do H3's: `test/h3.test.ts` and the H3 examples are checked there too). Not run: Elysia over a real socket (Bun, or `@elysia/node`). |
| `test/paths.test.ts` | The rule behind `under(...)` (`src/paths.ts`, not exported): prefixes refused at creation (none, not a string, an array, no leading slash, a pattern, a dot segment, a character outside unreserved ASCII); whole segments and letter case; percent-encoding at every depth up to eight rounds, a path that still changes after them covered, a malformed escape left as it is (`/100%25` is not `/api`); backslashes, repeated slashes, dot segments, tabs and line breaks; route ids with groups, parameters, optional and rest parameters (read as the route was reached, and with each choice of them left out), matchers and encoded characters, with parameters read as own properties only, and anything unreadable covered. |
| `test/sveltekit.test.ts` | The adapter kit's 57 cases through SvelteKit 3.5 (`test/apps/sveltekit`, built with SvelteKit's Vite plugin and served by its server: over a real socket through `@sveltejs/kit/node` with `platform.req`, as adapter-node serves it, and with `server.respond()`), the hook in SvelteKit's own `sequence()` after one that plants a value in `event.locals.auth`; the documented gap asserted case by case (its production CSRF check answers `POST`, `PUT`, `PATCH` and `DELETE` without a `Content-Type`, with a valid token or without one, with 403 before any hook); `event.locals.auth` and `auth.from(event)` typed with a claims schema, and a token planted in `locals.auth` never taken for a verified one; bad options refused at creation. `under("/api")`: every spelling SvelteKit routes to a protected route is asked for a token (percent-encoded letters and slashes at several depths, letter case, repeated slashes, dot segments), also through a `reroute` hook, a route group, a parameter that fills in the prefix, an optional or a rest parameter in front of it, an encoded route name, and under a base path (`paths.base`), while public routes answer without one and get no `locals.auth`; a remote form (remote functions on in the test app) is asked at its own address and when posted to a public page with `?/remote=`, runs with a valid token, and the documented way to leave remote calls public does not let the posted form past; two `under` hooks in one `sequence()` keep each other's token and drop a planted one; a request the app makes to itself (`event.fetch`) is judged by its own `Authorization` field, not by the outer request's; a request made as SvelteKit's prerenderer makes it (the query of `event.url` unreadable) is let through for a public route and refused below a prefix. Not run: an adapter's own server (adapter-node, Vercel, Cloudflare) and what it serves before the hook. |
| `test/h3.test.ts` | The adapter kit's 57 cases through H3 2.0 (`app.fetch()`, and over a real socket through `toNodeHandler()`) and H3 1.15 (Nitro 2, Nuxt; over a real socket through `toNodeListener()`), as middleware (`app.use(auth)`) and around one handler (`auth.protect(fn)`), after a middleware that plants a value in `event.context.auth`; the token typed in `auth.protect`'s handler and by `auth.from(event)`, a planted one never taken for a verified one; bad options refused at creation; a WebSocket route: H3 2 runs the middleware for the upgrade request, H3 1 does not, and the documented check in the route's `upgrade` hook refuses it there. Not run: a Nitro or Nuxt build. |
| `test/astro.test.ts` | The adapter kit's 57 cases through Astro 7.4 (`test/apps/astro`, run by Astro's dev server in the test process, over a real socket), the middleware in Astro's own `sequence()` after one that plants a value in `context.locals.auth`; the documented gap asserted (on Node.js Astro builds the request from `req.headers`, which keeps the first of two `Authorization` fields, so that case is answered 200); `context.locals.auth` and `auth.from(context)` typed; bad options refused at creation. `under("/api")`: every spelling Astro routes to a protected route is asked for a token, also a route with a parameter that fills in the prefix, a rest parameter in front of it, a rewrite to a protected route, and under a base path, while public routes answer without one; an action runs without a token under `under("/api")` and is asked in all three ways Astro takes a call once `/_actions` (or the action, or its group, or a group in a group, named with dots or as a path) is named, also behind a base path, where the prefix is written without it; the names are not read where no prefix names an action, and a long query of names with dots takes about as long as one of names without; two `under` middlewares in one `sequence()` keep each other's token. The same app built for production (`test/apps/astro-build.mjs`: Astro's in-memory route cache, a route cached by a rule, an i18n fallback by rewrite, a minimal adapter whose server is Astro's own `createApp()`): with no check, Astro answers each of these from the cache before any middleware runs; behind the middleware, for `requireAuth(options)` and for `under(...)`, nothing is stored and the address still asks for a token, for a route that calls `cache.set`, one cached by a rule, one that sends `CDN-Cache-Control` itself, a page whose component calls `cache.set` after the middleware has returned (with a slower middleware in front), a public route that rewrites to a protected one and then asks for the cache in either way, and a protected address that the i18n fallback answers with a public cached page; a refusal is not stored either, and a route outside the prefix is cached as before. An answer whose header fields cannot be changed (one from `fetch()`) leaves as a copy without the two fields; that case was also run under Node.js 22, which CI does not have. Not run: `@astrojs/node` and the other adapters themselves, a CDN cache provider, a `src/fetch.ts` of your own, i18n `domains`, `Astro.callAction`. |
| `test/react-router.test.ts` | The adapter kit's 57 cases through React Router 8.5 in framework mode (`test/apps/react-router`, built with React Router's Vite plugin and run by `createRequestHandler()` with Fetch Requests), around the resource route's loader and action (`auth.protect(fn)`) and as route middleware (`auth.middleware`, after one that plants a value under `auth.context`); the token typed in `protect`'s function and by `auth.from(context)`, a value set under the key by anyone else never taken for a verified one; bad options refused at creation. |
| `test/exchange.test.ts` | `latticegate/exchange` against fake providers whose keys WebCrypto makes (RSA, P-256, Ed25519), no network. Every preset's accepted token minted into an ML-DSA token that `createAuthenticator` accepts with its defaults. Algorithm confusion: HS256/384/512 tokens keyed with the provider's public key in nine encodings (PEM and DER, SPKI and PKCS#1, JWK, JWK Set, modulus bytes and text), `alg: none` with and without a signature in any spelling, RS256 where only ES256 is allowed and the reverse, ten other algorithm names, an attacker's key in `jwk`, `jku`, `x5u` or `x5c` (never fetched), another provider's `kid` (one refetch), a 1024-bit RSA key, a P-384 key, JWKs whose `alg`, `crv`, `use`, `key_ops` or exponent disagree, private or symmetric material, duplicate members and `kid`s in the set; 22 envelope defects. Token kinds per preset: Auth0 ID tokens and other APIs, Clerk without `azp` or with another, JWT-template tokens and pending sessions, Supabase API keys, `service_role`, OAuth-client tokens and HS256 projects. Claims: `exp` past, within the tolerance, now, missing, a string, `null`, infinite, far future; `nbf`, `iat`, `sub`; the minted `exp` never past the provider's or `expiresIn`; every owned claim refused from `mapClaims`; scope escalation; audiences. Isolation: the classical key set refused by name by `jwt.verify` and `createAuthenticator`, the provider's JWK Set (static or remote) verifying nothing, the provider's token refused by `requireAuth` and the minted one accepted. Configuration errors, outages (503, cool-down). 1,200 seeded random mutations of three providers' tokens (`FUZZ_SEED` to replay): none accepted, every failure a `LatticegateError`, none `ERR_INTERNAL`. |
| `test/exchange-http.test.ts` | The RFC 8693 endpoint: the success shape, 41 malformed requests (content types, client authentication, every missing, repeated or unsupported parameter, token types, `resource`, actor and client credentials, scopes, forged tokens, form syntax, non-ASCII bytes), each checked for status, `error`, a generic description, `no-store`, `Pragma` and the `onError` code, and for leaking neither the token nor a client secret; other methods (405, `Allow`); a declared and a streamed body over 32 KiB (read no further than the limit); a body that never ends (fake timers); 503 and 500. Mounted in Hono, Express 5 and 4 (and the body-parser mistake reported) and Fastify over real sockets, two `Content-Type` fields included. Parameters only from the body (never the URL query), `+` and `%20` as spaces, no CORS header ever. `nodeHandler` under Express 4 and 5 and Fastify when something else answered first, with a destroyed socket, a client that leaves mid-body and a response whose writes throw: it never rejects (under Express 4 a rejection would end the process) and never writes twice. |
| `test/exchange-restrictions.test.ts` | For every preset: sender-constrained tokens (DPoP `cnf.jkt`, mutual-TLS `cnf["x5t#S256"]`, any `cnf`) and `authorization_details` refused; ID-token claims (`nonce`, `at_hash`, `c_hash`, `s_hash`) refused, also from `oidc` with `allowUntypedTokens` and an `audience` that is a client ID. A Clerk impersonation token minted with `act.sub` the impersonator (and nothing else of `act`), `actors: "refuse"`, malformed `act`, `may_act` not copied. Auth0 client-credentials tokens and Supabase anonymous users refused by default, exchanged on request. `onExchange`: one `id` per provider token, the same for both spellings of an ES256 signature, refusing reuse. The README's claims table equals the code's. |
| `test/exchange-hardening.test.ts` | `mapClaims` and `scopes` results checked after serialisation (`toJSON`, a Proxy); `createTokenExchange`, `createIssuer`, `createAuthenticator` and `createRemoteJwkSet` unaffected by changes to the objects passed in; the eight Ed25519 points of small order and four non-canonical encodings refused (a forged R = identity, S = 0 token included), real keys accepted; P-256 points off the curve refused; a token without `kid` among several keys, RSA moduli over 8192 bits or with a leading zero, a set of 33 keys, an `aud` of 65 entries, keys of an algorithm the preset does not allow, byte order marks. |
| `test/exchange-differential.test.ts` | The classical verifier against panva's `jose`, configured alike (issuer, audience, algorithms, `typ` `at+jwt`, tolerance, time): 201 valid and mutated RS256, ES256 and EdDSA tokens over four key-set shapes (several keys per algorithm, keys without `kid`, two keys with one `kid`), including both spellings of an ES256 signature, over-long, all-zero and DER signatures, non-canonical base64url tails, numeric edges (`1e400`, `-0`, 2^53 + 1, a fractional `exp`), `__proto__`, byte order marks, escaped duplicate members, `aud` array edges, a non-string `iss` and the tolerance edges of `exp`, `nbf` and `iat`; then 900 seeded mutations over the whole base64url alphabet. Wherever `jose` rejects, the exchange rejects; the 22 kinds of token the exchange alone rejects are listed with the rule that makes it stricter. |
| `test/better-auth.test.ts` | `latticegate/better-auth` against the real `better-auth` package with its in-memory adapter: the token verifies with `createAuthenticator` and carries nothing of the user but `sub`; signed out, with a forged cookie, or over HTTP at any path, nothing; parameters (`audience`, `expiresIn`) refused, so the cookie never yields a token for another audience; a revoked session refused while Better Auth's cookie cache still vouches for it; `mapClaims` and every claim it may not set; options; a broken key stopping Better Auth. After review: an administrator impersonating a user (with Better Auth's admin plugin) yields `act.sub`, or nothing with `actors: "refuse"`; `mapClaims` never sees the session's token and is checked after serialisation and capped at 4096 bytes; the token endpoint is defined server-only, without a path; stateless Better Auth does not start. |
| `test/client.test.ts` | `latticegate/client` against two real HTTP servers on loopback, one origin listed and one not, which record every request, raw headers and body: a planted token never reaches the other origin, through a string, `URL` or `Request` input, a relative URL, a URL with credentials, an origin that differs only by port, scheme, trailing dot or case, or of which a listed one is a prefix, nor through a 301, 302, 303, 307 or 308 redirect, with the runtime's `fetch` and with one that forwards `Authorization` on redirects (shown to forward it first); redirects within listed origins followed with the token, at most five, methods and bodies as Fetch changes them; a 3xx answer without `Location` returned with its body readable; a caller's own `Authorization` header refused; 50 concurrent requests refused at once cost one `refresh` and are each sent again once, and so do 50 refused one after another; a request refused after a refresh ended takes its token; a second 401 returned, never a loop; no refresh for a 401 without `invalid_token`, a 403, a 400, a 503 or a request sent without a token; 19 `WWW-Authenticate` values (several challenges and fields, quoted strings with escapes and commas, case, `token68`, repeated and unterminated parameters) and hostile ones in linear time; `refresh` resolving to `null`, failing (one error object for every waiting request, a fresh refresh after) or to something other than a token, and `getToken` failing or returning one, never shown in an error; abort signals (a waiter aborted, the refresh going on for the others); string, form, `Blob`, bytes, multipart, stream and `Request` bodies sent again byte for byte, and bodies over `maxReplayBytes` refused; every configuration error; an expired token refreshed against `latticegate/auth` and its answers read back by `readAuthFailure`, which never throws on other bodies. No error, no property of the returned function and nothing on the console holds the token. |
| `test/readme.test.ts`, `test/readme-testing.test.ts` | Every TypeScript block of "Protect an API in five minutes", "Keep your identity provider, make everything behind it post-quantum" and "Auth kit reference" equals its file in `examples/kit/`, and each is run (the exchange against a fake Clerk instance, Better Auth in memory; the SvelteKit, Astro and React Router examples in the minimal apps of `test/apps/`; the `latticegate/testing` examples as the Vitest tests they are); the key command of step 1 is run as written; `examples/quickstart.ts` is run with Node.js. |
| `scripts/mutate-kit.mjs` | Breaks 328 security-relevant lines of the kit one at a time, in `dist/` (the runtime path of decision record 0014: the self-test skipped or each of its checks ignored, functions other than the captured ones used, `info()` handing out the decisions, a runtime verdict trusted where the core refused, a partial check from the core accepted, a wrong-length signature sent to the runtime, `jwt.verify` never or always on the runtime, the seed's checks of `jwt.sign` and the JWK functions, the ML-KEM key check left to the runtime, a throw taken as a disagreement or run in WebAssembly when forced, the switch ignored, a context sent to a runtime that cannot pass it; the remote set's sharing, cool-down, cache age, early refresh, size, redirect, URL and key-material rules; the session tag, its label and cookie name, cookie parsing, the conditional store writes, copies, `HttpOnly` and the wiped secret; bearer parsing, its length limit and linear trim; the audience, scope, policy and start-up checks; the issuer's time, audience, `iss`, `jti`, `sub` and `scope` rules; clearing a planted `auth` in each adapter; Fastify's plugin checking in `onRequest`, before the body is parsed; NestJS's `auth.middleware` and Elysia's `auth.onRequest` refusing before the body is parsed, with their headers, and clearing a planted value, and the guard and `derive` taking only the token these verified, never a planted value, or verifying the request themselves; a refusal ending the request in Koa, Elysia, NestJS, SvelteKit, H3 (middleware and `auth.protect`), Astro and React Router (wrapper and middleware); SvelteKit reading adapter-node's `platform.req`, H3 reading H3 1's Node.js request and H3 2's Fetch request; `from()` answering only for verified requests in SvelteKit, Astro and React Router; Elysia's refusal headers, Koa and NestJS reading the Node.js request (repeated headers kept apart), the NestJS guard waiting until its answer has gone out and refusing contexts other than HTTP; the exchange's algorithm allow-list, audience and `azp` rule, issuer comparison, signature check, RSA size and encoding checks, `kid` selection and ambiguity, set and `aud` size limits, keys of other algorithms, duplicate members, byte order marks, private material in a provider's set, Ed25519 small-order and non-canonical keys, P-256 points off the curve, the refusal of `cnf`, `authorization_details` and ID-token claims, `act` carried or refused, Auth0 machine and Supabase anonymous subjects, `onExchange`, the isolation of classical keys from `jwt.verify` and `requireAuth`, the `exp` cap, claim ownership in `mapClaims` and its serialisation, the scopes policy and its serialisation, `oidc`'s `typ`, Clerk's and Supabase's session rules, repeated parameters, `+` in forms, the body limit and timeout, client authentication, `POST`, `nodeHandler` after another answer, option copies in four factories; the Better Auth plugin's store-only session, refusal of stateless Better Auth, missing HTTP route, refused parameters, claim ownership, size cap, impersonation and the session token kept from `mapClaims`; claims schemas: protected claims neither changed nor dropped, issues refusing the token, the schema given a copy, paths without messages, the schema applied by `jwt.verify` and the authenticator, `from()` answering only for verified requests in Express, Fastify, Koa and NestJS; session secrets: any listed secret verifying, every secret checked without an early exit, 32 bytes for each, copies of refused secrets wiped; the test issuer's test-run guard, its marker claim, its single copy of the claims, its http and URL rules, its `fetch` serving one URL, its expired tokens past any tolerance, and real verifiers refusing its tokens; the adapter kit's comparison of status, codes, exact and absent headers and the body, its checks that a refusal says nothing and echoes nothing (headers or body) and that a planted value is gone, the reported `auth`, the outage, the body cases sending their body, two `Authorization` fields, cases of one fixture only, the test-run guard and the marked tokens; option-name suggestions none on a tie; the issuer's single copy of the claims and refusal of the test marker; claims schemas: every protected claim (`client_id`, `cnf`, `roles`, `acr` ...), JSON comparison (lengths, members, arrays against objects), escaped and capped paths, the vendor cap, non-array issues, the time limit and `validate` read once; error advice that never starts with a weakening option; error links built from the code; `latticegate/client`: the origin compared exactly and whole, before any token, a caller's own `Authorization` refused, http only to loopback, `redirect: "manual"`, redirects only to listed origins, at most five and without credentials, only a 401 with `invalid_token` refreshing, one shared refresh and its outcome for later refusals, one retry, the replay limit; `under(...)` in SvelteKit and Astro: a prefix covering whole segments whatever the letter case, a path decoded at every level and its dot segments resolved, the matched route read with and without its optional and rest parameters, the request path as well as the route, a route or a URL that cannot be read counting as covered, prefixes that would cover nothing refused, remote function calls and forms in SvelteKit (the query read from the request's own URL while SvelteKit prerenders, so that a public page is still let through), actions, rewrites and the routed path in Astro, a planted value removed where a hook does not cover the request, a request the server makes to itself judged by its own `Authorization` field and a second field still refused through it, and Astro's route cache turned off for a request that was asked for a token (before the token is checked, where a rewrite leaves or enters a prefix, on the error page) with the cache's header fields taken off the answer; a remote set fetched "after now" or blocked for longer than one cool-down once the clock was set back, and a redirect answer refused without `allowRedirects`; the copy each function makes of its byte arguments at the call, and the zeroing of each copy of a seed) and checks that a test fails for each. Four more candidates are equivalent: dropping `return` before `reply.send()` in the Fastify hook (Fastify stops the hook chain either way), and, in the exchange, the classical verifier's own expiry check and the signature-length check (the `exp` cap and WebCrypto refuse the same tokens with the same codes); and the check that the seed split changes nothing but `priv` (the checks before it already leave nothing else changed). |
| `examples/type-errors.ts` | Mistakes the type definitions reject at compile time under `strict` (forgotten `await` on `verify`, missing `algorithms` or `audience`, `audience` with `anyAudience`, options that do not exist such as `subject` or a misspelt `clockTolerance`, unknown algorithm names, signing with a public JWK, `expiresIn: "1h"`, a claim the `claims` schema does not declare). |
| `scripts/test-exports.mjs` | Packs the tarball and installs it into a fresh project: exact file list, `.wasm` not inlined, every `exports` condition and every auth-kit subpath (`latticegate/koa`, `/elysia`, `/nestjs`, `/sveltekit`, `/h3`, `/astro`, `/react-router`, `/exchange`, `/better-auth` and `/testing` included), unexported paths refused, no kit module loaded by the root entry, use by name from Node.js, Deno and Bun (the kit included, an exchange against a fake provider, the test issuer and a hand-written claims schema among it, with no framework installed; `latticegate/better-auth` with Better Auth installed), TypeScript consumers with `NodeNext` and `Bundler` resolution (the adapters against the real Hono, Express, Fastify, TanStack Start, Koa, Elysia, NestJS, SvelteKit, H3, Astro, React Router and Better Auth types, with a claims schema's type in each, and the early forms of NestJS, `app.use(auth.middleware)` and `consumer.apply(auth.middleware)`, and of Elysia, `.onRequest(auth.onRequest)`), and a Vite SSR bundle (of the kit too) with `ssr.noExternal` (runs where the package is installed; fails with a clear `ERR_WASM_LOAD` where it is not; works after `init(bytes)`; never pairs with another installed version); `latticegate/client`: its import graph is itself and the error class, it runs in Node.js, Deno and Bun, type-checks as a consumer with both resolutions, and a Vite browser app that imports only it holds no `.wasm` and no glue. |
| `test/crypto-path.test.ts` | The runtime path (decision record 0014), on fresh copies of the package: `init({ crypto })` and `LATTICEGATE_CRYPTO` force each path (an invalid value, a late `init`, an unknown option refused); every parameter set passes its self-test on Node.js; a planted wrong known answer (key generation, known signature, implicit-rejection secret) takes that set off the runtime with the reason in `info()`, and under forced `runtime` its calls fail with `ERR_CONFIGURATION`; runtimes played by changing `crypto.subtle`: one without ML-KEM-512, one that accepts every signature, one that skips the encapsulation-key check, one that cannot pass contexts (used for the empty context only), one that fails after its self-test (the core's result stands, the runtime is not used again); no export that takes a seed is called on the runtime path, and the module's memory holds no seed. |
| `test/crypto-differential.test.ts` | One copy forced to each path: keys, signatures (three contexts, three message sizes), encapsulations (implicit rejection included), JWKs and tokens made on each verify on the other, every parameter set; tokens byte for byte up to the signature; mutated keys, signatures, ciphertexts, tokens and private JWKs (wrong lengths, names, contexts, flipped bits, expired and forged, duplicate and escaped members, a `pub` of another key, bad claims with a bad key) refused by both with the same code, kind and message. |
| `scripts/test-browser.mjs` | Real Chrome: Vite build under a strict CSP, the CSP failure path, no bundler, Vite dev server; which parameter sets run on Chrome's own WebCrypto; cross-check against Chrome's native ML-DSA and ML-KEM in both directions; `latticegate/client` in a page without a bundler (the token to the page's origin only, one refresh for five refused `POST`s, each sent again with its body over HTTP/1.1, a redirect refused, no WebAssembly loaded). |
| `scripts/test-workerd.mjs` | Wrangler bundling and a local workerd run, `latticegate/client` included, and `latticegate/jwks` with workerd's own `fetch` against an issuer the script serves: the set fetched and a token verified with it, a redirect refused, and followed with `allowRedirects` (needs `WRANGLER=/path/to/wrangler`; not run in CI). |
| [`bindings/wasm/tests`](https://github.com/BetaBots-LLC/latticegate/tree/main/bindings/wasm/tests) | The same logic natively in Rust, with a longer randomized test. |

```sh
pnpm test            # vitest; LATTICEGATE_CRYPTO=wasm or =runtime forces one path
pnpm typecheck       # sources, examples (including the expected type errors), tests
pnpm lint            # Biome
pnpm test:exports    # tarball, exports map, Node.js/Deno/Bun, TypeScript consumers
pnpm test:browser    # Chrome via playwright-core (CHROME_PATH to override)
pnpm test:mutants    # every auth-kit mutant must make a test fail
WRANGLER=... pnpm test:workerd
```

Not tested: Firefox and Safari; timing behaviour of the WebAssembly build in
any engine (no dudect-style measurement has been run); the other bundlers
and runtimes listed under [Where it runs](#where-it-runs).

## Building from source

Requirements: Rust with the `wasm32-unknown-unknown` target
(`rustup target add wasm32-unknown-unknown`), Node.js 20 or later, pnpm.

```sh
pnpm install                          # at the repository root
pnpm --filter latticegate build      # = node packages/latticegate/scripts/build.mjs
```

[`scripts/build.mjs`](scripts/build.mjs) runs every step: `cargo build
--release --target wasm32-unknown-unknown` of
[`bindings/wasm`](https://github.com/BetaBots-LLC/latticegate/tree/main/bindings/wasm); `wasm-bindgen --target web` with the
CLI version that matches the crate in `bindings/wasm/Cargo.lock` (installed
under `target/tools` if missing; wasm-pack is not used); `wasm-opt -Oz` from
the pinned `binaryen` package; `tsc`. The binding crate has its own Cargo
workspace and lock file, so wasm-bindgen stays out of the main workspace's
dependency graph.

## Licence

MIT OR Apache-2.0.
