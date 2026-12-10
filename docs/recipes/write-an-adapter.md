# Write an adapter

**Use it when** your framework has no `requireAuth` in this package and you
want one held to the same bar as those it ships. An adapter is a few lines
over `createAuthenticator` from `latticegate/auth`; what makes it
trustworthy is a list of requests it must answer correctly. That list is
published as the adapter kit in `latticegate/testing`: `adapterCases`
lists the requests, and `checkAdapter` sends each one through your app and
reports, case by case, what the answer got wrong. Every adapter in this
package (Hono, Express, Fastify, TanStack Start, Koa, Elysia, NestJS,
SvelteKit, H3, Astro, React Router) is tested with it. Some fail cases
that the framework answers before any hook an adapter can use, as their
documentation says: the guard form of NestJS and the `derive` form of
Elysia on a route that reads its body (the body is parsed first; their
early forms, NestJS's `auth.middleware` and Elysia's `auth.onRequest`,
refuse before it and pass every case), SvelteKit (its CSRF check answers a
`POST`, `PUT`, `PATCH` or `DELETE` without a `Content-Type` with 403, with a
token or without one), and
Astro on Node.js (Node.js keeps only the first of two `Authorization`
fields).

This recipe writes an adapter for plain Node.js `http` servers, which this
package does not ship, in about thirty lines, and tests it with the kit. For
a framework whose request is a Fetch `Request`, the same steps apply; the
[any-framework recipe](any-framework.md) shows where the two calls go in a
Fetch handler and in Next.js.

## What an adapter does

1. **Create the authenticator once**, from the options it is given:
   `createAuthenticator(options)` checks them at once, so a mistake fails
   at start-up, and its cached JWK Set is shared by every request.
2. **Clear the place where it keeps the result** (`req.auth`,
   `ctx.state.auth`, a context variable) before anything else, so that a
   value set by code earlier in the chain never passes for a verified token.
3. **Authenticate the request itself**: pass the framework's request (a
   Node.js request, whose `headersDistinct` keeps a repeated
   `Authorization` field apart, or a Fetch `Request`), never one header
   value you picked. Two `Authorization` fields must be refused.
4. **On success**, keep the verified token where the route reads it, and
   run the route. **On failure**, answer `auth.failure(error)` exactly:
   its status, every one of its headers and its JSON body. It never says
   why; the reason goes to `onError`.

## The adapter

<!-- tested: ../../packages/latticegate/examples/adapter/node-http.ts -->
```ts
import type { IncomingMessage, ServerResponse } from "node:http";
import { type AuthenticatorOptions, type AuthResult, createAuthenticator } from "latticegate/auth";

/** A request the adapter let through: `req.auth` is its verified token. */
export type AuthenticatedRequest = IncomingMessage & { auth: AuthResult };
export type Handler = (req: AuthenticatedRequest, res: ServerResponse) => void | Promise<void>;

/** `protect(handler)` runs `handler` only for a request with a valid bearer token. */
export function requireAuth(options: AuthenticatorOptions) {
  // Once, not per request: bad options fail here, at start-up, and every request shares the cached JWK Set.
  const auth = createAuthenticator(options);
  return (handler: Handler) => async (req: IncomingMessage & { auth?: AuthResult }, res: ServerResponse) => {
    // Whatever earlier code put in req.auth is gone before anything can read it.
    delete req.auth;
    try {
      // The request itself, not one header value: two Authorization fields are noticed and refused.
      req.auth = await auth.authenticate(req);
    } catch (error) {
      // 400, 401, 403, 503 or 500, with WWW-Authenticate or Retry-After and no-store; never why.
      const { status, headers, body } = auth.failure(error);
      res.writeHead(status, { ...headers, "content-type": "application/json" });
      res.end(JSON.stringify(body));
      return;
    }
    await handler(req as AuthenticatedRequest, res);
  };
}
```

An app uses it like any `node:http` handler:

```ts no-run
import { createServer } from "node:http";
import { requireAuth } from "./node-http.ts";

const protect = requireAuth({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://id.example.com/.well-known/jwks.json",
  scopes: ["orders:read"],
});
createServer(protect((req, res) => res.end(JSON.stringify({ user: req.auth.claims.sub })))).listen(3000);
```

## Test it with the kit

The kit needs three things from your test:

- **The adapter, built from the fixture.** `createAdapterFixture()` makes an
  issuer with a key that exists only in the test process, and
  `fixture.authenticatorOptions()` the options to build the adapter from
  (`issuer`, `audience`, `keys`, `scopes: ["orders:read"]` and an `onError`
  through which the kit sees each code). Like `createTestIssuer`, it runs
  only in a test run, and every verifier not built from these options
  refuses its tokens.
- **A protected route**, `/api/orders`, for every method, that answers
  `{ user: auth.claims.sub }` as JSON.
- **`send(request)`**: deliver one request to that route and resolve to
  `{ status, headers, body }` as the client received them. `request` has
  `method`, `path` (with the query string) and `headers`, a list of
  `[name, value]` pairs in which a name may appear twice: send those as two
  fields where the transport can (Node.js `http.request` with a flat
  array); Fetch `Headers` join them with ", ", which the kit also accepts.
  In four cases `request.plant` is set: put it where the adapter keeps its
  result before the adapter runs, as earlier code could, and add `auth` to
  the answer: what is there once the answer has been written. In two cases
  `request.body` is set: send it as the request's body, as it is, with
  the `Content-Type` among the headers.

`checkAdapter` resolves to a report and asserts nothing itself, so it works
with any test runner: assert `report.ok`, with `report.summary` (one line
per case, saying what was wrong and what to change) as the message. With
`node:test`:

<!-- tested: ../../packages/latticegate/examples/adapter/node-http.test.ts -->
```ts
import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer, request } from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import { type AdapterAnswer, type AdapterRequest, checkAdapter, createAdapterFixture } from "latticegate/testing";
import { requireAuth } from "./node-http.ts";

test("the node:http adapter passes the adapter kit", async () => {
  const fixture = await createAdapterFixture();
  const protect = requireAuth(fixture.authenticatorOptions());
  const orders = protect((req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ user: req.auth.claims.sub }));
  });

  // The kit's planted cases: what code before the adapter puts in req.auth, and what is there afterwards.
  let planted: object | undefined;
  let after: Promise<unknown> = Promise.resolve();
  const server = createServer((req, res) => {
    after = new Promise((resolve) => res.on("finish", () => resolve((req as { auth?: unknown }).auth)));
    if (planted !== undefined) Object.assign(req, { auth: planted });
    return orders(req, res);
  }).listen(0, "127.0.0.1");
  await once(server, "listening");
  const { port } = server.address() as AddressInfo;

  // One request over a real socket: a header named twice is sent as two fields, and the body, if any, as it is.
  const send = (r: AdapterRequest) =>
    new Promise<AdapterAnswer>((resolve, reject) => {
      planted = r.plant;
      const length = r.body === undefined ? [] : ["content-length", String(Buffer.byteLength(r.body))];
      const headers = ["host", `127.0.0.1:${port}`, ...length, ...r.headers.flat()];
      request({ host: "127.0.0.1", port, method: r.method, path: r.path, headers }, (res) => {
        let body = "";
        res.setEncoding("utf8").on("data", (chunk: string) => {
          body += chunk;
        });
        res.on("end", async () =>
          resolve({ status: res.statusCode ?? 0, headers: res.headers, body, auth: await after }),
        );
      })
        .on("error", reject)
        .end(r.body);
    });

  try {
    const report = await checkAdapter({ fixture, send });
    assert.ok(report.ok, report.summary);
  } finally {
    server.close();
  }
});
```

Run it with `node --test` (Node.js 22.18 or later runs the TypeScript
directly). With Vitest or Jest the same code runs with their `test`. For
one test per case, pass the cases one at a time:

```ts no-run
for (const item of await adapterCases(fixture)) {
  test(item.name, async () => {
    const report = await checkAdapter({ fixture, send, cases: [item] });
    assert.ok(report.ok, report.summary);
  });
}
```

## What the kit checks

57 requests to `/api/orders`, each with the answer it must get (the same
requests, exported as data in `vectors/adapter-cases/cases.json`, run
against the Rust, Go and Python middleware too):

| Requests | Answer |
| --- | --- |
| A valid token, with the scheme as `Bearer`, `bearer`, `BEARER`, `BeArEr`, or followed by several spaces | 200, the route's `{ "user": "alice" }`; `onError` not called |
| No `Authorization` header; another scheme (`Basic`); no space after `Bearer`; a token in the query string only | 401, `WWW-Authenticate: Bearer` |
| Two `Authorization` fields; two credentials in one field (`Basic …, Bearer …`), or two `Bearer` credentials joined by a comma, as a proxy or a WSGI server joins two fields | 400, `Bearer error="invalid_request"` |
| `Bearer` without a token or followed by spaces only; whitespace, a comma, `=` or a byte that is not visible ASCII in the token; a second word after a valid token; a tab after `Bearer`; a byte that is not visible ASCII in the scheme | 400, `Bearer error="invalid_request"` |
| Not a JWT; a tampered signature; claims changed after signing; another audience or issuer; a key the issuer never published; expired; `RS256`, `ES256`, `none` or `HS256`; ML-DSA-87, outside the default allow-list; `typ: JWT` instead of `at+jwt` | 401, `Bearer error="invalid_token"` |
| No `orders:read` scope: another scope, one that only starts like it, none at all | 403, `Bearer error="insufficient_scope", scope="orders:read"` |
| `HEAD`, `OPTIONS`, `POST`, `PUT`, `PATCH` and `DELETE` with a valid token; the same without one | 200 (the route ran); 401, `Bearer` |
| `POST` without a token, with a body of a type the server cannot parse (`application/x-unknown`), or with JSON that does not parse | 401, `Bearer`: refused before the framework parses the body, never its 415 or 400 |
| A value planted before the adapter, then a valid token, no token, a malformed header, an expired token, a token without the scope | as above, and afterwards the verified token, or nothing |
| The issuer's JWK Set cannot be fetched (the kit takes it offline) | 503, `Retry-After: 30`, no `WWW-Authenticate` |

Every refusal must also carry `Cache-Control: no-store` and exactly the
JSON body of `auth.failure(error)`, contain no word that says why
(`expired`, `signature`, `audience`, `issuer`, `kid`, an `ERR_` code, ...)
and nothing of the request's headers or body, and `onError` must receive its code
exactly once. Over a real HTTP stack a `HEAD` answer has no body; the kit
does not compare one.

## Adapters maintained elsewhere that pass the kit

| Framework | Package | Passes the kit of | Where it is run |
| --- | --- | --- | --- |
| None yet | | | |

To be listed, open a pull request that adds a row: the framework, the
package on npm (or JSR), the latticegate version whose kit it passes, and a
link to the CI job that runs `checkAdapter` with every case, not a subset.
The kit gains cases only in minor releases
([Versioning](../versioning.md#the-adapter-kit)); when one comes out, run
the kit of that version again and update the row. A row says that the
adapter passed the kit's cases, nothing more: nobody here has reviewed its
code.

## Things to get right

- **The earliest hook that sees the headers.** Refuse an unauthenticated
  request before the framework reads, parses or validates its body (Fastify:
  `onRequest`, not `preHandler`; Express and Koa: before any body parser).
  Otherwise a caller who has not authenticated gets the framework's 415 or
  400, which tells it something about the route, and the server parses a
  body it is about to refuse. The two body cases check it.
- **The request, not a header string.** Node.js keeps only the first
  `Authorization` field in `req.headers`; `auth.authenticate(req)` reads
  `req.headersDistinct` and notices the second.
- **Never let a refusal reach the route.** Answer it and stop; errors the
  route throws after authentication are the app's, as without the adapter.
- **Keep the fixture's `onError`.** The kit compares codes through it; if
  your adapter needs its own, call the fixture's from it.

## What can go wrong

| Symptom | Code | Fix |
| --- | --- | --- |
| `createAdapterFixture` rejects | [`ERR_CONFIGURATION`](../errors.md#err_configuration) | This is not a test run: run the test with your test runner, or set `NODE_ENV=test`. |
| `onError received nothing, expected ...` in every refusal | none | The adapter was not built from `fixture.authenticatorOptions()`, or its `onError` replaced the fixture's. |
| Every valid token is refused | [`ERR_JWT_TEST_TOKEN`](../errors.md#err_jwt_test_token), [`ERR_JWT_KEY_NOT_FOUND`](../errors.md#err_jwt_key_not_found) | The adapter's keys are not the fixture's: build it from `fixture.authenticatorOptions()`. |
| `two Authorization headers: answered 200` | none | The adapter passed one header value; pass the request itself. |
| `send did not report auth` | none | For a request with `plant`, add `auth` to the answer: what is where the adapter keeps its result once the answer is written. |
| `POST without a token, with a body ...: answered 415` (or 400) | none | The framework parsed the body before the check ran. Move the check to the earliest hook that sees the headers (Fastify: `onRequest`). A framework that parses before any hook an adapter can use cannot pass these two cases: say so in its documentation. |
| `POST without a token: answered 415` (no body in the case) | none | Your client sent `POST` without a body and without `Content-Length: 0`, and the check runs after body parsing. Move the check to an earlier hook, or send `Content-Length: 0` as fetch does. |
