# Test protected routes

**Use it when** you test routes behind `requireAuth` (or
`createAuthenticator`) and want real tokens without a real identity
provider. `createTestIssuer` from `latticegate/testing` makes an issuer
with a fresh ML-DSA key that exists only in the test process, the tokens
your tests need (valid ones, and the failures a test wants to see refused),
and the options for the middleware under test. Your app's verification code
runs as in production: the same middleware, the same checks, the same
answers.

It is for tests only. `createTestIssuer` runs only in a test run: when
`NODE_ENV` is exactly `test` or a test runner's own variable is set
(`VITEST`, `JEST_WORKER_ID`, and `NODE_TEST_CONTEXT`, which `node --test`
sets); anywhere else, including where the environment cannot be read (Deno
without `--allow-env`, Workers, a browser), it rejects with
`ERR_CONFIGURATION` (an end-to-end test of a production build may pass
`dangerouslyAllowOutsideTests: true`). Every token it makes carries
`latticegate_test_token: true`, and every verifier refuses such a token
([`ERR_JWT_TEST_TOKEN`](../errors.md#err_jwt_test_token), 401) unless it
was built from that test issuer's `authenticatorOptions()`, even one that
trusts the test issuer's key. A test issuer that reaches a real app fails
loudly.

| `tokenFor(claims, option)` | A verifier answers | `onError` code |
| --- | --- | --- |
| none | the route runs | none |
| `{ expired: true }` | 401 | [`ERR_JWT_EXPIRED`](../errors.md#err_jwt_expired) |
| `{ wrongAudience: true }` | 401 | [`ERR_JWT_AUDIENCE_MISMATCH`](../errors.md#err_jwt_audience_mismatch) |
| `{ wrongIssuer: true }` | 401 | [`ERR_JWT_UNKNOWN_ISSUER`](../errors.md#err_jwt_unknown_issuer) |
| `{ tampered: true }` (its payload changed after signing) | 401 | [`ERR_JWT_SIGNATURE_INVALID`](../errors.md#err_jwt_signature_invalid) |
| `{ classical: true }` (a header naming RS256; nothing signs it) | 401 | [`ERR_JWT_ALGORITHM_NOT_ALLOWED`](../errors.md#err_jwt_algorithm_not_allowed) |
| claims without a required scope | 403 | [`ERR_INSUFFICIENT_SCOPE`](../errors.md#err_insufficient_scope) |

So build the middleware from its options, in one function your app calls
with its production options (`{ issuer, audience, jwksUri }`), and give it
`issuer.authenticatorOptions()` in tests. The blocks below use Node.js's
test runner: run them with `node --test`, not plain `node`, which is no
test run. With Vitest, the same code runs with
`import { test, expect } from "vitest"`.

## Hono

```ts
import assert from "node:assert/strict";
import { test } from "node:test";
import { Hono } from "hono";
import { type AuthenticatorOptions, requireAuth } from "latticegate/hono";
import { createTestIssuer } from "latticegate/testing";

// The app, built from its auth options. Production:
// createApp({ issuer: "https://id.example.com", audience: "orders-api", jwksUri: "https://id.example.com/.well-known/jwks.json" })
function createApp(auth: AuthenticatorOptions) {
  return new Hono()
    .use("/api/*", requireAuth({ ...auth, scopes: ["orders:read"] }))
    .get("/api/orders", (c) => c.json({ user: c.get("auth").claims.sub }));
}

const issuer = await createTestIssuer({ audience: "orders-api" });
const app = createApp(issuer.authenticatorOptions());
const get = async (token: string) => app.request("/api/orders", { headers: { authorization: `Bearer ${token}` } });
const claims = { sub: "user-123", scope: "orders:read" };

test("a valid token reaches the route", async () => {
  assert.deepEqual(await (await get(await issuer.tokenFor(claims))).json(), { user: "user-123" });
});

test("every kind of bad token is refused", async () => {
  for (const fault of ["expired", "wrongAudience", "wrongIssuer", "tampered", "classical"] as const) {
    assert.equal((await get(await issuer.tokenFor(claims, { [fault]: true }))).status, 401, fault);
  }
  assert.equal((await get(await issuer.tokenFor({ sub: "user-123" }))).status, 403); // no scope
  assert.equal((await app.request("/api/orders")).status, 401); // no token
});

test("the same app with its production options refuses the test issuer's tokens", async () => {
  // As if the test issuer had reached production: its key served at the app's jwksUri.
  const production = createApp({ issuer: issuer.issuer, audience: "orders-api", jwksUri: issuer.jwksUri });
  const realFetch = globalThis.fetch;
  globalThis.fetch = issuer.fetch;
  try {
    const response = await production.request("/api/orders", {
      headers: { authorization: `Bearer ${await issuer.tokenFor(claims)}` },
    });
    assert.equal(response.status, 401); // ERR_JWT_TEST_TOKEN in onError
  } finally {
    globalThis.fetch = realFetch;
  }
});
```

## Express: an app built from its options

```ts
import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import express from "express";
import { type AuthenticatorOptions, requireAuth } from "latticegate/express";
import { createTestIssuer } from "latticegate/testing";

// Production: createApp({ issuer, audience, jwksUri }).
function createApp(auth: AuthenticatorOptions) {
  const app = express();
  app.use("/api", requireAuth({ ...auth, scopes: ["orders:read"] }));
  app.get("/api/orders", (req, res) => {
    res.json({ user: req.auth?.claims.sub });
  });
  return app;
}

test("GET /api/orders over a real socket", async () => {
  const issuer = await createTestIssuer({ audience: "orders-api" });
  const server = createApp(issuer.authenticatorOptions()).listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/api/orders`;
  const get = (token: string) => fetch(url, { headers: { authorization: `Bearer ${token}` } });
  try {
    const claims = { sub: "user-123", scope: "orders:read" };
    assert.deepEqual(await (await get(await issuer.tokenFor(claims))).json(), { user: "user-123" });
    assert.equal((await get(await issuer.tokenFor(claims, { expired: true }))).status, 401);
  } finally {
    server.close();
  }
});
```

## TanStack Start: a server function

A server function runs behind its middleware inside Start; outside it,
`runRequestMiddleware` runs that middleware (and those it depends on)
against a `Request` and hands the context to your handler, where
`context.auth` is typed and present:

```ts
import assert from "node:assert/strict";
import { test } from "node:test";
import { createMiddleware, createServerFn } from "@tanstack/react-start";
import { requireAuth, runRequestMiddleware } from "latticegate/tanstack-start";
import { createTestIssuer } from "latticegate/testing";

// The server function's body as a plain function, so that a test can call it after the middleware.
const ordersFor = (subject: string | undefined) => ({ user: subject, orders: [] });
export const listOrders = createServerFn()
  .middleware([
    createMiddleware().server(
      requireAuth({
        issuer: "https://id.example.com",
        audience: "orders-api",
        jwksUri: "https://id.example.com/.well-known/jwks.json",
      }),
    ),
  ])
  .handler(async ({ context }) => ordersFor(context.auth.claims.sub));

// In the test: the same requireAuth, with the test issuer's options.
const issuer = await createTestIssuer({ audience: "orders-api" });
const auth = createMiddleware().server(requireAuth(issuer.authenticatorOptions()));
const call = (token: string) =>
  runRequestMiddleware(
    auth,
    new Request("https://app.example.com/_serverFn/listOrders", { headers: { authorization: `Bearer ${token}` } }),
    ({ context }) => Response.json(ordersFor(context.auth.claims.sub)),
  );

test("listOrders runs only for a valid token", async () => {
  const ok = await call(await issuer.tokenFor({ sub: "user-123" }));
  assert.deepEqual(await ok.json(), { user: "user-123", orders: [] });
  assert.equal((await call(await issuer.tokenFor({ sub: "user-123" }, { tampered: true }))).status, 401);
});
```

## Things to get right

- **Test the refusals, not only the happy path.** A route that answers an
  expired or tampered token is the bug these tests exist to catch.
- **Build the verifier from `authenticatorOptions()`.** A verifier built
  any other way (with `jwksUri`, or with the test issuer's `jwks()`) refuses
  test tokens by design; that is what keeps a test issuer out of
  production.
- **Never in production code.** Import `latticegate/testing` only from test
  files; in an app it refuses to start when `NODE_ENV` is `production`,
  and real verifiers refuse its tokens.

## What can go wrong

| Symptom | Code | Fix |
| --- | --- | --- |
| Every test token gets 401 | [`ERR_JWT_TEST_TOKEN`](../errors.md#err_jwt_test_token) | The verifier under test was not built from `issuer.authenticatorOptions()`: build the middleware from options and pass those. |
| Production refuses tokens with `ERR_JWT_TEST_TOKEN` | [`ERR_JWT_TEST_TOKEN`](../errors.md#err_jwt_test_token) | A test issuer reached production: remove it; real tokens come from `createIssuer`. |
| `createTestIssuer` rejects | [`ERR_CONFIGURATION`](../errors.md#err_configuration) | This is not a test run: run the tests with your test runner (`node --test`, Vitest, Jest, `bun test`) or set `NODE_ENV=test` (Deno: `NODE_ENV=test deno test --allow-env=NODE_ENV`). Only in an end-to-end test of a production build, pass `dangerouslyAllowOutsideTests: true`. |
| `tokenFor` rejects | [`ERR_INVALID_ARGUMENT`](../errors.md#err_invalid_argument) | `sub` is required; one failure option per token; `exp`, `iat`, `nbf`, `jti` and `latticegate_test_token` are set by the issuer (use `expiresIn`). |
