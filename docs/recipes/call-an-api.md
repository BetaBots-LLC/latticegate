# Call an API with the token

**Use it when** your code calls an API protected by `requireAuth` (or any API
that takes `Authorization: Bearer`): a single-page app that holds an access
token and calls a separate API, a backend-for-frontend that calls a service
with the session's token, a service that calls another. `createAuthFetch`
from `latticegate/client` is a `fetch` that attaches the token to the origins
you list and to no other, gets a new token once when the API says the token
is no longer valid, however many requests are waiting, and sends each of
them again once. Nothing in it is specific to post-quantum tokens: it sends
whatever bearer token you give it.

It loads neither the WebAssembly module nor any cryptography, so it costs a
browser app about 6 KB gzipped, and it runs in browsers, Node.js 20 or later,
Deno, Bun and Cloudflare Workers.

## TypeScript

An API behind `requireAuth`, and a client whose first token has expired:
three requests at once are refused, one refresh serves them all, and each
is sent again once, the `POST` with its body.

```ts
import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import express from "express";
import { createAuthFetch, readAuthFailure } from "latticegate/client";
import { requireAuth } from "latticegate/express";
import { createIssuer } from "latticegate/issuer";

// --- The API, protected as in "Protect an API" ----------------------------------------------
const app = express();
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
app.post("/api/orders", express.json(), (req, res) => {
  res.status(201).json({ created: req.body });
});
const server = app.listen(0, "127.0.0.1");
await new Promise((resolve) => server.once("listening", resolve));
const API = `http://127.0.0.1:${(server.address() as AddressInfo).port}`; // https://api.example.com in production

// --- Where the token comes from is yours: your sign-in, your refresh endpoint --------------
// Here the issuer signs in-process, and the first token is an hour old: expired.
const issuer = await createIssuer({
  issuer: "https://id.example.com",
  key: process.env.ISSUER_PRIVATE_JWK,
  audience: "orders-api",
});
const claims = { sub: "user-123", scope: "orders:read" };
let accessToken: string | null = await issuer.sign(claims, { currentDate: new Date(Date.now() - 3_600_000) });
let refreshes = 0;

// --- The client -----------------------------------------------------------------------------
const api = createAuthFetch({
  origins: [API], // the token goes to this origin, and to no other
  getToken: () => accessToken, // null: the request goes without a token
  refresh: async () => {
    // Called once for every request refused with 401 invalid_token while it runs.
    refreshes += 1;
    accessToken = await issuer.sign(claims); // in an app: your refresh endpoint; null when signed out
    return accessToken;
  },
});

const answers = await Promise.all([
  api(`${API}/api/orders`),
  api(`${API}/api/orders?page=2`),
  api(`${API}/api/orders`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ item: "widget" }),
  }),
]);
assert.deepEqual(
  answers.map((answer) => answer.status),
  [200, 200, 201],
);
assert.equal(refreshes, 1);
assert.deepEqual(await answers[2]?.json(), { created: { item: "widget" } });

// A refusal a new token does not fix comes back as it is; readAuthFailure reads it into the server's codes.
const unscoped = createAuthFetch({ origins: [API], getToken: () => issuer.sign({ sub: "user-123" }) });
const refusal = await readAuthFailure(await unscoped(`${API}/api/orders`));
assert.equal(refusal?.status, 403);
assert.equal(refusal?.error, "insufficient_scope");
assert.deepEqual(refusal?.scopes, ["orders:read"]);

server.close();
```

The token stays on the origins you list, redirects included: a request to
another origin goes out as it is, without it, and a redirect from the API to
another origin is refused before anything is sent there.

```ts
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { createAuthFetch } from "latticegate/client";

const listen = async (server: Server) => {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
};
// Another origin, which records the Authorization header of every request it receives.
const seen: (string | undefined)[] = [];
const elsewhere = createServer((req, res) => {
  seen.push(req.headers.authorization);
  res.end("file");
});
const OTHER = await listen(elsewhere);
// The API: /download redirects to the other origin.
const apiServer = createServer((req, res) => {
  if (req.url === "/download") res.writeHead(302, { location: `${OTHER}/file` }).end();
  else res.end(req.headers.authorization === "Bearer token-123" ? "orders" : "no token");
});
const API = await listen(apiServer);

const api = createAuthFetch({ origins: [API], getToken: () => "token-123" });
assert.equal(await (await api(`${API}/orders`)).text(), "orders");
assert.equal(await (await api(`${OTHER}/file`)).text(), "file"); // sent as it is, without the token
await assert.rejects(api(`${API}/download`), { code: "ERR_CLIENT_REDIRECT_REFUSED" });
assert.deepEqual(seen, [undefined]); // the other origin got one request, and never the token

elsewhere.close();
apiServer.close();
```

In a single-page app, keep the token in memory, and get a new one from your
authorization server's refresh endpoint:

```ts no-run
import { createAuthFetch } from "latticegate/client";

let accessToken: string | null = null; // set at sign-in; never in localStorage

export const api = createAuthFetch({
  origins: ["https://api.example.com"],
  getToken: () => accessToken,
  refresh: async () => {
    const response = await fetch("https://auth.example.com/token/refresh", { method: "POST", credentials: "include" });
    accessToken = response.ok ? ((await response.json()) as { access_token: string }).access_token : null;
    return accessToken; // null: the session is over, and each waiting request gets its 401
  },
});
```

If the browser does not need the token at all, it is better kept on the
server behind an opaque session cookie
([Keep the token on the server](server-side-session.md)); then this client
runs on the server, for the server's calls to the API, as the
[TanStack Start example](../../examples/tanstack-start-auth/README.md)
does.

Things to get right:

- **List every origin, exactly.** `https://api.example.com` is not
  `https://api.example.com:8443`, `http://api.example.com` or
  `https://api.example.com.`. There are no wildcards and no default.
  `http:` is accepted for `localhost`, `127.0.0.0/8` and `[::1]` only.
- **Do not set `Authorization` yourself** on a request to a listed origin:
  the client refuses it (`ERR_INVALID_ARGUMENT`) rather than replace or send
  it. For a request that must carry another credential, use `fetch`.
- **`refresh` resolves to the new access token** and stores it where
  `getToken` finds it, or resolves to `null` when the session is over. It is
  called only for `401` with `WWW-Authenticate: Bearer error="invalid_token"`;
  a request is sent again once, never in a loop.
- **Large bodies.** A body is kept up to `maxReplayBytes` (1 MiB) so that it
  can be sent again after a refresh or a 307/308 redirect. A larger one is
  sent once; if it must be sent again, the request rejects with
  `ERR_CLIENT_BODY_NOT_REPLAYABLE` and you send it again.
- **Redirects** are followed only to listed origins, at most five; in a
  browser, which hides where a redirect goes, none is. Call the final URL.

## What can go wrong

| Symptom | Code | Fix |
| --- | --- | --- |
| Creating the client throws | [`ERR_CONFIGURATION`](../errors.md#err_configuration) | An origin with a path, `*`, a user name, another scheme, or `http:` to a host that is not this machine: write the origin exactly, over https. |
| A request rejects before it is sent | [`ERR_INVALID_ARGUMENT`](../errors.md#err_invalid_argument) | The request already has an `Authorization` header, or `mode: "no-cors"`: remove it. |
| A request rejects before it is sent | [`ERR_CLIENT_TOKEN_FAILED`](../errors.md#err_client_token_failed) | `getToken` threw, or returned something other than the token or `null`. |
| Requests reject after a 401 | [`ERR_CLIENT_REFRESH_FAILED`](../errors.md#err_client_refresh_failed) | `refresh` failed (see `cause`): ask the user to sign in again. |
| An upload rejects after a 401 or a 307 | [`ERR_CLIENT_BODY_NOT_REPLAYABLE`](../errors.md#err_client_body_not_replayable) | Send it again; the new token is in place. Or raise `maxReplayBytes`. |
| A call rejects at a redirect | [`ERR_CLIENT_REDIRECT_REFUSED`](../errors.md#err_client_redirect_refused) | Call the final URL; list its origin only if the token belongs there. |
| 401 that is not refreshed | none | The API sent no `invalid_token` (no token, or another scheme), or `getToken` returned `null`: sign in. |
| 403 | none | The token lacks a scope: `readAuthFailure(response).scopes` names it; ask for it at sign-in. |
