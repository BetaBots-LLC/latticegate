# Keep the token on the server

**Use it when** browsers use your app. An ML-DSA-65 token is about 4.7 KB,
more than the 4,096 bytes browsers must store per cookie, and a token in
browser storage is readable by any script on the page. So the browser gets
a small opaque session cookie (105 bytes as the browser sends it; `HttpOnly`, `Secure`,
`SameSite=Lax`, `__Host-` prefix) from `createSessionManager`, and the
post-quantum access token stays in the server-side session, which sends it
on to your APIs in `Authorization: Bearer`. This is the
backend-for-frontend pattern.

The cookie is protected with HMAC-SHA-256 and a 256-bit key. NIST IR 8547,
Section 4.1.3, says approved symmetric primitives with at least 128 bits of
classical security "are believed to meet the requirements of at least
Category 1 security" against quantum attack; on that basis latticegate
treats such a cookie as needing no post-quantum signature.

The complete, tested version of this pattern is the
[TanStack Start example](../../examples/tanstack-start-auth/README.md)
(`pnpm --filter tanstack-start-auth dev`).

## TypeScript

```ts
import { Hono } from "hono";
import { LatticegateError } from "latticegate";
import { createIssuer } from "latticegate/issuer";
import { requireAuth } from "latticegate/hono";
import { createMemorySessionStore, createSessionManager } from "latticegate/session";

const issuer = await createIssuer({
  issuer: "https://id.example.com",
  key: process.env.ISSUER_PRIVATE_JWK, // from your secret manager
  audience: "orders-api",
});

type SessionData = { userId: string; accessToken: string; tokenExpiresAt: number };
const sessions = createSessionManager<SessionData>({
  secret: process.env.SESSION_SECRET, // 32+ random bytes, base64url, from your secret manager
  store: createMemorySessionStore(), // development only: Redis or a database in production
});

async function newToken(userId: string) {
  const accessToken = await issuer.sign({ sub: userId, scope: "orders:read" }); // five minutes
  return { accessToken, tokenExpiresAt: Math.floor(Date.now() / 1000) + 300 };
}

// POST /auth/sign-in, after your real authentication succeeded (and the Origin header was checked).
export async function signIn(userId: string): Promise<Response> {
  const { setCookie } = await sessions.create({ userId, ...(await newToken(userId)) });
  return new Response(null, { status: 204, headers: { "set-cookie": setCookie, "cache-control": "no-store" } });
}

// GET /api/me/orders: the app server calls the orders API with the session's token.
export async function myOrders(request: Request, ordersApi: (request: Request) => Promise<Response>): Promise<Response> {
  const session = await sessions.read(request); // null for a missing, forged or expired cookie
  if (session === null) return new Response(null, { status: 401 });
  let data = session.data;
  if (data.tokenExpiresAt - 30 <= Date.now() / 1000) {
    data = { ...data, ...(await newToken(data.userId)) }; // renew the short token inside the longer session
    try {
      await sessions.update(session, data);
    } catch (error) {
      // Signed out (or rotated, or expired) in another request meanwhile: nothing was written.
      if (error instanceof LatticegateError && error.code === "ERR_SESSION_GONE") {
        return new Response(null, { status: 401, headers: { "set-cookie": sessions.clearCookie } });
      }
      throw error;
    }
  }
  return ordersApi(new Request("https://orders.example.com/api/orders", { headers: { authorization: `Bearer ${data.accessToken}` } }));
}

// POST /auth/sign-out
export async function signOut(request: Request): Promise<Response> {
  return new Response(null, { status: 204, headers: { "set-cookie": await sessions.destroy(request) } });
}

// Try it. The orders API is another service, protected by the middleware.
const ordersService = new Hono()
  .use("/api/*", requireAuth({ issuer: "https://id.example.com", audience: "orders-api", jwksUri: "https://id.example.com/.well-known/jwks.json" }))
  .get("/api/orders", (c) => c.json({ user: c.get("auth").claims.sub, orders: [] }));
const ordersApi = async (request: Request) => ordersService.fetch(request); // fetch in production

const setCookie = (await signIn("user-123")).headers.get("set-cookie") ?? "";
const cookie = setCookie.split(";")[0] ?? ""; // what the browser sends back
console.log(`cookie: ${cookie.length} bytes`); // the token stays on the server
const page = new Request("https://app.example.com/api/me/orders", { headers: { cookie } });
const response = await myOrders(page, ordersApi);
console.log(response.status, await response.json()); // 200 { user: "user-123", orders: [] }
const forged = await myOrders(new Request("https://app.example.com/api/me/orders", { headers: { cookie: `${cookie}x` } }), ordersApi);
console.log("forged cookie:", forged.status); // 401
await signOut(page);
console.log("after sign-out:", (await myOrders(page, ordersApi)).status); // 401
```

What the session manager does for you: a 32-byte random session ID with an
HMAC-SHA-256 tag (bound to the cookie name) checked with
`crypto.subtle.verify`; only the canonical spelling accepted; a strict
reading of the `Cookie` header; an absolute lifetime (`maxAge`, default
eight hours); the store sees only a SHA-256 of the ID, so a copy of it holds
no working cookie; `rotate(session)` gives a new ID after a privilege
change; `update` writes only if the session still exists, so a request
racing a sign-out cannot revive it (it rejects with `ERR_SESSION_GONE`, as
does `rotate` of a session that has ended); `destroy` is idempotent, so a
double sign-out clears the cookie twice; and no option can drop `HttpOnly` or
`Secure` or put the token in the cookie. A session object carries its `id`
(the store key, safe to log), so `update`, `rotate` and `destroy` also work
from a copy of it.

Before production: real login; a shared store (Redis, a database) instead
of `createMemorySessionStore`, as below; `SESSION_SECRET` and the issuer key
from a secret manager; HTTPS with hybrid post-quantum key exchange
(`X25519MLKEM768`) at your load balancer; rate limits; an `Origin` check on
sign-in and other state-changing requests.

## A store for production

A store has four asynchronous methods. `get(id)` returns the stored session
or `null`. `add(id, session, ttl)` stores only if `id` is free, `replace(id,
session, ttl)` only if it is taken, and both resolve whether they did;
`delete(id)` resolves whether there was something to delete. **Each of
`add`, `replace` and `delete` must be atomic**: in Redis `SET key value NX
EX ttl`, `SET key value XX EX ttl` and `DEL key`; in SQL an `INSERT`, an
`UPDATE ... WHERE id = ?` and a `DELETE ... WHERE id = ?` with their row
counts. A `replace` written as "read, then write" leaves a window in which an
update racing a sign-out brings the session back.

Over Redis, with the shape of a [node-redis](https://github.com/redis/node-redis)
client (`client.set(key, value, { NX: true, EX: ttl })` answers `"OK"` or
`null`, `client.del(key)` the number of keys removed):

```ts
import { createSessionManager, type SessionStore, type StoredSession } from "latticegate/session";

/** The three commands the store needs; a node-redis client has them. */
interface RedisCommands {
  get(key: string): Promise<string | null>;
  set(key: string, value: string, options: { EX: number; NX?: true; XX?: true }): Promise<string | null>;
  del(key: string): Promise<number>;
}

export function redisSessionStore(redis: RedisCommands, prefix = "session:"): SessionStore {
  return {
    async get(id) {
      const text = await redis.get(prefix + id);
      return text === null ? null : (JSON.parse(text) as StoredSession);
    },
    // SET ... NX: stores only if the key is free, in one step.
    async add(id, session, ttlSeconds) {
      return (await redis.set(prefix + id, JSON.stringify(session), { NX: true, EX: ttlSeconds })) === "OK";
    },
    // SET ... XX: stores only if the key still exists, in one step (never get-then-set).
    async replace(id, session, ttlSeconds) {
      return (await redis.set(prefix + id, JSON.stringify(session), { XX: true, EX: ttlSeconds })) === "OK";
    },
    async delete(id) {
      return (await redis.del(prefix + id)) > 0;
    },
  };
}

// Try it with an in-memory stand-in for Redis (single-threaded, so each command is atomic here too).
const data = new Map<string, string>();
const fakeRedis: RedisCommands = {
  async get(key) {
    return data.get(key) ?? null;
  },
  async set(key, value, options) {
    if ((options.NX && data.has(key)) || (options.XX && !data.has(key))) return null;
    data.set(key, value);
    return "OK";
  },
  async del(key) {
    return data.delete(key) ? 1 : 0;
  },
};

const sessions = createSessionManager<{ userId: string }>({ secret: process.env.SESSION_SECRET, store: redisSessionStore(fakeRedis) });
const { session } = await sessions.create({ userId: "user-123" });
const { session: rotated } = await sessions.rotate(session, { userId: "user-123" }); // after a privilege change
console.log([...data.keys()].length, "session in the store"); // 1: rotate deleted the old ID
await sessions.destroy(rotated);
await sessions.update(rotated, { userId: "user-123" }).catch((error: { code: string }) => {
  console.log("update after sign-out:", error.code); // ERR_SESSION_GONE: replace found nothing to replace
});
```

## Rotating the secret

`secret` takes a list: new cookies are signed with the first secret, and a
cookie verifies under any of them, checked under every one whichever
matches, so the time taken does not say which secret signed it. Every
secret must be at least 32 bytes. To replace `SESSION_SECRET` without
signing anyone out:

1. With several servers, deploy `[old, new]` everywhere first: the new
   secret verifies but does not sign yet. (One server: skip this step.)
2. Deploy `[new, old]`: new cookies are signed with the new secret.
3. When `maxAge` (eight hours by default) has passed since step 2, every
   session signed with the old secret has ended: deploy `[new]` and delete
   the old secret.

```ts
import { createMemorySessionStore, createSessionManager } from "latticegate/session";

const store = createMemorySessionStore(); // shared by every deployment below, as Redis would be
const oldSecret = process.env.SESSION_SECRET;
const newSecret = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url"); // in your secret manager

const before = createSessionManager<{ userId: string }>({ secret: oldSecret, store });
const cookie = (await before.create({ userId: "user-123" })).setCookie.split(";")[0] ?? "";
const request = new Request("https://app.example.com/", { headers: { cookie } });

// Step 2: the new secret signs; cookies signed with the old one still verify.
const during = createSessionManager<{ userId: string }>({ secret: [newSecret, oldSecret], store });
console.log("old cookie during the rotation:", (await during.read(request))?.data.userId); // user-123

// Step 3, after maxAge: the old secret is gone, and so are the cookies it signed.
const after = createSessionManager<{ userId: string }>({ secret: newSecret, store });
console.log("old cookie after:", await after.read(request)); // null
```

If a secret leaked, do not wait: remove it at once; the sessions it signed
end.

## Rust and command line

There is no session API in the Rust crates or the CLI; the pattern is the
same in any server framework. `latticegate doctor --transport cookie` shows
why the token cannot go in the cookie
([Check whether tokens fit](token-size.md)).

## What can go wrong

| Symptom | Code | Fix |
| --- | --- | --- |
| The server does not start: the secret is missing or short | [`ERR_CONFIGURATION`](../errors.md#err_configuration) | Set `SESSION_SECRET` to 32 random bytes, base64url; the message gives the command. |
| The server does not start: the cookie would be too large | [`ERR_COOKIE_TOO_LARGE`](../errors.md#err_cookie_too_large) | Use a shorter cookie `name`. |
| Sign-in seems to do nothing in the browser | none | `Secure` cookies need HTTPS (Chrome accepts them on `http://localhost`). |
| The API answers 401 after five minutes | [`ERR_JWT_EXPIRED`](../errors.md#err_jwt_expired) in its `onError` | Renew the token inside the session before it expires, as `myOrders` does. |
| A truncated token reaches an API | [`ERR_JWT_MALFORMED`](../errors.md#err_jwt_malformed) | Someone put the token in a cookie or a header that cut it; keep it in the session. |
| `update` or `rotate` rejects | [`ERR_SESSION_GONE`](../errors.md#err_session_gone) | The session was destroyed, rotated or expired meanwhile: send `sessions.clearCookie` and ask the user to sign in again. |
| The server does not start after adding a second secret | [`ERR_CONFIGURATION`](../errors.md#err_configuration) | Every secret in the list must be 32 random bytes; an `undefined` entry (an unset environment variable) is refused: remove it once the rotation is over. |
| A request racing a sign-out brings the session back | none | Your store's `replace` is not atomic: use `SET ... XX` or `UPDATE ... WHERE id = ?`, never a read followed by a write. |
