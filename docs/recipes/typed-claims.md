# Require and type the claims your API relies on

**Use it when** your routes read claims beyond the ones every token has
(`iss`, `sub`, `aud`, `exp`): an organisation, roles, a tenant. Describe
them with a schema from any library that implements
[Standard Schema](https://standardschema.dev) (zod 3.24 and later,
valibot 1.0 and later, arktype 2.0 and later; latticegate depends on none of
them) and pass it as `claims`. A token whose claims do not match is refused
like any invalid token, and the verified token's `claims` have the schema's
output type in every adapter, so a typo is a compile error instead of an
`undefined` at run time.

## TypeScript

```ts
import { Hono } from "hono";
import { createIssuer } from "latticegate/issuer";
import { requireAuth } from "latticegate/hono";
import { z } from "zod";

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
      claims: Claims,
      onError: (error) => console.warn(`refused: ${error.code}: ${error.message}`),
    }),
  )
  .get("/api/orders", (c) => {
    const { orgId, roles } = c.get("auth").claims; // string, ("admin" | "member")[]
    return c.json({ orgId, admin: roles.includes("admin") });
  });

// Try it: the issuer puts the claims in its tokens.
const issuer = await createIssuer({ issuer: "https://id.example.com", key: process.env.ISSUER_PRIVATE_JWK, audience: "orders-api" });
const call = async (claims: Record<string, unknown>) =>
  app.request("/api/orders", { headers: { authorization: `Bearer ${await issuer.sign(claims)}` } });

const ok = await call({ sub: "user-123", orgId: "acme", roles: ["admin"] });
console.log(ok.status, await ok.json()); // 200 { orgId: "acme", admin: true }
const refused = await call({ sub: "user-123", roles: ["owner"] });
console.log(refused.status); // 401; onError: ERR_JWT_CLAIMS_REJECTED ... at orgId, roles.0 (paths, never values)
```

Express and Fastify cannot carry a type from `app.use` (or a hook) to the
route; read the typed token with the middleware's `from(req)`, which throws
for a request the middleware did not let through:

```ts
import type { AddressInfo } from "node:net";
import express from "express";
import { createIssuer } from "latticegate/issuer";
import { requireAuth } from "latticegate/express";
import { z } from "zod";

const auth = requireAuth({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://id.example.com/.well-known/jwks.json",
  claims: z.object({ orgId: z.string() }),
});

const app = express();
app.get("/api/orders", auth, (req, res) => {
  res.json({ orgId: auth.from(req).claims.orgId }); // typed by the schema
});

// Try it.
const issuer = await createIssuer({ issuer: "https://id.example.com", key: process.env.ISSUER_PRIVATE_JWK, audience: "orders-api" });
const server = app.listen(0, "127.0.0.1");
await new Promise((resolve) => server.once("listening", resolve));
const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/api/orders`;
const token = await issuer.sign({ sub: "user-123", orgId: "acme" });
console.log(await (await fetch(url, { headers: { authorization: `Bearer ${token}` } })).json()); // { orgId: "acme" }
server.close();
```

`jwt.verify(token, keys, { algorithms, issuer, audience, claims })` takes
the same option, for code outside HTTP.

What a schema can and cannot do:

- **It runs last**, after the signature, issuer, audience, expiry and `typ`
  have been checked, and before the scopes: a token it refuses is answered
  401 `invalid_token`, never 403, and an expired or forged token never
  reaches it.
- **It cannot weaken a check or invent a fact.** The claims the token
  decides are always the token's own: `iss`, `sub`, `aud`, `exp`, `nbf`,
  `iat`, `jti`, `scope`, `client_id`, `act`, `may_act`, how and when the user
  authenticated (`auth_time`, `acr`, `amr`), what they may do (`roles`,
  `groups`, `entitlements`), `azp`, `sid`, `cnf`, `latticegate_upstream` and
  `latticegate_test_token`. For these a schema may require and narrow
  (`sub: z.string().startsWith("user_")`, `roles: z.array(z.enum(["admin", "member"]))`),
  never supply or change: an output that changes one (`.toLowerCase()`, a
  coercion to `Date`) or adds one the token lacks (`.default(["admin"])`,
  `.catch(...)`) is refused with `ERR_CONFIGURATION` and answered 500,
  because the schema is wrong, not the token. An output that
  leaves them out (zod's and valibot's `object` drop undeclared members)
  gets them back from the token. A transformed value goes under another
  name: `.transform((c) => ({ ...c, userId: c.sub.toLowerCase() }))`.
- **Other claims are what the schema says**: undeclared ones are dropped
  by `z.object` and `v.object`, kept by `z.looseObject` and `v.looseObject`.
- **Asynchronous schemas** (an async refinement that looks something up)
  are awaited for at most 5 seconds; one that has not answered by then is a
  configuration error (500), so no request is left waiting. Keep them fast.
- **Read once.** The schema, its `validate` included, is read when the
  middleware is created; an object that is not a Standard Schema is
  refused then.

## What can go wrong

| Symptom | Code | Fix |
| --- | --- | --- |
| 401 for tokens that look right | [`ERR_JWT_CLAIMS_REJECTED`](../errors.md#err_jwt_claims_rejected) | The message names the paths: the issuer must put those claims in its tokens, or the schema must make them optional. |
| 500 for every token, or for some | [`ERR_CONFIGURATION`](../errors.md#err_configuration) | The schema transforms a claim the token decides (`sub`, `exp`, ...): validate it, and put the transformed value under another name. |
| The server does not start | [`ERR_CONFIGURATION`](../errors.md#err_configuration) | `claims` is not a Standard Schema: zod before 3.24 and valibot before 1.0 do not implement it. |
| `auth.from(req)` throws | [`ERR_CONFIGURATION`](../errors.md#err_configuration) | The route is not behind the middleware: add it (`app.get(path, auth, handler)` or `app.use`). |
| A claim is `undefined` although the token has it | none | `z.object` drops undeclared members: declare it, or use `z.looseObject`. |
