// README, "Protect an API in five minutes", step 3 (Koa). Run by test/readme.test.ts.
// readme:start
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
// readme:end
