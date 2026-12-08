// From packages/latticegate/examples/kit/koa.ts in
// https://github.com/BetaBots-LLC/latticegate, where a test runs it. Written by create-latticegate
// with this app's issuer URL and audience; yours to change (the starter never overwrites it).
import Koa from "koa";
import { requireAuth } from "latticegate/koa";

export const app = new Koa()
  .use(
    requireAuth({
      issuer: "http://localhost:3000",
      audience: "koa",
      jwksUri: "http://localhost:3000/.well-known/jwks.json",
      scopes: ["orders:read"],
    }),
  )
  .use((ctx) => {
    ctx.body = { user: ctx.state.auth.claims.sub };
  });
