// From packages/latticegate/examples/kit/hono.ts in
// https://github.com/BetaBots-LLC/latticegate, where a test runs it. Written by create-latticegate
// with this app's issuer URL and audience; yours to change (the starter never overwrites it).
import { Hono } from "hono";
import { requireAuth } from "latticegate/hono";

export const app = new Hono()
  .use(
    "/api/*",
    requireAuth({
      issuer: "http://localhost:3000",
      audience: "hono",
      jwksUri: "http://localhost:3000/.well-known/jwks.json",
      scopes: ["orders:read"],
    }),
  )
  .get("/api/orders", (c) => c.json({ user: c.get("auth").claims.sub }));
