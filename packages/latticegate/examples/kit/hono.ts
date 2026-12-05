// README, "Protect an API in five minutes", step 3 (Hono). Run by test/readme.test.ts.
// readme:start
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
// readme:end
