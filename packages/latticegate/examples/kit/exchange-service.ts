// README, "Keep your identity provider", step 3. Run by test/readme.test.ts.
// readme:start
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
// readme:end
