// README, "Protect an API in five minutes", step 3 (Astro). Run by test/readme.test.ts.
// readme:start
// src/middleware.ts: an endpoint rendered on demand reads context.locals.auth.claims.sub
import { requireAuth } from "latticegate/astro";

export const onRequest = requireAuth({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://id.example.com/.well-known/jwks.json",
  scopes: ["orders:read"],
});
// readme:end
