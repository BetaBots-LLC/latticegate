// README, "Protect an API in five minutes", step 3 (Elysia). Run by test/readme.test.ts.
// Type-checked by test/tsconfig.elysia.json: Elysia's declarations do not pass TypeScript 7's library check.
// readme:start
import { Elysia } from "elysia";
import { requireAuth } from "latticegate/elysia";

export const app = new Elysia()
  .derive(
    requireAuth({
      issuer: "https://id.example.com",
      audience: "orders-api",
      jwksUri: "https://id.example.com/.well-known/jwks.json",
      scopes: ["orders:read"],
    }),
  )
  .get("/api/orders", ({ auth }) => ({ user: auth.claims.sub }));
// readme:end
