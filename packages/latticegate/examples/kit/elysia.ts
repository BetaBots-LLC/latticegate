// README, "Protect an API in five minutes", step 3 (Elysia). Run by test/readme.test.ts.
// Type-checked by test/tsconfig.elysia.json: Elysia's declarations do not pass TypeScript 7's library check.
// readme:start
import { Elysia } from "elysia";
import { requireAuth } from "latticegate/elysia";

const auth = requireAuth({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://id.example.com/.well-known/jwks.json",
  scopes: ["orders:read"],
});

export const app = new Elysia()
  .onRequest(auth.onRequest) // every request of this app: refused before Elysia parses a body
  .derive(auth) // the handlers after it get auth, typed
  .get("/api/orders", ({ auth }) => ({ user: auth.claims.sub }));
// readme:end
