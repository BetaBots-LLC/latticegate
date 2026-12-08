// README, "Protect an API in five minutes", step 3 (SvelteKit). Run by test/readme.test.ts.
// readme:start
// src/hooks.server.ts: a +server.ts handler reads event.locals.auth.claims.sub
import { requireAuth } from "latticegate/sveltekit";

export const handle = requireAuth({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://id.example.com/.well-known/jwks.json",
  scopes: ["orders:read"],
});
// readme:end
