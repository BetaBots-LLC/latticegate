// From packages/latticegate/examples/kit/elysia.ts in
// https://github.com/BetaBots-LLC/latticegate, where a test runs it. Written by create-latticegate
// with this app's issuer URL and audience; yours to change (the starter never overwrites it).
import { Elysia } from "elysia";
import { requireAuth } from "latticegate/elysia";

const auth = requireAuth({
  issuer: "http://localhost:3000",
  audience: "elysia",
  jwksUri: "http://localhost:3000/.well-known/jwks.json",
  scopes: ["orders:read"],
});

export const app = new Elysia()
  .onRequest(auth.onRequest) // every request of this app: refused before Elysia parses a body
  .derive(auth) // the handlers after it get auth, typed
  .get("/api/orders", ({ auth }) => ({ user: auth.claims.sub }));
