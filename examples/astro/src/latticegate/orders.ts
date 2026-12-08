// From packages/latticegate/examples/kit/astro.ts in
// https://github.com/BetaBots-LLC/latticegate, where a test runs it. Written by create-latticegate
// with this app's issuer URL and audience; yours to change (the starter never overwrites it).
// src/middleware.ts: an endpoint rendered on demand reads context.locals.auth.claims.sub
import { requireAuth } from "latticegate/astro";

export const onRequest = requireAuth({
  issuer: "http://localhost:4321",
  audience: "astro",
  jwksUri: "http://localhost:4321/.well-known/jwks.json",
  scopes: ["orders:read"],
});
