// From packages/latticegate/examples/kit/sveltekit.ts in
// https://github.com/BetaBots-LLC/latticegate, where a test runs it. Written by create-latticegate
// with this app's issuer URL and audience; yours to change (the starter never overwrites it).
// src/hooks.server.ts: a +server.ts handler reads event.locals.auth.claims.sub
import { requireAuth } from "latticegate/sveltekit";

export const handle = requireAuth({
  issuer: "http://localhost:5173",
  audience: "sveltekit",
  jwksUri: "http://localhost:5173/.well-known/jwks.json",
  scopes: ["orders:read"],
});
