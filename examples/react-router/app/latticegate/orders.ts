// From packages/latticegate/examples/kit/react-router.ts in
// https://github.com/BetaBots-LLC/latticegate, where a test runs it. Written by create-latticegate
// with this app's issuer URL and audience; yours to change (the starter never overwrites it).
import { requireAuth } from "latticegate/react-router";

export const auth = requireAuth({
  issuer: "http://localhost:5173",
  audience: "react-router",
  jwksUri: "http://localhost:5173/.well-known/jwks.json",
  scopes: ["orders:read"],
});

// app/routes/api.orders.ts (also for an action; or export const middleware = [auth.middleware])
export const loader = auth.protect((_args, token) => Response.json({ user: token.claims.sub }));
