// README, "Protect an API in five minutes", step 3 (React Router). Run by test/readme.test.ts.
// readme:start
import { requireAuth } from "latticegate/react-router";

export const auth = requireAuth({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://id.example.com/.well-known/jwks.json",
  scopes: ["orders:read"],
});

// app/routes/api.orders.ts (also for an action; or export const middleware = [auth.middleware])
export const loader = auth.protect((_args, token) => Response.json({ user: token.claims.sub }));
// readme:end
