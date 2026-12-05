// README, "Protect an API in five minutes", step 3 (TanStack Start). Run by test/readme.test.ts.
// readme:start
import { createMiddleware, createServerFn } from "@tanstack/react-start";
import { requireAuth } from "latticegate/tanstack-start";

export const auth = createMiddleware().server(
  requireAuth({
    issuer: "https://id.example.com",
    audience: "orders-api",
    jwksUri: "https://id.example.com/.well-known/jwks.json",
    scopes: ["orders:read"],
  }),
);

// A server function behind it. For a server route, put auth in its
// server.middleware array; the handler gets the same context.auth.
export const listOrders = createServerFn()
  .middleware([auth])
  .handler(async ({ context }) => ({ user: context.auth.claims.sub }));
// readme:end
