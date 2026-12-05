// README, "Protect an API in five minutes", step 3 (Fastify). Run by test/readme.test.ts.
// readme:start
import Fastify from "fastify";
import { requireAuth } from "latticegate/fastify";

export const app = Fastify();

const auth = requireAuth({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://id.example.com/.well-known/jwks.json",
  scopes: ["orders:read"],
});

app.get("/api/orders", { preHandler: auth }, async (request) => ({ user: request.auth?.claims.sub }));
// readme:end
