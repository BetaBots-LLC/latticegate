// From packages/latticegate/examples/kit/fastify.ts in
// https://github.com/BetaBots-LLC/latticegate, where a test runs it. Written by create-latticegate
// with this app's issuer URL and audience; yours to change (the starter never overwrites it).
import Fastify from "fastify";
import { requireAuth } from "latticegate/fastify";

export const app = Fastify();

const auth = requireAuth({
  issuer: "http://localhost:3000",
  audience: "fastify",
  jwksUri: "http://localhost:3000/.well-known/jwks.json",
  scopes: ["orders:read"],
});

app.get("/api/orders", { onRequest: auth }, async (request) => ({ user: request.auth?.claims.sub }));
