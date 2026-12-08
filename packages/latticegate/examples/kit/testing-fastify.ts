// latticegate.dev, the Fastify quick start, "Test it". Run by test/start-examples.test.ts.
// readme:start
import Fastify from "fastify";
import { type AuthenticatorOptions, requireAuth } from "latticegate/fastify";
import { createTestIssuer } from "latticegate/testing";
import { describe, expect, it } from "vitest";

// The app, built from its auth options (in your code, its own module). In production:
// createApp({ issuer: "https://id.example.com", audience: "orders-api", jwksUri: "https://id.example.com/.well-known/jwks.json" })
function createApp(auth: AuthenticatorOptions) {
  const app = Fastify();
  const guard = requireAuth({ ...auth, scopes: ["orders:read"] });
  app.get("/api/orders", { preHandler: guard }, async (request) => ({ user: request.auth?.claims.sub }));
  return app;
}

const issuer = await createTestIssuer({ audience: "orders-api" });
const app = createApp(issuer.authenticatorOptions());
const get = (token: string) => app.inject({ url: "/api/orders", headers: { authorization: `Bearer ${token}` } });

describe("GET /api/orders (Fastify)", () => {
  it("answers a token with the orders:read scope", async () => {
    const response = await get(await issuer.tokenFor({ sub: "user-123", scope: "orders:read" }));
    expect(response.json()).toEqual({ user: "user-123" });
  });

  it("refuses an expired token, one for another API, and one without the scope", async () => {
    const claims = { sub: "user-123", scope: "orders:read" };
    expect((await get(await issuer.tokenFor(claims, { expired: true }))).statusCode).toBe(401);
    expect((await get(await issuer.tokenFor(claims, { wrongAudience: true }))).statusCode).toBe(401);
    expect((await get(await issuer.tokenFor({ sub: "user-123" }))).statusCode).toBe(403);
  });
});
// readme:end
