// README, "latticegate/testing" (Hono). Run by test/readme-testing.test.ts.
// readme:start
import { Hono } from "hono";
import { type AuthenticatorOptions, requireAuth } from "latticegate/hono";
import { createTestIssuer } from "latticegate/testing";
import { describe, expect, it } from "vitest";

// The app, built from its auth options (in your code, its own module). In production:
// createApp({ issuer: "https://id.example.com", audience: "orders-api", jwksUri: "https://id.example.com/.well-known/jwks.json" })
function createApp(auth: AuthenticatorOptions) {
  return new Hono()
    .use("/api/*", requireAuth({ ...auth, scopes: ["orders:read"] }))
    .get("/api/orders", (c) => c.json({ user: c.get("auth").claims.sub }));
}

const issuer = await createTestIssuer({ audience: "orders-api" });
const app = createApp(issuer.authenticatorOptions());
const get = async (token: string) => app.request("/api/orders", { headers: { authorization: `Bearer ${token}` } });

describe("GET /api/orders (Hono)", () => {
  it("answers a token with the orders:read scope", async () => {
    const response = await get(await issuer.tokenFor({ sub: "user-123", scope: "orders:read" }));
    expect(await response.json()).toEqual({ user: "user-123" });
  });

  it("refuses an expired token, one for another API, and one without the scope", async () => {
    const claims = { sub: "user-123", scope: "orders:read" };
    expect((await get(await issuer.tokenFor(claims, { expired: true }))).status).toBe(401);
    expect((await get(await issuer.tokenFor(claims, { wrongAudience: true }))).status).toBe(401);
    expect((await get(await issuer.tokenFor({ sub: "user-123" }))).status).toBe(403);
  });
});
// readme:end
