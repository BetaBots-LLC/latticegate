// From packages/latticegate/examples/kit/testing-elysia.ts in
// https://github.com/BetaBots-LLC/latticegate, where a test runs it. Written by create-latticegate
// with this app's issuer URL and audience; yours to change (the starter never overwrites it).
import { Elysia } from "elysia";
import { type AuthenticatorOptions, requireAuth } from "latticegate/elysia";
import { createTestIssuer } from "latticegate/testing";
import { describe, expect, it } from "vitest";

// The app, built from its auth options (in your code, its own module): production passes
// { issuer, audience, jwksUri }.
function createApp(auth: AuthenticatorOptions) {
  return new Elysia()
    .derive(requireAuth({ ...auth, scopes: ["orders:read"] }))
    .get("/api/orders", ({ auth }) => ({ user: auth.claims.sub }));
}

const issuer = await createTestIssuer({ audience: "elysia" });
const app = createApp(issuer.authenticatorOptions());
const get = (authorization: string) =>
  app.handle(new Request("http://localhost/api/orders", { headers: { authorization } }));

describe("GET /api/orders (Elysia)", () => {
  it("answers a token with the orders:read scope", async () => {
    const response = await get(`Bearer ${await issuer.tokenFor({ sub: "user-123", scope: "orders:read" })}`);
    expect(await response.json()).toEqual({ user: "user-123" });
  });

  it("refuses a tampered token and a malformed header", async () => {
    const claims = { sub: "user-123", scope: "orders:read" };
    expect((await get(`Bearer ${await issuer.tokenFor(claims, { tampered: true })}`)).status).toBe(401);
    const malformed = await get("Bearer a b");
    expect(malformed.status).toBe(400);
    expect(malformed.headers.get("www-authenticate")).toBe('Bearer error="invalid_request"');
  });
});
