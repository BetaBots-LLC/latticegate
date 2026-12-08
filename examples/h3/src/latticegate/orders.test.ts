// From packages/latticegate/examples/kit/testing-h3.ts in
// https://github.com/BetaBots-LLC/latticegate, where a test runs it. Written by create-latticegate
// with this app's issuer URL and audience; yours to change (the starter never overwrites it).
import { H3 } from "h3";
import { type AuthenticatorOptions, requireAuth } from "latticegate/h3";
import { createTestIssuer } from "latticegate/testing";
import { describe, expect, it } from "vitest";

// The app, built from its auth options (in your code, its own module). In production:
// createApp({ issuer: "http://localhost:3000", audience: "h3", jwksUri: "http://localhost:3000/.well-known/jwks.json" })
function createApp(options: AuthenticatorOptions) {
  const auth = requireAuth({ ...options, scopes: ["orders:read"] });
  return new H3().use(auth).get("/api/orders", (event) => ({ user: auth.from(event).claims.sub }));
}

const issuer = await createTestIssuer({ audience: "h3" });
const app = createApp(issuer.authenticatorOptions());
const get = (token: string) =>
  app.fetch(new Request("http://localhost/api/orders", { headers: { authorization: `Bearer ${token}` } }));

describe("GET /api/orders (H3)", () => {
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
