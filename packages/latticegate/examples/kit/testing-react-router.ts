// latticegate.dev, the React Router quick start, "Test it". Run by test/start-examples.test.ts.
// readme:start
import { type AuthenticatorOptions, requireAuth } from "latticegate/react-router";
import { createTestIssuer } from "latticegate/testing";
import { describe, expect, it } from "vitest";

// The loader, built from its auth options (in your code, app/routes/api.orders.ts). In production:
// createLoader({ issuer: "https://id.example.com", audience: "orders-api", jwksUri: "https://id.example.com/.well-known/jwks.json" })
const createLoader = (auth: AuthenticatorOptions) =>
  requireAuth({ ...auth, scopes: ["orders:read"] }).protect((_args, token) =>
    Response.json({ user: token.claims.sub }),
  );

const issuer = await createTestIssuer({ audience: "orders-api" });
const loader = createLoader(issuer.authenticatorOptions());

// A loader is a function of React Router's arguments; a refused request makes it throw the answer.
const get = (token: string) =>
  loader({
    request: new Request("http://localhost/api/orders", { headers: { authorization: `Bearer ${token}` } }),
    params: {},
    context: undefined,
  }).catch((refusal: Response) => refusal);

describe("GET /api/orders (React Router)", () => {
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
