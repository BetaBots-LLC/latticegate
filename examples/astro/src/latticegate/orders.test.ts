// From packages/latticegate/examples/kit/testing-astro.ts in
// https://github.com/BetaBots-LLC/latticegate, where a test runs it. Written by create-latticegate
// with this app's issuer URL and audience; yours to change (the starter never overwrites it).
import { type AuthenticatorOptions, requireAuth } from "latticegate/astro";
import { createTestIssuer } from "latticegate/testing";
import { describe, expect, it } from "vitest";

// The middleware, built from its auth options (in your code, src/middleware.ts). In production:
// createMiddleware({ issuer: "http://localhost:4321", audience: "astro", jwksUri: "http://localhost:4321/.well-known/jwks.json" })
const createMiddleware = (auth: AuthenticatorOptions) => requireAuth({ ...auth, scopes: ["orders:read"] });

const issuer = await createTestIssuer({ audience: "astro" });
const onRequest = createMiddleware(issuer.authenticatorOptions());

// What Astro gives the middleware: the request and its locals, and next(), which renders the endpoint.
const get = (token: string) => {
  const context = {
    request: new Request("http://localhost/api/orders", { headers: { authorization: `Bearer ${token}` } }),
    locals: {} as App.Locals,
  };
  return onRequest(context, async () => Response.json({ user: context.locals.auth?.claims.sub }));
};

describe("GET /api/orders (Astro)", () => {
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
