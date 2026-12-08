// From packages/latticegate/examples/kit/testing-sveltekit.ts in
// https://github.com/BetaBots-LLC/latticegate, where a test runs it. Written by create-latticegate
// with this app's issuer URL and audience; yours to change (the starter never overwrites it).
import { type AuthenticatorOptions, requireAuth } from "latticegate/sveltekit";
import { createTestIssuer } from "latticegate/testing";
import { describe, expect, it } from "vitest";

// The hook, built from its auth options (in your code, src/hooks.server.ts). In production:
// createHandle({ issuer: "http://localhost:5173", audience: "sveltekit", jwksUri: "http://localhost:5173/.well-known/jwks.json" })
const createHandle = (auth: AuthenticatorOptions) => requireAuth({ ...auth, scopes: ["orders:read"] });

const issuer = await createTestIssuer({ audience: "sveltekit" });
const handle = createHandle(issuer.authenticatorOptions());

// What SvelteKit gives the hook: the request and its locals, and resolve(), which runs the route.
const get = (token: string) =>
  handle({
    event: {
      request: new Request("http://localhost/api/orders", { headers: { authorization: `Bearer ${token}` } }),
      locals: {} as App.Locals,
    },
    resolve: async (event) => Response.json({ user: event.locals.auth?.claims.sub }),
  });

describe("GET /api/orders (SvelteKit)", () => {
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
