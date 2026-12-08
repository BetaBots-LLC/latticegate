// latticegate.dev, the SvelteKit quick start, "Test it". Run by test/start-examples.test.ts.
// readme:start
import { type AuthenticatorOptions, requireAuth } from "latticegate/sveltekit";
import { createTestIssuer } from "latticegate/testing";
import { describe, expect, it } from "vitest";

// The hook, built from its auth options (in your code, src/hooks.server.ts). In production:
// createHandle({ issuer: "https://id.example.com", audience: "orders-api", jwksUri: "https://id.example.com/.well-known/jwks.json" })
const createHandle = (auth: AuthenticatorOptions) => requireAuth({ ...auth, scopes: ["orders:read"] });

const issuer = await createTestIssuer({ audience: "orders-api" });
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
// readme:end
