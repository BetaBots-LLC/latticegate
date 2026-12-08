// latticegate.dev, the Koa quick start, "Test it". Run by test/start-examples.test.ts.
// readme:start
import type { AddressInfo } from "node:net";
import Koa from "koa";
import { type AuthenticatorOptions, requireAuth } from "latticegate/koa";
import { createTestIssuer } from "latticegate/testing";
import { describe, expect, it } from "vitest";

// An app built from its auth options (in your code, its own module): production passes
// { issuer, audience, jwksUri }.
function createApp(auth: AuthenticatorOptions) {
  return new Koa().use(requireAuth({ ...auth, scopes: ["orders:read"] })).use((ctx) => {
    ctx.body = { user: ctx.state.auth.claims.sub };
  });
}

describe("GET /api/orders (Koa)", () => {
  it("answers a valid token and refuses a request without one", async () => {
    const issuer = await createTestIssuer({ audience: "orders-api" });
    const server = createApp(issuer.authenticatorOptions()).listen(0, "127.0.0.1");
    await new Promise((resolve) => server.once("listening", resolve));
    const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/api/orders`;
    try {
      const token = await issuer.tokenFor({ sub: "user-123", scope: "orders:read" });
      const ok = await fetch(url, { headers: { authorization: `Bearer ${token}` } });
      expect(await ok.json()).toEqual({ user: "user-123" });
      const refused = await fetch(url);
      expect(refused.status).toBe(401);
      expect(refused.headers.get("www-authenticate")).toBe("Bearer");
    } finally {
      server.close();
    }
  });
});
// readme:end
