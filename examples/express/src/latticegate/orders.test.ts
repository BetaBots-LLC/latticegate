// From packages/latticegate/examples/kit/testing-express.ts in
// https://github.com/BetaBots-LLC/latticegate, where a test runs it. Written by create-latticegate
// with this app's issuer URL and audience; yours to change (the starter never overwrites it).
import type { AddressInfo } from "node:net";
import express from "express";
import { type AuthenticatorOptions, requireAuth } from "latticegate/express";
import { createTestIssuer } from "latticegate/testing";
import { describe, expect, it } from "vitest";

// An app built from its auth options (in your code, its own module): production passes
// { issuer, audience, jwksUri }.
function createApp(auth: AuthenticatorOptions) {
  const app = express();
  app.use("/api", requireAuth({ ...auth, scopes: ["orders:read"] }));
  app.get("/api/orders", (req, res) => {
    res.json({ user: req.auth?.claims.sub });
  });
  return app;
}

describe("GET /api/orders (Express)", () => {
  it("answers a valid token and refuses a tampered one", async () => {
    const issuer = await createTestIssuer({ audience: "express" });
    const server = createApp(issuer.authenticatorOptions()).listen(0, "127.0.0.1");
    await new Promise((resolve) => server.once("listening", resolve));
    const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/api/orders`;
    const get = (token: string) => fetch(url, { headers: { authorization: `Bearer ${token}` } });
    try {
      const claims = { sub: "user-123", scope: "orders:read" };
      expect(await (await get(await issuer.tokenFor(claims))).json()).toEqual({ user: "user-123" });
      expect((await get(await issuer.tokenFor(claims, { tampered: true }))).status).toBe(401);
    } finally {
      server.close();
    }
  });
});
