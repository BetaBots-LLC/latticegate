// latticegate.dev, the Elysia quick start, "Test it". Run by test/start-examples.test.ts.
// Type-checked by test/tsconfig.elysia.json: Elysia's declarations do not pass TypeScript 7's library check.
// readme:start
import { Elysia } from "elysia";
import { type AuthenticatorOptions, requireAuth } from "latticegate/elysia";
import { createTestIssuer } from "latticegate/testing";
import { describe, expect, it } from "vitest";

// The app, built from its auth options (in your code, its own module): production passes
// { issuer, audience, jwksUri }.
function createApp(options: AuthenticatorOptions) {
  const auth = requireAuth({ ...options, scopes: ["orders:read"] });
  return new Elysia()
    .onRequest(auth.onRequest)
    .derive(auth)
    .get("/api/orders", ({ auth }) => ({ user: auth.claims.sub }));
}

const issuer = await createTestIssuer({ audience: "orders-api" });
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

  it("refuses a request without a token before Elysia parses its body", async () => {
    const body = '{"order": 1, "note": "cut off';
    const post = new Request("http://localhost/api/orders", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body,
    });
    expect((await app.handle(post)).status).toBe(401);
  });
});
// readme:end
