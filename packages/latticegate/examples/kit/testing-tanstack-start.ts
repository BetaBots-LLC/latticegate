// README, "latticegate/testing" (TanStack Start). Run by test/readme-testing.test.ts.
// readme:start
import { createMiddleware } from "@tanstack/react-start";
import { requireAuth, runRequestMiddleware } from "latticegate/tanstack-start";
import { createTestIssuer } from "latticegate/testing";
import { describe, expect, it } from "vitest";

// The middleware in front of listOrders, as your app makes it, with the test issuer's options.
const issuer = await createTestIssuer({ audience: "orders-api" });
const auth = createMiddleware().server(requireAuth({ ...issuer.authenticatorOptions(), scopes: ["orders:read"] }));

// What listOrders sees: the middleware run against a Request, then the server function's body.
const listOrders = async (token: string) =>
  runRequestMiddleware(
    auth,
    new Request("https://app.example/_serverFn/listOrders", { headers: { authorization: `Bearer ${token}` } }),
    ({ context }) => Response.json({ user: context.auth.claims.sub }),
  );

describe("listOrders (TanStack Start)", () => {
  it("runs for a valid token and is refused a classical one", async () => {
    const claims = { sub: "user-123", scope: "orders:read" };
    expect(await (await listOrders(await issuer.tokenFor(claims))).json()).toEqual({ user: "user-123" });
    expect((await listOrders(await issuer.tokenFor(claims, { classical: true }))).status).toBe(401);
  });
});
// readme:end
