// latticegate.dev, the NestJS quick start, "Test it". Run by test/start-examples.test.ts.
// readme:start
import type { AddressInfo } from "node:net";
import { Controller, Get, Module, Req, UseGuards } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { type AuthenticatorOptions, requireAuth } from "latticegate/nestjs";
import { createTestIssuer } from "latticegate/testing";
import { describe, expect, it } from "vitest";

// The module, built from its auth options (in your code, its own file): production passes
// { issuer, audience, jwksUri }.
function createModule(options: AuthenticatorOptions) {
  const auth = requireAuth({ ...options, scopes: ["orders:read"] });

  @Controller("api")
  @UseGuards(auth)
  class OrdersController {
    @Get("orders")
    list(@Req() req: object) {
      return { user: auth.from(req).claims.sub };
    }
  }

  @Module({ controllers: [OrdersController] })
  class AppModule {}
  return AppModule;
}

describe("GET /api/orders (NestJS)", () => {
  it("answers a valid token and refuses one without the scope", async () => {
    const issuer = await createTestIssuer({ audience: "orders-api" });
    const app = await NestFactory.create(createModule(issuer.authenticatorOptions()), { logger: false });
    await app.listen(0, "127.0.0.1");
    const url = `http://127.0.0.1:${(app.getHttpServer().address() as AddressInfo).port}/api/orders`;
    const get = (token: string) => fetch(url, { headers: { authorization: `Bearer ${token}` } });
    try {
      expect(await (await get(await issuer.tokenFor({ sub: "user-123", scope: "orders:read" }))).json()).toEqual({
        user: "user-123",
      });
      const noScope = await get(await issuer.tokenFor({ sub: "user-123" }));
      expect(noScope.status).toBe(403);
      expect(noScope.headers.get("www-authenticate")).toBe('Bearer error="insufficient_scope", scope="orders:read"');
    } finally {
      await app.close();
    }
  });
});
// readme:end
