// README, "Protect an API in five minutes", step 3 (NestJS). Run by test/readme.test.ts.
// readme:start
import { Controller, Get, Module, Req, UseGuards } from "@nestjs/common";
import { requireAuth } from "latticegate/nestjs";

const auth = requireAuth({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://id.example.com/.well-known/jwks.json",
  scopes: ["orders:read"],
});

@Controller("api")
@UseGuards(auth) // or, for every route: app.useGlobalGuards(auth) after NestFactory.create
export class OrdersController {
  @Get("orders")
  list(@Req() req: object) {
    return { user: auth.from(req).claims.sub };
  }
}

@Module({ controllers: [OrdersController] })
export class AppModule {}
// readme:end
