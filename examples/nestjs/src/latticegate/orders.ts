// From packages/latticegate/examples/kit/nestjs.ts in
// https://github.com/BetaBots-LLC/latticegate, where a test runs it. Written by create-latticegate
// with this app's issuer URL and audience; yours to change (the starter never overwrites it).
import { Controller, Get, Module, Req, UseGuards } from "@nestjs/common";
import { requireAuth } from "latticegate/nestjs";

export const auth = requireAuth({
  issuer: "http://localhost:3000",
  audience: "nestjs",
  jwksUri: "http://localhost:3000/.well-known/jwks.json",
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

// main.ts, before app.listen(): refuses a request without a valid token before Nest parses its body.
// app.use("/api", auth.middleware);
