// The server of this app, on one port: the issuer's JWK Set at /.well-known/jwks.json and the
// protected API of ./latticegate/orders.ts, whose middleware refuses a request without a valid token
// before Nest parses its body. Written by create-latticegate.
import type { ServerResponse } from "node:http";
import { NestFactory } from "@nestjs/core";
import { jwksRoute } from "./latticegate/issuer.js";
import { AppModule, auth } from "./latticegate/orders.js";

const app = await NestFactory.create(AppModule);
app.use("/.well-known/jwks.json", async (_req: unknown, res: ServerResponse) => {
  const jwks = await jwksRoute();
  res.writeHead(jwks.status, Object.fromEntries(jwks.headers)).end(await jwks.text());
});
app.use("/api", auth.middleware); // before listen: before Nest's body parsers

const port = Number(process.env.PORT ?? 3000);
await app.listen(port);
console.log(`Listening on http://localhost:${port}`);
