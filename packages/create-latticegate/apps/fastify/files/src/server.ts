// The server of this app, on one port: the issuer's JWK Set at /.well-known/jwks.json and the
// protected API of ./latticegate/orders.ts. Written by create-latticegate.
import { jwksRoute } from "./latticegate/issuer.js";
import { app } from "./latticegate/orders.js";

app.get("/.well-known/jwks.json", async (_request, reply) => {
  const jwks = await jwksRoute();
  return reply
    .code(jwks.status)
    .headers(Object.fromEntries(jwks.headers))
    .send(await jwks.text());
});

const port = Number(process.env.PORT ?? 3000);
await app.listen({ port });
console.log(`Listening on http://localhost:${port}`);
