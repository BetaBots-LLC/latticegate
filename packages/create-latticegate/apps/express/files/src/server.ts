// The server of this app, on one port: the issuer's JWK Set at /.well-known/jwks.json and the
// protected API of ./latticegate/orders.ts. Written by create-latticegate.
import { jwksRoute } from "./latticegate/issuer.js";
import { app } from "./latticegate/orders.js";

app.get("/.well-known/jwks.json", async (_req, res) => {
  const jwks = await jwksRoute();
  res
    .status(jwks.status)
    .set(Object.fromEntries(jwks.headers))
    .send(await jwks.text());
});

const port = Number(process.env.PORT ?? 3000);
app.listen(port, () => console.log(`Listening on http://localhost:${port}`));
