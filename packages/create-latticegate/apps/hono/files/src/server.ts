// The server of this app, on one port: the issuer's JWK Set at /.well-known/jwks.json and the
// protected API of ./latticegate/orders.ts. Written by create-latticegate.
import { serve } from "@hono/node-server";
import { jwksRoute } from "./latticegate/issuer.js";
import { app } from "./latticegate/orders.js";

app.get("/.well-known/jwks.json", () => jwksRoute());

const port = Number(process.env.PORT ?? 3000);
serve({ fetch: app.fetch, port }, () => console.log(`Listening on http://localhost:${port}`));
