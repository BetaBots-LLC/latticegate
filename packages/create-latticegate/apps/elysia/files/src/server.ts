// The server of this app, on one port: the issuer's JWK Set at /.well-known/jwks.json and the
// protected API of ./latticegate/orders.ts, on Node.js through srvx (with Bun, `app.listen(port)`
// does the same). The Elysia app there refuses every request without a valid token (Elysia runs its
// onRequest hook for every request), so the JWK Set, which must stay public, is answered before it.
// Written by create-latticegate.
import { serve } from "srvx";
import { jwksRoute } from "./latticegate/issuer.js";
import { app } from "./latticegate/orders.js";

const port = Number(process.env.PORT ?? 3000);
serve({
  port,
  fetch: (request) => (new URL(request.url).pathname === "/.well-known/jwks.json" ? jwksRoute() : app.handle(request)),
});
