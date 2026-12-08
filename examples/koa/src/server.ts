// The server of this app, on one port: the issuer's JWK Set at /.well-known/jwks.json and the
// protected API of ./latticegate/orders.ts. The Koa app there runs requireAuth for every request it
// gets, so the JWK Set, which must stay public, is answered before it. Written by create-latticegate.
import { createServer } from "node:http";
import { jwksRoute } from "./latticegate/issuer.js";
import { app } from "./latticegate/orders.js";

const api = app.callback();
const server = createServer(async (req, res) => {
  if (req.method === "GET" && req.url === "/.well-known/jwks.json") {
    const jwks = await jwksRoute();
    res.writeHead(jwks.status, Object.fromEntries(jwks.headers)).end(await jwks.text());
    return;
  }
  await api(req, res);
});

const port = Number(process.env.PORT ?? 3000);
server.listen(port, () => console.log(`Listening on http://localhost:${port}`));
