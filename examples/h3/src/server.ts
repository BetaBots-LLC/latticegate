// The server of this app, on one port: the issuer's JWK Set at /.well-known/jwks.json and the
// protected API of ./latticegate/orders.ts. The H3 app there runs requireAuth for every request it
// gets, so the JWK Set, which must stay public, is answered before it. Written by create-latticegate.
import { H3, serve } from "h3";
import { jwksRoute } from "./latticegate/issuer.js";
import { app } from "./latticegate/orders.js";

const server = new H3().get("/.well-known/jwks.json", () => jwksRoute()).all("/**", (event) => app.fetch(event.req));

serve(server, { port: Number(process.env.PORT ?? 3000) });
