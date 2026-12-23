// Written by create-latticegate. requireAuth (the onRequest of ./latticegate/orders.ts) refuses every
// request it sees without a valid token; under("/api") makes it ask only for /api and the routes
// below it, so the issuer's JWK Set at /.well-known/jwks.json and the pages stay public. It goes by
// the route Astro matched as well as by the path: do not replace it with a comparison of
// context.url.pathname. Actions and server islands have paths of their own: to ask them for a
// token too, write under("/api", "/_actions", "/_server-islands"). With more middleware, use
// Astro's sequence(...).
import { onRequest as requireToken } from "./latticegate/orders.js";

export const onRequest = requireToken.under("/api");
