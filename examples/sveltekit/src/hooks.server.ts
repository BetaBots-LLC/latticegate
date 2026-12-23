// Written by create-latticegate. requireAuth (the handle of ./latticegate/orders.ts) refuses every
// request it sees without a valid token; under("/api") makes it ask only for /api and the routes
// below it, so the issuer's JWK Set at /.well-known/jwks.json stays public. It goes by the route
// SvelteKit matched, not by the path as the client wrote it (/%61pi/orders is /api/orders to
// SvelteKit): do not replace it with a comparison of event.url.pathname. With remote functions on,
// it asks every remote function call a client makes for a token as well. With more hooks, put it in SvelteKit's
// sequence(...).
import { handle as requireToken } from "./latticegate/orders.js";

export const handle = requireToken.under("/api");
