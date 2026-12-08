// Written by create-latticegate. requireAuth (the onRequest of ./latticegate/orders.ts) refuses every
// request it sees without a valid token, so it runs here for /api/ only: the issuer's JWK Set at
// /.well-known/jwks.json and the pages stay public. With more middleware, use Astro's sequence(...).
import { defineMiddleware } from "astro:middleware";
import { onRequest as requireToken } from "./latticegate/orders.js";

export const onRequest = defineMiddleware((context, next) =>
  context.url.pathname.startsWith("/api/") ? requireToken(context, next) : next(),
);
