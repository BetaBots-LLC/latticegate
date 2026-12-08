// Written by create-latticegate. requireAuth (the handle of ./latticegate/orders.ts) refuses every
// request it sees without a valid token, so it runs here for /api/ only: the issuer's JWK Set at
// /.well-known/jwks.json stays public. With more hooks, put it in SvelteKit's sequence(...).
import type { Handle } from "@sveltejs/kit/hooks";
import { handle as requireToken } from "./latticegate/orders.js";

export const handle: Handle = (input) =>
  input.event.url.pathname.startsWith("/api/") ? requireToken(input) : input.resolve(input.event);
