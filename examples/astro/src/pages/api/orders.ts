// The protected route, written by create-latticegate: src/middleware.ts lets only a request with a
// valid token reach it. auth.from(context) is that request's verified token; it throws for a request
// the middleware did not check, so this route never answers one.
import type { APIRoute } from "astro";
import { onRequest as auth } from "../../latticegate/orders.js";

export const prerender = false;

export const GET: APIRoute = (context) => Response.json({ user: auth.from(context).claims.sub });
