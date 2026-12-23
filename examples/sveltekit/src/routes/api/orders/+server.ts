// The protected route, written by create-latticegate: src/hooks.server.ts lets only a request with a
// valid token reach it. auth.from(event) is that request's verified token; it throws for a request
// the hook did not check, so this route never answers one.
import type { RequestHandler } from "@sveltejs/kit";
import { handle as auth } from "../../../latticegate/orders.js";

export const GET: RequestHandler = (event) => Response.json({ user: auth.from(event).claims.sub });
