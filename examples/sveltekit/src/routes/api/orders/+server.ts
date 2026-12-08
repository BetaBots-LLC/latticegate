// The protected route, written by create-latticegate: src/hooks.server.ts lets only a request with a
// valid token reach it, and puts the verified token in locals.auth.
import type { RequestHandler } from "@sveltejs/kit";

export const GET: RequestHandler = ({ locals }) => Response.json({ user: locals.auth?.claims.sub });
