// The protected route, written by create-latticegate: src/middleware.ts lets only a request with a
// valid token reach it, and puts the verified token in locals.auth.
import type { APIRoute } from "astro";

export const prerender = false;

export const GET: APIRoute = ({ locals }) => Response.json({ user: locals.auth?.claims.sub });
