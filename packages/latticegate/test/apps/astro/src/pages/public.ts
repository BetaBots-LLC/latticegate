// A route outside the paths of test/astro.test.ts's under(...): { user } from locals.auth, which the
// middleware must leave empty for a request it did not check.
export const prerender = false;

type Context = { locals: { auth?: { claims: { sub?: string } } } };

export const GET = ({ locals }: Context) => Response.json({ route: "public", user: locals.auth?.claims.sub ?? null });
