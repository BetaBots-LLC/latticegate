// The kit's route, rendered on demand for every method: { user } from the verified token in locals.auth.
export const prerender = false;

type Context = { locals: { auth?: { claims: { sub?: string } } } };

export const ALL = ({ locals }: Context) => Response.json({ user: locals.auth?.claims.sub ?? null });
