// The kit's route, for every method: { user } from the verified token in locals.auth.
type Event = { locals: { auth?: { claims: { sub?: string } } } };

export const fallback = ({ locals }: Event) => Response.json({ user: locals.auth?.claims.sub ?? null });
export const GET = fallback;
