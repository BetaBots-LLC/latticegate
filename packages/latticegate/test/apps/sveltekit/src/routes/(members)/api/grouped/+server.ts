// A route in a group: its id is /(members)/api/grouped, its path /api/grouped.
type Event = { locals: { auth?: { claims: { sub?: string } } } };

export const GET = ({ locals }: Event) => Response.json({ route: "grouped", user: locals.auth?.claims.sub ?? null });
