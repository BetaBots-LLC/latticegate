// A route outside the paths of test/sveltekit.test.ts's under(...): { user } from locals.auth, which
// the hook must leave empty for a request it did not check.
type Event = { locals: { auth?: { claims: { sub?: string } } } };

export const GET = ({ locals }: Event) => Response.json({ route: "public", user: locals.auth?.claims.sub ?? null });
