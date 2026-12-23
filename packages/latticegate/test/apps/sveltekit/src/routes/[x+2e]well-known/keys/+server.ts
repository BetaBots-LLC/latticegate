// A public route whose id has an escape: /[x+2e]well-known/keys is the path /.well-known/keys.
type Event = { locals: { auth?: { claims: { sub?: string } } } };

export const GET = ({ locals }: Event) => Response.json({ route: "keys", user: locals.auth?.claims.sub ?? null });
