// A route whose first segment is a parameter: /api/items reaches it with section "api", and so do
// the percent-encoded spellings of that path.
type Event = { locals: { auth?: { claims: { sub?: string } } }; params: { section: string } };

export const GET = ({ locals, params }: Event) =>
  Response.json({ route: "section", section: params.section, user: locals.auth?.claims.sub ?? null });
