// A route whose first segment is a parameter: /api/items reaches it with section "api".
export const prerender = false;

type Context = { locals: { auth?: { claims: { sub?: string } } }; params: { section?: string } };

export const GET = ({ locals, params }: Context) =>
  Response.json({ route: "section", section: params.section, user: locals.auth?.claims.sub ?? null });
