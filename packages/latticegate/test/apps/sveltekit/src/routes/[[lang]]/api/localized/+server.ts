// A route with an optional parameter in front: /api/localized and /en/api/localized both reach it,
// and under("/api") asks both for a token.
type Event = { locals: { auth?: { claims: { sub?: string } } }; params: { lang?: string } };

export const GET = ({ locals, params }: Event) =>
  Response.json({ route: "localized", lang: params.lang ?? null, user: locals.auth?.claims.sub ?? null });
