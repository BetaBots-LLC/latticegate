// A route with a rest parameter in front: /api/reports and /en/api/reports both reach it, and
// under("/api") asks both for a token.
export const prerender = false;

type Context = { locals: { auth?: { claims: { sub?: string } } }; params: { locale?: string } };

export const GET = ({ locals, params }: Context) =>
  Response.json({ route: "reports", locale: params.locale ?? null, user: locals.auth?.claims.sub ?? null });
