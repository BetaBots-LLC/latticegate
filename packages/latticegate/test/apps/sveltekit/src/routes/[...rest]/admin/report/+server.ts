// A route with a rest parameter in front: /admin/report and /a/b/admin/report both reach it, and
// under("/admin") asks both for a token.
type Event = { locals: { auth?: { claims: { sub?: string } } }; params: { rest?: string } };

export const GET = ({ locals, params }: Event) =>
  Response.json({ route: "report", rest: params.rest ?? "", user: locals.auth?.claims.sub ?? null });
