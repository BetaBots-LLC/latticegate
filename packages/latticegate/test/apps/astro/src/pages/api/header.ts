// A route below /api that marks its own answer for Astro's route cache, with the header fields
// the cache reads, and never calls cache.set (test/astro.test.ts, the built app): the middleware
// must take those fields off.
export const prerender = false;

type Context = { locals: { auth?: { claims: { sub?: string } } } };

export const GET = ({ locals }: Context) =>
  Response.json(
    { route: "header", user: locals.auth?.claims.sub ?? null },
    { headers: { "CDN-Cache-Control": "max-age=300", "Cache-Tag": "orders" } },
  );
