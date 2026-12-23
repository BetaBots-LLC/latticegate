// A route below /api that asks Astro's route cache to keep its answer (test/astro.test.ts, the
// built app): the middleware must keep that answer out of the cache.
export const prerender = false;

type Context = {
  locals: { auth?: { claims: { sub?: string } } };
  cache: { set(options: { maxAge: number }): void };
};

export const GET = ({ locals, cache }: Context) => {
  cache.set({ maxAge: 300 });
  return Response.json({ route: "cached", user: locals.auth?.claims.sub ?? null });
};
