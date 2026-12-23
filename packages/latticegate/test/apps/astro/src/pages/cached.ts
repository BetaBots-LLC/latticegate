// A public route that asks Astro's route cache to keep its answer, each one with a number of its
// own: the built app's test reads from it that the cache is on.
export const prerender = false;

type Context = { cache: { set(options: { maxAge: number }): void } };

let served = 0;

export const GET = ({ cache }: Context) => {
  cache.set({ maxAge: 300 });
  served += 1;
  return Response.json({ route: "public-cached", served });
};
