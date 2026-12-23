// A public route that answers with a route below /api (a rewrite, for which Astro runs the
// middleware again) and then asks for that answer to be cached: with cache.set, or with the
// header field the cache reads (test/astro.test.ts, the built app).
export const prerender = false;

type Context = {
  url: URL;
  rewrite(path: string): Promise<Response>;
  cache: { set(options: { maxAge: number }): void };
};

export const GET = async ({ url, rewrite, cache }: Context) => {
  const response = await rewrite("/api/orders");
  if (url.searchParams.has("header")) {
    const headers = new Headers(response.headers);
    headers.set("CDN-Cache-Control", "max-age=300");
    return new Response(response.body, { status: response.status, headers });
  }
  cache.set({ maxAge: 300 });
  return response;
};
