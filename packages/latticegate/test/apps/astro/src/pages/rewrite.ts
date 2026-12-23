// A public route that answers with the protected one (context.rewrite): Astro runs the middleware
// again for the route it leads to.
export const prerender = false;

type Context = { rewrite: (to: string) => Promise<Response> };

export const GET = ({ rewrite }: Context) => rewrite("/api/orders");
