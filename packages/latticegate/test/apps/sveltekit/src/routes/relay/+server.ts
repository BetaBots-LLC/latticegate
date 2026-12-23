// A public route that asks the protected one on the same server, as a load function does with
// event.fetch: with the Authorization field of x-inner-authorization, or with none of its own
// (SvelteKit then copies the one of the request that came in). Answers what the inner request got.
type Event = { fetch: typeof fetch; request: Request };

export const GET = async ({ fetch, request }: Event) => {
  const inner = request.headers.get("x-inner-authorization");
  const response = await fetch("/api/orders", inner === null ? {} : { headers: { authorization: inner } });
  return new Response(await response.text(), {
    status: response.status,
    headers: { "content-type": response.headers.get("content-type") ?? "text/plain" },
  });
};
