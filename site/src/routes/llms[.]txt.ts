import { createFileRoute } from "@tanstack/react-router";
import { createServerOnlyFn } from "@tanstack/react-start";
import { buildSiteLlms } from "~/content/site-llms";

const body = createServerOnlyFn(() => buildSiteLlms());

export const Route = createFileRoute("/llms.txt")({
  server: {
    handlers: {
      GET: () => new Response(body(), { headers: { "Content-Type": "text/plain; charset=utf-8" } }),
    },
  },
});
