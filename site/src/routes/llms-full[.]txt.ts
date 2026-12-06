import { createFileRoute } from "@tanstack/react-router";
import { createServerOnlyFn } from "@tanstack/react-start";
import { repo } from "~/content/repository";

// The repository's llms-full.txt, verbatim.
const body = createServerOnlyFn(() => repo.llmsFullTxt.text);

export const Route = createFileRoute("/llms-full.txt")({
  server: {
    handlers: {
      GET: () => new Response(body(), { headers: { "Content-Type": "text/plain; charset=utf-8" } }),
    },
  },
});
