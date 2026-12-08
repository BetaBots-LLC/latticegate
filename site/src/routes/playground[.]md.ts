import { createFileRoute } from "@tanstack/react-router";
import { createServerOnlyFn } from "@tanstack/react-start";
import { buildPlaygroundMarkdown } from "~/content/playground";

const body = createServerOnlyFn(() => buildPlaygroundMarkdown());

// /playground.md: the playground page as Markdown, from the same text.
export const Route = createFileRoute("/playground.md")({
  server: {
    handlers: {
      GET: () => new Response(body(), { headers: { "Content-Type": "text/markdown; charset=utf-8" } }),
    },
  },
});
