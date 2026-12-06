import { createFileRoute } from "@tanstack/react-router";
import { createServerOnlyFn } from "@tanstack/react-start";
import { buildIndexMarkdown } from "~/content/index-markdown";

const body = createServerOnlyFn(() => buildIndexMarkdown());

// /index.md: the landing page as Markdown, made from the same content.
export const Route = createFileRoute("/index.md")({
  server: {
    handlers: {
      GET: () => new Response(body(), { headers: { "Content-Type": "text/markdown; charset=utf-8" } }),
    },
  },
});
