import { createFileRoute } from "@tanstack/react-router";
import { getDocMarkdown } from "~/content/docs-server";

// /docs.md: the Markdown twin of /docs.
export const Route = createFileRoute("/docs.md")({
  server: {
    handlers: {
      GET: () => new Response(getDocMarkdown(""), { headers: { "Content-Type": "text/markdown; charset=utf-8" } }),
    },
  },
});
