import { createFileRoute } from "@tanstack/react-router";
import { DocLayout } from "~/components/docs/doc-layout";
import { getDocMarkdown, getDocMeta } from "~/content/docs-server";
import { docHead } from "~/lib/doc-head";

export const Route = createFileRoute("/docs/$")({
  server: {
    handlers: {
      // /docs/<page>.md is the page's Markdown twin; everything else renders the page.
      GET: ({ params, next }) => {
        const splat = params._splat ?? "";
        if (!splat.endsWith(".md")) return next();
        const markdown = getDocMarkdown(splat.slice(0, -".md".length));
        if (markdown === undefined) return new Response("Not found\n", { status: 404 });
        return new Response(markdown, { headers: { "Content-Type": "text/markdown; charset=utf-8" } });
      },
    },
  },
  loader: ({ params }) => getDocMeta(params._splat ?? ""),
  staleTime: Number.POSITIVE_INFINITY,
  head: ({ loaderData }) => docHead(loaderData),
  component: () => <DocLayout meta={Route.useLoaderData()} />,
});
