import { createFileRoute } from "@tanstack/react-router";
import { NotFound } from "~/components/site/not-found";
import { pageHead } from "~/lib/seo";
import { notFoundPage } from "~/meta/pages";

// Prerendered to /404.html, which static hosts serve for unknown addresses.
export const Route = createFileRoute("/404")({
  head: () =>
    pageHead({
      title: notFoundPage.title,
      description: notFoundPage.description,
      path: notFoundPage.path,
      noindex: true,
    }),
  component: NotFound,
});
