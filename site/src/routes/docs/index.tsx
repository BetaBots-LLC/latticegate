import { createFileRoute } from "@tanstack/react-router";
import { DocLayout } from "~/components/docs/doc-layout";
import { getDocMeta } from "~/content/docs-server";
import { docHead } from "~/lib/doc-head";

export const Route = createFileRoute("/docs/")({
  loader: () => getDocMeta(""),
  staleTime: Number.POSITIVE_INFINITY,
  head: ({ loaderData }) => docHead(loaderData),
  component: () => <DocLayout meta={Route.useLoaderData()} />,
});
