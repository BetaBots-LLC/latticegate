import { createFileRoute } from "@tanstack/react-router";
import { createServerOnlyFn } from "@tanstack/react-start";
import { PlaygroundIntro, PlaygroundSections } from "~/components/playground/playground-text";
import { PlaygroundTool } from "~/components/playground/playground-tool";
import { PageShell } from "~/components/site/page-shell";
import { buildPlaygroundView } from "~/content/playground";
import { pageHead } from "~/lib/seo";
import { playgroundPage } from "~/meta/pages";

// The one page that loads the npm package and its WebAssembly module
// (src/lib/playground/engine.ts), and the one whose Content-Security-Policy
// allows more than the others' (src/lib/csp.ts). Its text and head tags come
// from the loader, which runs during prerendering only: the code every page
// shares carries none of it.
const getPage = createServerOnlyFn(() => ({
  head: { title: playgroundPage.title, description: playgroundPage.description },
  view: buildPlaygroundView(),
}));

const PATH = "/playground";

export const Route = createFileRoute("/playground")({
  loader: () => getPage(),
  staleTime: Number.POSITIVE_INFINITY,
  head: ({ loaderData }) => (loaderData ? pageHead({ ...loaderData.head, path: PATH, markdown: `${PATH}.md` }) : {}),
  component: Playground,
});

function Playground() {
  const { view } = Route.useLoaderData();
  return (
    <PageShell current={PATH} markdown={`${PATH}.md`}>
      <PlaygroundIntro view={view} />
      <PlaygroundTool steps={view.steps} />
      <PlaygroundSections view={view} />
    </PageShell>
  );
}
