// Server-side access to the documentation built by plugins/docs-content.ts.
// The documents never reach the browser: the route loader (which runs during
// prerendering only; each page is its own document) returns a page's
// metadata, and the body is rendered on the server only
// (src/components/docs/doc-body.tsx).

import { pages } from "virtual:docs/pages";
import { notFound } from "@tanstack/react-router";
import { createServerOnlyFn } from "@tanstack/react-start";
import type { DocPage } from "../../plugins/docs-content";

export type DocMeta = Omit<DocPage, "tree" | "markdown">;

export const getDocMeta = createServerOnlyFn((slug: string): DocMeta => {
  const page = pages.find((candidate) => candidate.slug === slug);
  if (!page) throw notFound();
  const { tree: _tree, markdown: _markdown, ...meta } = page;
  return meta;
});

/** A page's Markdown twin, or undefined for an unknown slug. */
export const getDocMarkdown = createServerOnlyFn(
  (slug: string): string | undefined => pages.find((page) => page.slug === slug)?.markdown,
);

/** Every documentation page's path and last-updated date (for the sitemap). */
export const listDocs = createServerOnlyFn(() =>
  pages.map((page) => ({ href: page.href, lastUpdated: page.lastUpdated })),
);
