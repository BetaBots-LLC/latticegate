import type { DocMeta } from "~/content/docs-server";
import { breadcrumbLd, pageHead, techArticleLd } from "./seo";

const MAX_TITLE = 60;

/** "<page> · latticegate docs", shortened to fit 60 characters. */
export const docTitle = (title: string) => {
  const suffixes = [" · latticegate docs", " · latticegate", ""];
  for (const suffix of suffixes) {
    if (title.length + suffix.length <= MAX_TITLE) return `${title}${suffix}`;
  }
  const short = title.split(/[:—]/)[0]?.trim() ?? title;
  return short.length <= MAX_TITLE ? short : `${short.slice(0, MAX_TITLE - 1).replace(/\s+\S*$/, "")}…`;
};

export const docHead = (meta: DocMeta | undefined) => {
  if (!meta) return {};
  const crumbs = [
    { name: "Documentation", path: "/docs" },
    ...(meta.slug ? [{ name: meta.title, path: meta.href }] : []),
  ];
  return pageHead({
    title: docTitle(meta.title),
    description: meta.description,
    path: meta.href,
    markdown: `${meta.href}.md`,
    type: "article",
    imageAlt: `${meta.title}: latticegate documentation`,
    jsonLd: [
      techArticleLd({
        title: meta.title,
        description: meta.description,
        path: meta.href,
        dateModified: meta.lastUpdated,
        section: meta.group,
      }),
      breadcrumbLd(crumbs),
    ],
  });
};
