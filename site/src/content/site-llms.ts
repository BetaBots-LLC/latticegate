// /llms.txt for this site: the repository's llms.txt, word for word, except
// that links to published documents point at this site's Markdown pages,
// and one line after the summary says so. scripts/check-build.ts fails if
// any section other than the link lists differs from the repository's file.

import { nav } from "virtual:docs/nav";
import { SITE_URL } from "~/site";
import { repo } from "./repository";

const twins = new Map(
  nav.flatMap((group) => group.entries).map((entry) => [entry.source, `${SITE_URL}${entry.href}.md`]),
);

/** The sections whose links are rewritten; every other section is copied unchanged. */
export const LINK_SECTIONS = ["Documentation", "Optional"];

const rewriteLinks = (section: string) =>
  section.replace(
    /https:\/\/raw\.githubusercontent\.com\/BetaBots-LLC\/latticegate\/main\/([^)\s]+)/g,
    (url, path: string) => {
      if (path === "llms-full.txt") return `${SITE_URL}/llms-full.txt`;
      return twins.get(path) ?? url;
    },
  );

export const buildSiteLlms = () => {
  const text = repo.llmsTxt.text
    .split(/(?=^## )/m)
    .map((section) =>
      LINK_SECTIONS.some((title) => section.startsWith(`## ${title}\n`)) ? rewriteLinks(section) : section,
    )
    .join("");
  // Everything but the link lists must be the repository's text, word for word.
  const sections = (value: string) => value.split(/(?=^## )/m).filter((section) => section.startsWith("## "));
  const ours = sections(text);
  sections(repo.llmsTxt.text).forEach((section, index) => {
    const linkList = LINK_SECTIONS.some((title) => section.startsWith(`## ${title}\n`));
    if (!linkList && ours[index] !== section) {
      throw new Error(`llms.txt: "${section.split("\n")[0]}" would differ from the repository's llms.txt`);
    }
  });
  // After the summary blockquote: where this copy lives.
  return text.replace(
    /^(> [^\n]*\n(?:> [^\n]*\n)*)/m,
    (quote) =>
      `${quote}\nThis copy is served by ${SITE_URL}; its documentation links point at the site's Markdown pages.\n`,
  );
};
