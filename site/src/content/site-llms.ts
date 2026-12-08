// /llms.txt for this site: the repository's llms.txt, word for word, except
// that links to published documents point at this site's Markdown pages,
// that "Documentation" also lists each quick start (generated pages, which
// the repository's file links through their index), and one line after the
// summary says so. scripts/check-build.ts fails if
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

/** The quick starts not yet listed in a section, one line each. */
const withQuickStarts = (section: string) => {
  const lines = nav
    .flatMap((group) => group.entries)
    .filter((entry) => entry.href.startsWith("/docs/start/"))
    .map((entry) => ({ entry, url: `${SITE_URL}${entry.href}.md` }))
    .filter(({ url }) => !section.includes(`(${url})`))
    .map(
      ({ entry, url }) =>
        `- [${entry.title} quick start](${url}): install, where the tokens come from (your own sign-in or a token exchange), the route, its test, and what a refused request gets.`,
    );
  return lines.length === 0 ? section : section.replace(/\n*$/, `\n${lines.join("\n")}\n\n`);
};

export const buildSiteLlms = () => {
  const text = repo.llmsTxt.text
    .split(/(?=^## )/m)
    .map((section) => {
      if (!LINK_SECTIONS.some((title) => section.startsWith(`## ${title}\n`))) return section;
      const rewritten = rewriteLinks(section);
      return section.startsWith("## Documentation\n") ? withQuickStarts(rewritten) : rewritten;
    })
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
