// Facts about the site itself. Facts about the project come from the
// repository's own files (src/content/).

export const SITE_URL = __SITE_URL__;
export const BUILD_TIME = __BUILD_TIME__;
export const BUILD_DATE = BUILD_TIME.slice(0, 10);

/**
 * The date the privacy notice and the terms took effect. A fixed date, not the
 * build date: it changes only when the text of either page changes, and the
 * pages promise that a change carries a new date.
 */
export const LEGAL_EFFECTIVE_DATE = "2026-12-06";

/** An absolute URL on this site. */
export const siteUrl = (path: string) => `${SITE_URL}${path.startsWith("/") ? path : `/${path}`}`;

export const SITE_NAME = "latticegate";
export const REPOSITORY = "https://github.com/BetaBots-LLC/latticegate";
export const ORGANISATION = { name: "Beta Bots LLC", url: "https://github.com/BetaBots-LLC" } as const;
export const CONTACT_EMAIL = "ari@shaller.dev";
export const SECURITY_REPORT_URL = `${REPOSITORY}/security/advisories/new`;
export const DISCUSSIONS_URL = `${REPOSITORY}/discussions`;
export const ISSUES_URL = `${REPOSITORY}/issues`;

/**
 * A file (blob) or directory (tree) of the repository on GitHub. Directories
 * end with a slash or have no extension in their last segment; the build
 * check confirms every such link against the checkout.
 */
export const repoUrl = (path: string) => {
  const [pathPart = "", fragment] = path.split("#");
  const clean = pathPart.replace(/^\.?\//, "");
  const last = clean.replace(/\/$/, "").split("/").at(-1) ?? "";
  const isDirectory = clean === "" || clean.endsWith("/") || (!last.includes(".") && !/^[A-Z][A-Z0-9_-]+$/.test(last));
  const base = `${REPOSITORY}/${isDirectory ? "tree" : "blob"}/main/${clean.replace(/\/$/, "")}`;
  return fragment ? `${base}#${fragment}` : base;
};

/** Repository files this site serves itself. */
export const SERVED_HERE: Record<string, string> = {
  "llms.txt": "/llms.txt",
  "llms-full.txt": "/llms-full.txt",
};

/** The header's links, in order. */
export const primaryNav = [
  { label: "Documentation", href: "/docs" },
  { label: "Recipes", href: "/docs/recipes" },
  { label: "Changelog", href: "/docs/project/changelog" },
] as const;
