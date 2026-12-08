// Replaced at build time by vite.config.ts (`define`).

/** The public origin of the site, from SITE_URL, without a trailing slash. */
declare const __SITE_URL__: string;
/** When the build was made (ISO 8601), or SOURCE_DATE_EPOCH. */
declare const __BUILD_TIME__: string;
/** The npm package /playground runs, as installed for this site (plugins/playground-facts.ts). */
declare const __LATTICEGATE_PACKAGE__: import("../plugins/playground-facts.ts").PlaygroundFacts;

// Produced by plugins/docs-content.ts from the repository's Markdown.
declare module "virtual:docs/pages" {
  export const pages: import("../plugins/docs-content.ts").DocPage[];
}
declare module "virtual:docs/nav" {
  export const nav: import("../plugins/docs-content.ts").NavGroup[];
  /** packages/latticegate/package.json `version`. */
  export const version: string;
}
declare module "virtual:docs/search" {
  export const search: import("../plugins/docs-content.ts").SearchDocument[];
}
