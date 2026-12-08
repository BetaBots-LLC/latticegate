// Runs after `vite build` (see package.json): fails the build if
// prerendering did not produce every file. TanStack Start logs a failed
// prerender but can leave the exit status at 0; this makes a missing or
// broken page (for example a repository file that disappeared or is empty)
// fail the build.

import { existsSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { docsManifest } from "../docs.manifest.ts";

const PUBLIC = fileURLToPath(new URL("../.output/public/", import.meta.url));

const htmlFile = (path: string) => (path === "/" ? "index.html" : `${path.slice(1)}.html`);

const expected = [
  "index.html",
  "index.md",
  "404.html",
  "privacy.html",
  "terms.html",
  "contact.html",
  "playground.html",
  "playground.md",
  "llms.txt",
  "llms-full.txt",
  "robots.txt",
  "sitemap.xml",
  "manifest.webmanifest",
  ".well-known/security.txt",
  "search-index.json",
  "og/index.png",
  ...docsManifest.flatMap((group) =>
    group.entries.flatMap((entry) => {
      const path = entry.slug === "" ? "/docs" : `/docs/${entry.slug}`;
      return [htmlFile(path), `${path.slice(1)}.md`];
    }),
  ),
];

const missing = expected.filter((file) => !existsSync(join(PUBLIC, file)) || statSync(join(PUBLIC, file)).size === 0);
if (missing.length > 0) {
  console.error(`[postbuild] prerendering did not produce ${missing.length} file(s):\n  ${missing.join("\n  ")}`);
  console.error(
    "[postbuild] Look for '[prerender]' errors above: a repository file the site imports may be missing or empty.",
  );
  process.exit(1);
}

console.info(`[postbuild] all ${expected.length} expected files were prerendered.`);
