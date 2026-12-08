import tailwindcss from "@tailwindcss/vite";
import { tanstackStart } from "@tanstack/react-start/plugin/vite";
import viteReact from "@vitejs/plugin-react";
import { nitro } from "nitro/vite";
import { defineConfig } from "vite";
import { brandAssets } from "./plugins/brand-assets.ts";
import { buildDocs, docsContent } from "./plugins/docs-content.ts";
import { playgroundFacts } from "./plugins/playground-facts.ts";
import { resolveBuildTime, resolveSiteUrl } from "./plugins/site-env.ts";
import { staticPages } from "./src/meta/pages.ts";

export default defineConfig(({ command }) => {
  // Every absolute URL comes from SITE_URL; without it a production build
  // uses https://latticegate.dev and the dev server http://localhost:3050.
  const siteUrl = resolveSiteUrl(command === "build");
  const buildTime = resolveBuildTime();
  const docs = buildDocs(siteUrl);
  if (command === "build") console.info(`[latticegate-site] building for ${siteUrl}`);

  // Every page and companion file is prerendered, so .output/public is a
  // complete static site; the same build also runs under Nitro (`pnpm start`).
  const pages = [
    ...staticPages.map((page) => page.path),
    "/index.md",
    "/playground.md",
    ...docs.pages.flatMap((page) => [page.href, `${page.href}.md`]),
    "/llms.txt",
    "/llms-full.txt",
    "/robots.txt",
    "/sitemap.xml",
    "/manifest.webmanifest",
    "/.well-known/security.txt",
  ];

  return {
    server: { port: 3050, strictPort: true },
    preview: { port: 3050, strictPort: true },
    resolve: { tsconfigPaths: true },
    // Base UI's subpath exports do not resolve in the dev SSR module runner
    // when the package is external.
    ssr: { noExternal: ["@base-ui/react"] },
    define: {
      __SITE_URL__: JSON.stringify(siteUrl),
      __BUILD_TIME__: JSON.stringify(buildTime),
      __LATTICEGATE_PACKAGE__: JSON.stringify(playgroundFacts()),
    },
    plugins: [
      tailwindcss(),
      tanstackStart({
        prerender: {
          enabled: true,
          autoStaticPathsDiscovery: false,
          autoSubfolderIndex: false,
          crawlLinks: false,
          failOnError: true,
        },
        pages: pages.map((path) => ({ path })),
      }),
      // The preset is pinned so that a build on Vercel (which Nitro would
      // otherwise detect and switch to its own output format) still writes
      // the plain static site to .output/public; vercel.json serves that.
      nitro({ preset: process.env.NITRO_PRESET ?? "node-server" }),
      viteReact(),
      docsContent({ siteUrl, initial: docs }),
      brandAssets({
        pages: [
          ...staticPages.map((page) => ({ path: page.path, title: page.ogTitle })),
          ...docs.pages.map((page) => ({ path: page.href, title: page.pageTitle, section: page.group })),
        ],
      }),
    ],
  };
});
