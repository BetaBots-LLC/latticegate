// Builds the minimal Astro app under test/apps/astro for production, as `astro build` does:
// `node test/apps/astro-build.mjs <output directory>`. Astro's development server, which the other
// Astro tests use, never caches; this build has Astro's route cache on (its in-memory provider),
// a rule that caches /api/orders by configuration, and an i18n fallback by rewrite (/es/shop is
// answered with /shop), for the tests of what the middleware keeps out of that cache. The adapter
// is the smallest one Astro accepts: its server entry is Astro's own app (adapter-entry.mjs),
// which the test imports and sends Fetch Requests. Dependencies are bundled, because pnpm does
// not make Astro's own dependencies resolvable from the output.

import { fileURLToPath, pathToFileURL } from "node:url";

const out = process.argv[2];
if (out === undefined) {
  console.error("usage: node test/apps/astro-build.mjs <output directory>");
  process.exit(2);
}
// Astro's build reports a usage event to Astro unless this is set (its development server, which
// the other tests run, reports none): a test run sends nothing anywhere.
process.env.ASTRO_TELEMETRY_DISABLED = "1";
const { build } = await import("astro");
const { memoryCache } = await import("astro/config");
const root = fileURLToPath(new URL("./astro/", import.meta.url));
const adapter = {
  name: "latticegate-test-adapter",
  hooks: {
    "astro:config:done": ({ setAdapter }) =>
      setAdapter({
        name: "latticegate-test-adapter",
        entrypointResolution: "auto",
        serverEntrypoint: pathToFileURL(`${root}adapter-entry.mjs`),
        adapterFeatures: { buildOutput: "server" },
        supportedAstroFeatures: { serverOutput: "stable", sharpImageService: "stable" },
      }),
  },
};
await build({
  root,
  configFile: false,
  output: "server",
  outDir: out,
  cacheDir: `${out}/cache`,
  logLevel: "error",
  adapter,
  cache: { provider: memoryCache() },
  routeRules: { "/api/orders": { maxAge: 300 } },
  i18n: {
    defaultLocale: "en",
    locales: ["en", "es"],
    fallback: { es: "en" },
    routing: { fallbackType: "rewrite" },
  },
  vite: { ssr: { noExternal: true }, environments: { ssr: { resolve: { noExternal: true } } } },
});
