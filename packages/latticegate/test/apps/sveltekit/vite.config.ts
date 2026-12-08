// The minimal SvelteKit app of test/sveltekit.test.ts, built by test/apps/build.mjs into the
// directory it names (LATTICEGATE_TEST_BUILD, one per build, under .svelte-kit/). Without an
// adapter: the test serves <outDir>/output/server itself. Dependencies are bundled, because pnpm
// does not make SvelteKit's own dependencies resolvable from the app's directory.
import { sveltekit } from "@sveltejs/kit/vite";
import { defineConfig } from "vite";

export default defineConfig({
  logLevel: "error",
  plugins: [sveltekit({ outDir: process.env.LATTICEGATE_TEST_BUILD ?? ".svelte-kit" })],
  ssr: { noExternal: true },
});
