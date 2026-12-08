// Builds one of the minimal apps under test/apps/ with the framework's own Vite plugin, as `vite
// build` does: `node test/apps/build.mjs <out>`, run with the app's directory as the working
// directory (SvelteKit and React Router read their project from it, and their config files read
// <out> from LATTICEGATE_TEST_BUILD). <out> is a directory of its own under the app's ignored
// output directory, so that test files that run at the same time do not overwrite each other's
// build. The adapter tests run it once, before their first request, import the server it writes,
// and remove it. Nothing of latticegate is built in: the app takes the adapter under test from the
// test process (globalThis.latticegateTest), so a build never goes stale against dist/.

import { createBuilder } from "vite";

const out = process.argv[2];
if (out === undefined) {
  console.error("usage: node test/apps/build.mjs <output directory>, in the app's directory");
  process.exit(2);
}
process.env.LATTICEGATE_TEST_BUILD = out;
const builder = await createBuilder({ cacheDir: `${out}/vite` });
await builder.buildApp();
