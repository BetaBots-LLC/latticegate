// Facts about the npm package that /playground runs, read at build time from
// the copy installed for this site (site/package.json pins its version):
// the version, and the size of its WebAssembly module compressed as a
// browser receives it. vite.config.ts passes them to the page's text.

import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { gzipSync } from "node:zlib";

export type PlaygroundFacts = { version: string; wasmGzipBytes: number };

export const playgroundFacts = (): PlaygroundFacts => {
  const require = createRequire(new URL("../package.json", import.meta.url));
  const manifest = JSON.parse(readFileSync(require.resolve("latticegate/package.json"), "utf8")) as { version: string };
  const wasm = readFileSync(require.resolve("latticegate/latticegate.wasm"));
  return { version: manifest.version, wasmGzipBytes: gzipSync(wasm, { level: 9 }).length };
};
