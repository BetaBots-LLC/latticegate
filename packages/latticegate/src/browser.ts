/**
 * Entry point for browsers and bundlers (Vite, webpack, Rollup, esbuild):
 * fetches the `.wasm` file next to this module on first use, with
 * `WebAssembly.instantiateStreaming` where the server sends
 * `Content-Type: application/wasm`. Bundlers that understand
 * `new URL("...", import.meta.url)` copy the file into your build.
 *
 * Pages with a Content-Security-Policy need `'wasm-unsafe-eval'` in
 * `script-src`.
 *
 * @module
 */

import { setDefaultLoader } from "./loader.js";

setDefaultLoader(() => new URL("./wasm/latticegate_bg.wasm", import.meta.url));

export * from "./index.js";
