/**
 * Entry point for Cloudflare Workers (`workerd`): Workers only instantiate
 * pre-compiled modules, so the `.wasm` file is imported as a module, which
 * Wrangler compiles at deploy time.
 *
 * @module
 */

import { setDefaultLoader } from "./loader.js";
import wasmModule from "./wasm/latticegate_bg.wasm";

setDefaultLoader(() => wasmModule);

export * from "./index.js";
