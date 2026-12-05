/**
 * Loading the WebAssembly module, once, on first use.
 *
 * Each entry point (`node.js`, `browser.js`, `workerd.js`) registers how
 * to find the `.wasm` file on its platform; the first API call loads it.
 * {@link init} lets you load it earlier or from somewhere else.
 *
 * @module
 */

import { LatticegateError } from "./errors.js";
import initWasm from "./wasm/latticegate.js";

/**
 * Where to load the WebAssembly module from: a compiled
 * `WebAssembly.Module` (required on Cloudflare Workers), the bytes, a URL,
 * or a `fetch` response.
 */
export type WasmSource = WebAssembly.Module | BufferSource | URL | string | Response | Promise<Response>;

type Loader = () => WasmSource | Promise<WasmSource>;

let defaultLoader: Loader | undefined;
let loading: Promise<void> | undefined;

/** Called by each entry point to say how to find the `.wasm` file. */
export function setDefaultLoader(loader: Loader): void {
  defaultLoader = loader;
}

async function instantiate(source: WasmSource | Promise<WasmSource>): Promise<void> {
  try {
    await initWasm({ module_or_path: await source });
  } catch (error) {
    if (error instanceof LatticegateError) {
      // The entry point's loader already said what to do.
      throw error;
    }
    const reason = error instanceof Error ? error.message : String(error);
    throw new LatticegateError(
      "ERR_WASM_LOAD",
      `could not load latticegate's WebAssembly module (${reason}). If your site sends a ` +
        "Content-Security-Policy, add 'wasm-unsafe-eval' to script-src. If a bundler moved " +
        "the .wasm file, pass its URL or bytes to init(); on Cloudflare Workers import the " +
        "package normally (the workerd build imports the compiled module).",
      "runtime",
      { cause: error },
    );
  }
}

/**
 * Loads the WebAssembly module now instead of on first use. Optional:
 * every function loads it when needed.
 *
 * Pass a source only when the default location does not work for you
 * (a CDN, a strict Content-Security-Policy setup, an edge runtime that
 * imports `.wasm` files as modules). The first successful load wins;
 * later calls return immediately.
 *
 * @example
 * ```ts
 * import { init } from "latticegate";
 * // Serve node_modules/latticegate/dist/wasm/latticegate_bg.wasm yourself:
 * await init(new URL("/static/latticegate.wasm", location.href));
 * ```
 */
export function init(source?: WasmSource): Promise<void> {
  if (loading === undefined) {
    const chosen = source !== undefined ? source : defaultLoader?.();
    if (chosen === undefined) {
      return Promise.reject(
        new LatticegateError(
          "ERR_WASM_LOAD",
          "no WebAssembly source: this entry point has no default location; call init() with " +
            "the URL, bytes or compiled module of latticegate.wasm",
          "runtime",
        ),
      );
    }
    loading = instantiate(chosen).catch((error: unknown) => {
      // Let a later call retry (for example after the network recovers).
      loading = undefined;
      throw error;
    });
  }
  return loading;
}

/** Resolves once the module is loaded; used by every API function. */
export function ready(): Promise<void> {
  return init();
}
