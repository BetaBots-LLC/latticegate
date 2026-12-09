/**
 * Loading the WebAssembly module, once, on first use.
 *
 * Each entry point (`node.js`, `browser.js`, `workerd.js`) registers how
 * to find the `.wasm` file on its platform; the first API call loads it.
 * {@link init} lets you load it earlier or from somewhere else.
 *
 * @module
 */

import { type CryptoPath, setOptionPath } from "./crypto-mode.js";
import { invalidArgument, LatticegateError } from "./errors.js";
import initWasm from "./wasm/latticegate.js";

/**
 * Where to load the WebAssembly module from: a compiled
 * `WebAssembly.Module` (required on Cloudflare Workers), the bytes, a URL,
 * or a `fetch` response.
 */
export type WasmSource = WebAssembly.Module | BufferSource | URL | string | Response | Promise<Response>;

type Loader = () => WasmSource | Promise<WasmSource>;

export type { CryptoPath } from "./crypto-mode.js";

/** The object form of {@link init}'s argument. */
export interface InitOptions {
  /** Where to load the WebAssembly module from, as `init(source)` takes it. */
  readonly wasm?: WasmSource;
  /**
   * Which implementation runs ML-DSA and ML-KEM. `"auto"` (the default): the
   * JavaScript runtime's own (WebCrypto) for each parameter set it has and
   * that passes latticegate's known-answer self-test at first use,
   * latticegate's WebAssembly build for the rest. `"wasm"`: always the
   * WebAssembly build. `"runtime"`: always the runtime's own; a parameter
   * set it cannot run is then an `ERR_CONFIGURATION` error. Takes precedence
   * over the `LATTICEGATE_CRYPTO` environment variable (Node.js, Deno, Bun).
   * Set it before any other call. Everything else (tokens, keys, policy)
   * runs in WebAssembly either way.
   */
  readonly crypto?: CryptoPath;
}

/** A plain object (an options object), as opposed to any form of {@link WasmSource}. */
function isOptions(value: unknown): value is InitOptions {
  if (typeof value !== "object" || value === null) return false;
  const prototype = Object.getPrototypeOf(value) as unknown;
  return prototype === Object.prototype || prototype === null;
}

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
 * Pass `{ crypto }` to choose which implementation runs ML-DSA and ML-KEM
 * (see {@link InitOptions}), and `{ wasm }` for the source.
 *
 * @example
 * ```ts
 * import { init } from "latticegate";
 * // Serve node_modules/latticegate/dist/wasm/latticegate_bg.wasm yourself:
 * await init(new URL("/static/latticegate.wasm", location.href));
 * // Always latticegate's WebAssembly build, never the runtime's own ML-DSA and ML-KEM:
 * await init({ crypto: "wasm" });
 * ```
 */
export function init(source?: WasmSource | InitOptions): Promise<void> {
  if (isOptions(source)) {
    try {
      for (const key of Object.keys(source)) {
        if (key !== "wasm" && key !== "crypto") {
          invalidArgument(`init takes { wasm, crypto }; remove ${key}, which it does not support`);
        }
      }
      if (source.crypto !== undefined) setOptionPath(source.crypto);
    } catch (error) {
      return Promise.reject(error);
    }
    return load(source.wasm);
  }
  return load(source);
}

function load(source: WasmSource | undefined): Promise<void> {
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
