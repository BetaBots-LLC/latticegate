/**
 * Entry point for Node.js, Deno and Bun: reads the `.wasm` file from disk
 * on first use.
 *
 * Where the file is looked for, in order:
 *
 * 1. next to this module (`./wasm/latticegate_bg.wasm`), which is where it
 *    is whenever the package is imported from `node_modules`;
 * 2. through the package's own export `latticegate/latticegate.wasm`,
 *    resolved from this module. That finds it when a server bundler
 *    (Vite SSR with `ssr.noExternal`, Nitro, esbuild) has inlined this
 *    code into a bundle without copying the file, as long as the package
 *    is still installed where the bundle runs. The package's
 *    `package.json` must carry this build's version, so that a bundle never
 *    pairs its JavaScript with another release's module.
 *
 * If neither exists, the error says how to fix the build or to call
 * `init()` with the bytes.
 *
 * It also reads `LATTICEGATE_CRYPTO` (`auto`, `wasm` or `runtime`), which
 * chooses where ML-DSA and ML-KEM run, as `init({ crypto })` does. Deno is
 * asked only if it already grants the variable (`--allow-env`), so that it
 * never prompts.
 *
 * @module
 */

import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { ENVIRONMENT_VARIABLE, setEnvironmentPath } from "./crypto-mode.js";
import { LatticegateError } from "./errors.js";
import { version } from "./info.js";
import { setDefaultLoader } from "./loader.js";

const WASM_EXPORT = "latticegate/latticegate.wasm";

function missing(error: unknown): boolean {
  return (error as { code?: unknown } | null)?.code === "ENOENT";
}

/** `specifier` resolved from this module, or `undefined` if it cannot be. */
function resolveFromHere(specifier: string): URL | undefined {
  try {
    // Node.js 20.6+, Deno and Bun resolve synchronously.
    const resolve = (import.meta as { resolve?: (specifier: string) => string }).resolve;
    return typeof resolve === "function" ? new URL(resolve(specifier)) : undefined;
  } catch {
    return undefined;
  }
}

/** The installed package's module, if its version is this build's. */
async function installedModule(): Promise<Uint8Array | undefined> {
  const wasm = resolveFromHere(WASM_EXPORT);
  const manifest = resolveFromHere("latticegate/package.json");
  if (wasm === undefined || manifest === undefined) {
    return undefined;
  }
  try {
    const { name, version: installed } = JSON.parse(await readFile(manifest, "utf8")) as {
      name?: unknown;
      version?: unknown;
    };
    if (name !== "latticegate" || installed !== version) {
      return undefined;
    }
    return await readFile(wasm);
  } catch {
    return undefined;
  }
}

async function load(): Promise<Uint8Array> {
  const beside = new URL("./wasm/latticegate_bg.wasm", import.meta.url);
  try {
    return await readFile(beside);
  } catch (error) {
    if (!missing(error)) {
      throw error;
    }
    const installed = await installedModule();
    if (installed !== undefined) {
      return installed;
    }
    const expected = beside.protocol === "file:" ? fileURLToPath(beside) : beside.href;
    throw new LatticegateError(
      "ERR_WASM_LOAD",
      `could not find latticegate's WebAssembly module: it is not at ${expected}, and the ` +
        `latticegate ${version} package is not installed where this code runs. This happens when ` +
        "a server bundler inlines latticegate without copying the .wasm file. Either keep " +
        "latticegate external to the server bundle (Vite: leave it out of ssr.noExternal, or add " +
        'ssr: { external: ["latticegate"] }), copy node_modules/latticegate/dist/wasm/latticegate_bg.wasm ' +
        "to the path above, or load it yourself before the first call: " +
        "await init(await readFile(pathToTheWasmFile)).",
      "runtime",
      { cause: error },
    );
  }
}

/** `LATTICEGATE_CRYPTO`, if this process may read it without asking. */
function environmentPath(): string | undefined {
  const g = globalThis as {
    Deno?: {
      env?: { get(name: string): string | undefined };
      permissions?: { querySync?(descriptor: { name: "env"; variable: string }): { state: string } };
    };
    process?: { env?: Record<string, string | undefined> };
  };
  try {
    if (g.Deno !== undefined) {
      const status = g.Deno.permissions?.querySync?.({ name: "env", variable: ENVIRONMENT_VARIABLE });
      return status?.state === "granted" ? g.Deno.env?.get(ENVIRONMENT_VARIABLE) : undefined;
    }
    return g.process?.env?.[ENVIRONMENT_VARIABLE];
  } catch {
    return undefined;
  }
}

setDefaultLoader(load);
setEnvironmentPath(environmentPath());

export * from "./index.js";
