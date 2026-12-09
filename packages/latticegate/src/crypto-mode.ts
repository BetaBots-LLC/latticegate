/**
 * Which implementation runs ML-DSA and ML-KEM: the switch of decision
 * record 0014. Kept apart from the code that acts on it, so that the loader
 * and the platform entries can set it without importing that code. Not
 * exported by the package; `init({ crypto })` and `LATTICEGATE_CRYPTO` are
 * its public forms.
 *
 * @module
 */

import { LatticegateError } from "./errors.js";

/**
 * Where ML-DSA and ML-KEM run:
 *
 * - `"auto"` (the default): the JavaScript runtime's own implementation for
 *   each parameter set it has and that passes a known-answer self-test at
 *   first use, latticegate's WebAssembly build for the rest;
 * - `"wasm"`: always latticegate's WebAssembly build;
 * - `"runtime"`: always the runtime's own implementation; a parameter set it
 *   lacks, or one that fails the self-test, is an `ERR_CONFIGURATION` error.
 */
export type CryptoPath = "auto" | "wasm" | "runtime";

const PATHS: readonly CryptoPath[] = ["auto", "wasm", "runtime"];

/** The environment variable Node.js, Deno and Bun read the switch from. */
export const ENVIRONMENT_VARIABLE = "LATTICEGATE_CRYPTO";

interface Setting {
  readonly path: CryptoPath;
  /** Where it was set, as error messages and `info()` name it. */
  readonly source: string;
}

let fromOption: Setting | undefined;
let fromEnvironment: Setting | undefined;
let invalidEnvironment: string | undefined;
/** The setting the first operation used; it cannot change afterwards. */
let fixed: Setting | undefined;

/** Called by the Node.js, Deno and Bun entry with the variable's value, if any. */
export function setEnvironmentPath(value: string | undefined): void {
  if (value === undefined || value === "") return;
  if ((PATHS as readonly string[]).includes(value)) {
    fromEnvironment = { path: value as CryptoPath, source: `${ENVIRONMENT_VARIABLE}=${value}` };
  } else {
    // Reported at the first operation rather than at import time.
    invalidEnvironment = value;
  }
}

/** `init({ crypto })`: takes precedence over the environment variable. */
export function setOptionPath(value: unknown): void {
  if (typeof value !== "string" || !(PATHS as readonly string[]).includes(value)) {
    throw new LatticegateError(
      "ERR_INVALID_ARGUMENT",
      `options.crypto must be "auto", "wasm" or "runtime", got ${typeof value === "string" ? JSON.stringify(value) : typeof value}`,
      "argument",
    );
  }
  const setting: Setting = { path: value as CryptoPath, source: `init({ crypto: "${value}" })` };
  if (fixed !== undefined && fixed.path !== setting.path) {
    throw new LatticegateError(
      "ERR_CONFIGURATION",
      `${setting.source} comes after the first ML-DSA or ML-KEM operation, which already ran with ${fixed.source}; ` +
        "call init({ crypto }) before any other call of the package, once",
      "configuration",
    );
  }
  fromOption = setting;
}

/** The setting in effect, fixed at the first call. Rejects an invalid environment value. */
export function cryptoSetting(): Setting {
  if (fixed !== undefined) return fixed;
  if (fromOption === undefined && invalidEnvironment !== undefined) {
    throw new LatticegateError(
      "ERR_CONFIGURATION",
      `${ENVIRONMENT_VARIABLE} is ${JSON.stringify(invalidEnvironment)}; set it to auto, wasm or runtime, or unset it ` +
        "(auto: the runtime's own ML-DSA and ML-KEM where they pass a self-test, latticegate's WebAssembly elsewhere)",
      "configuration",
    );
  }
  fixed = fromOption ?? fromEnvironment ?? { path: "auto", source: "the default (auto)" };
  return fixed;
}
