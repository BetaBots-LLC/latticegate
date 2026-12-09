/** What is running, said plainly. @module */

import { type CryptoPath, cryptoSetting } from "./crypto-mode.js";
import { allPaths, type PrimitiveAlgorithm, type PrimitivePath } from "./primitives.js";
import { run } from "./util.js";
import { backendInfo } from "./wasm/latticegate.js";

/** The version of this npm package. */
export const version = "0.1.1";

export type { PrimitiveAlgorithm, PrimitivePath } from "./primitives.js";

/** What {@link info} returns. */
export interface Info {
  /**
   * Where ML-DSA and ML-KEM run, summed up: `"wasm"` when every parameter
   * set runs in latticegate's WebAssembly build, `"runtime"` when every one
   * runs in the JavaScript runtime's own implementation, `"none"` when none
   * can run (forced to a runtime that has none), `"mixed"` otherwise.
   * {@link Info.primitives} has the detail.
   */
  readonly backend: "wasm" | "runtime" | "none" | "mixed";
  /**
   * The setting that chose the paths: `"auto"` (the default),
   * `"wasm"` or `"runtime"`, from `init({ crypto })` or `LATTICEGATE_CRYPTO`.
   */
  readonly crypto: CryptoPath;
  /**
   * Per parameter set, where it runs and why (decision record 0014): the
   * runtime's own implementation after it passed a known-answer self-test,
   * or latticegate's WebAssembly build. Calling {@link info} runs the
   * self-tests not yet run.
   */
  readonly primitives: Readonly<Record<PrimitiveAlgorithm, PrimitivePath>>;
  /**
   * The implementation compiled to WebAssembly: `"latticegate-rust"`,
   * latticegate's own Rust crates. Tokens, keys and policy always run there;
   * ML-DSA and ML-KEM run there unless {@link Info.primitives} says
   * `"runtime"`.
   */
  readonly implementation: string;
  /** `"experimental — unaudited"` until an independent audit is published. */
  readonly maturity: string;
  readonly audited: boolean;
  /**
   * Whether a FIPS 140-3 validated module is in use: always `false`. Where a
   * runtime's own implementation runs, this package does not determine
   * whether it is a validated module in an approved mode.
   */
  readonly validated: boolean;
  /** No timing guarantee is made, for WebAssembly or for a runtime's implementation: always `false`. */
  readonly constantTime: false;
  /** This npm package's version. */
  readonly version: string;
  /** The version of the latticegate Rust core inside the module. */
  readonly coreVersion: string;
  readonly algorithms: {
    readonly signature: readonly string[];
    readonly kem: readonly string[];
    readonly jws: readonly string[];
  };
  /** The libraries compiled into the module. */
  readonly components: readonly { readonly name: string; readonly provides: string; readonly firstParty: boolean }[];
  /** What this build does not protect against. Show these to whoever decides to use it. */
  readonly warnings: readonly string[];
}

/** The honest-labelling statements, also printed in the README. */
export const warnings: readonly string[] = Object.freeze([
  "Experimental and unaudited: the ML-DSA and ML-KEM code has not been independently audited and is not FIPS 140-3 validated. Do not rely on it to protect production secrets.",
  "No timing guarantee: WebAssembly is recompiled by the engine's JIT, so the constant-time discipline of the Rust source does not carry over. Treat signing and decapsulation in this build as observable by code that can time them.",
  "Keys in WebAssembly or JavaScript memory can be read by any script running in the same origin (an XSS bug or a compromised dependency). Wiping is best effort; JavaScript strings and engine copies cannot be wiped.",
  "Randomness comes from globalThis.crypto.getRandomValues at the time of each call. Any script in the same realm can replace that function (a mock, a polyfill, a compromised dependency) and so choose the keys and the signing randomness without any error; never shim crypto where real keys are made.",
  "Where info().primitives says \"runtime\", ML-DSA or ML-KEM runs in the JavaScript runtime's own implementation (OpenSSL in Node.js, BoringSSL in Chrome), which latticegate has not reviewed. It is used only after it reproduces known answers and latticegate's own results at first use; nothing here says more about its timing or its validation than that runtime's documentation does.",
  'The runtime\'s crypto.subtle functions are captured when a parameter set is first used, before its self-test, and only those are used afterwards: replacing crypto.subtle or its methods later changes nothing. Code that runs in the same realm before that first use can replace them first, and a replacement that answers the known answers correctly could then accept forgeries; nothing in JavaScript can prevent that. Use init({ crypto: "wasm" }) where such code may run first.',
  "Keep long-term private keys on a server or in a platform authenticator, not in a browser.",
  "In most web applications the first step is hybrid post-quantum TLS on the server and server-side token handling; frontend post-quantum cryptography is for end-to-end encryption and client-side signing.",
]);

/**
 * Describes the running backend: which implementation runs each algorithm
 * and why, how mature it is, and what it does not protect against.
 *
 * @example
 * ```ts
 * const { backend, primitives, maturity, warnings } = await info();
 * // "mixed", { "ML-DSA-65": { path: "runtime", ... }, ... }, "experimental — unaudited", [...]
 * ```
 */
export async function info(): Promise<Info> {
  const setting = cryptoSetting();
  const primitives = await allPaths();
  const paths = new Set(Object.values(primitives).map((entry) => entry.path));
  const backend = paths.size === 1 ? ([...paths][0] ?? "wasm") : ("mixed" as const);
  const runtime = Object.entries(primitives).filter(([, entry]) => entry.path === "runtime");
  const runtimeComponents = [...new Set(runtime.map(([, entry]) => entry.implementation))].map((name) =>
    Object.freeze({
      name,
      provides: `${runtime
        .filter(([, entry]) => entry.implementation === name)
        .map(([algorithm]) => algorithm)
        .join(", ")}, after a known-answer self-test (not reviewed by latticegate)`,
      firstParty: false,
    }),
  );
  return run(() => {
    const raw = JSON.parse(backendInfo()) as {
      implementation: string;
      maturity: string;
      audited: boolean;
      validated: boolean;
      coreVersion: string;
      signatureAlgorithms: string[];
      kemAlgorithms: string[];
      jwsAlgorithms: string[];
      components: { name: string; provides: string; firstParty: boolean }[];
    };
    return Object.freeze({
      backend,
      crypto: setting.path,
      primitives,
      implementation: raw.implementation,
      maturity: raw.maturity,
      audited: raw.audited,
      validated: raw.validated,
      constantTime: false as const,
      version,
      coreVersion: raw.coreVersion,
      algorithms: Object.freeze({
        signature: raw.signatureAlgorithms,
        kem: raw.kemAlgorithms,
        jws: raw.jwsAlgorithms,
      }),
      components: Object.freeze([...raw.components, ...runtimeComponents]),
      warnings,
    });
  });
}
