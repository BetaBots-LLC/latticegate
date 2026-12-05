/** What is running, said plainly. @module */

import { run } from "./util.js";
import { backendInfo } from "./wasm/latticegate.js";

/** The version of this npm package. */
export const version = "0.1.0";

/** What {@link info} returns. */
export interface Info {
  /** How the algorithms run in this build: `"wasm"` (a native WebCrypto backend is planned). */
  readonly backend: "wasm";
  /**
   * The implementation compiled to WebAssembly: `"latticegate-rust"`,
   * latticegate's own Rust crates (not native WebCrypto, which this build
   * does not use).
   */
  readonly implementation: string;
  /** `"experimental — unaudited"` until an independent audit is published. */
  readonly maturity: string;
  readonly audited: boolean;
  /** Whether a FIPS 140-3 validated module is in use. Always `false` here. */
  readonly validated: boolean;
  /** WebAssembly gives no timing guarantee: always `false`. */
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
  "Keep long-term private keys on a server or in a platform authenticator, not in a browser.",
  "In most web applications the first step is hybrid post-quantum TLS on the server and server-side token handling; frontend post-quantum cryptography is for end-to-end encryption and client-side signing.",
]);

/**
 * Describes the running backend: which implementation, how mature, which
 * algorithms, and what it does not protect against.
 *
 * @example
 * ```ts
 * const { backend, maturity, warnings } = await info();
 * // "wasm", "experimental — unaudited", [...]
 * ```
 */
export async function info(): Promise<Info> {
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
      backend: "wasm" as const,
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
      components: raw.components,
      warnings,
    });
  });
}
