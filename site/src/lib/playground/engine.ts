// The npm package latticegate, compiled to WebAssembly, running in this
// page. It is imported only here, and this module only by the playground's
// route, so the package's JavaScript and its .wasm file load on /playground
// and on no other page (scripts/check-build.ts checks this). The page starts
// loading the module as soon as the tools appear, so that everything works
// afterwards without the network.
//
// `crypto: "wasm"`: from 0.2.0 the package runs ML-DSA in the browser's own
// WebCrypto where it passes a self-test, and fetches that self-test's
// vectors (one more file, from this site) at the first operation. Here that
// would be a request after the page has loaded, which this page promises
// not to make; the WebAssembly path needs nothing more than what `init`
// has loaded, and gives the same answers.
//
// The import is static: the package travels in the route's own chunk. A
// dynamic import() would make the bundler split its runtime out of the
// shared entry chunk, which every other page would then load as one more
// file.

import * as latticegatePackage from "latticegate";
import { useSyncExternalStore } from "react";

type Latticegate = typeof latticegatePackage;

export type EngineStatus =
  | { state: "loading" }
  | { state: "ready"; version: string }
  | { state: "failed"; message: string };

let status: EngineStatus = { state: "loading" };
let loading: Promise<Latticegate> | undefined;
const listeners = new Set<() => void>();

const setStatus = (next: EngineStatus) => {
  status = next;
  for (const notify of listeners) notify();
};

/** The loaded package. The first call loads the WebAssembly module; a failed load can be retried. */
export const latticegate = (): Promise<Latticegate> => {
  // The server never loads the module: the prerendered page says it is loading.
  if (import.meta.env.SSR) return Promise.reject(new Error("latticegate runs in the browser only"));
  loading ??= (async () => {
    try {
      await latticegatePackage.init({ crypto: "wasm" });
      setStatus({ state: "ready", version: latticegatePackage.version });
      return latticegatePackage;
    } catch (error) {
      loading = undefined;
      const code = (error as { code?: string }).code;
      setStatus({
        state: "failed",
        message:
          code === "ERR_WASM_LOAD"
            ? "The WebAssembly module could not be loaded. Check your connection and reload the page."
            : "The package could not be loaded. Check your connection and reload the page.",
      });
      throw error;
    }
  })();
  return loading;
};

/** Starts loading the package; for a ref callback on the tools, which exist only in the browser. */
export const startLoading = (node: Element | null) => {
  if (node) latticegate().catch(() => undefined);
};

const subscribe = (listener: () => void) => {
  listeners.add(listener);
  return () => listeners.delete(listener);
};

const serverStatus: EngineStatus = { state: "loading" };

export const useEngineStatus = () =>
  useSyncExternalStore(
    subscribe,
    () => status,
    () => serverStatus,
  );

/** An error of the package, as the page shows it. */
export type PackageError = { code: string; kind: string; message: string };

export const asPackageError = (error: unknown): PackageError => {
  const { code, kind, message } = error as { code?: unknown; kind?: unknown; message?: unknown };
  return {
    code: typeof code === "string" ? code : "ERR_INTERNAL",
    kind: typeof kind === "string" ? kind : "internal",
    message: typeof message === "string" ? message : String(error),
  };
};
