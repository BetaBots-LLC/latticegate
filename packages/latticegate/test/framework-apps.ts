// The minimal apps under test/apps/, built with their framework's own tooling and served by its own
// request handling, for the adapter tests and the README's examples. Each app takes the adapter
// under test from globalThis.latticegateTest, which a test sets before it sends a request.

import { spawnSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, statSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

/** What the apps read from the test process. */
export interface LatticegateTest extends Partial<ReactRouterHooks> {
  /** SvelteKit: the hook under test, in the app's sequence(before, handle, after). */
  handle?: SvelteKitHandle;
  /** SvelteKit: a hook before it (planting the kit's value), and one after it. */
  before?: SvelteKitHandle;
  after?: SvelteKitHandle;
  /** Astro: the middleware under test, in the app's sequence(beforeRequest, onRequest, afterRequest). */
  onRequest?: AstroMiddleware;
  /** Astro: a middleware before it (planting the kit's value), and one after it. */
  beforeRequest?: AstroMiddleware;
  afterRequest?: AstroMiddleware;
}

/** React Router: what the test app's route module takes from the test process. */
export interface ReactRouterHooks {
  /** Route middleware, in this order: one before the one under test (planting the kit's value), and the one under test. */
  beforeMiddleware?: ReactRouterMiddleware;
  middleware?: ReactRouterMiddleware;
  /** The route's loader (GET, HEAD) and action (every other method). */
  loader: (args: ReactRouterArgs) => unknown;
  action: (args: ReactRouterArgs) => unknown;
}
export type ReactRouterArgs = {
  request: Request;
  context: { get(key: object): unknown; set(key: object, value: unknown): void };
};
export type ReactRouterMiddleware = (
  args: ReactRouterArgs,
  next: () => Promise<Response>,
) => Promise<Response | undefined>;

/** An Astro middleware, as the test app's sequence() calls it. */
export type AstroMiddleware = (
  context: { locals: Record<string, unknown>; request: Request },
  next: () => Promise<Response>,
) => Promise<Response>;

/** A SvelteKit request event, as far as the tests use it. */
export type SvelteKitEvent = { locals: Record<string, unknown>; request: Request; platform?: unknown };

/** A SvelteKit `handle` hook, as the test app's sequence() calls it. */
export type SvelteKitHandle = (input: {
  event: SvelteKitEvent;
  resolve: (event: SvelteKitEvent) => Promise<Response>;
}) => Promise<Response>;

declare global {
  /** What the apps under test/apps/ read from the test process. */
  var latticegateTest: LatticegateTest | undefined;
}

const appsDir = fileURLToPath(new URL("./apps/", import.meta.url));

/**
 * Imports a framework package without its types: the declarations of Astro, React Router and
 * SvelteKit do not all pass TypeScript 7's library check, which test/tsconfig.json keeps on.
 */
const untyped = (specifier: string): Promise<Record<string, unknown>> => import(specifier);

/**
 * Builds the app of `framework` (test/apps/build.mjs) into a directory of its own under the app's
 * ignored output directory, and returns that directory and a function that removes it.
 */
export function buildApp(framework: "sveltekit" | "react-router") {
  const cwd = `${appsDir}${framework}`;
  const out = `${framework === "sveltekit" ? ".svelte-kit" : "build"}/run-${process.pid}-${randomUUID()}`;
  const run = spawnSync(process.execPath, [`${appsDir}build.mjs`, out], { cwd, encoding: "utf8" });
  if (run.status !== 0) throw new Error(`building test/apps/${framework} failed:\n${run.stdout}\n${run.stderr}`);
  const dir = `${cwd}/${out}`;
  return { dir, remove: () => rmSync(dir, { recursive: true, force: true }) };
}

/** A Node.js server on 127.0.0.1, port 0, and a function that closes it. */
async function listen(server: Server): Promise<{ port: number; close: () => Promise<void> }> {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    port: (server.address() as AddressInfo).port,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

/**
 * The SvelteKit app, built, its server initialised, and served over a real socket as adapter-node
 * serves it: `getRequest` and `setResponse` of `@sveltejs/kit/node`, and the Node.js request as
 * `platform.req`. `respond` answers a Fetch Request in-process, through the same server.
 */
export async function sveltekitApp() {
  const build = buildApp("sveltekit");
  const output = `${build.dir}/output/server/`;
  const { Server: KitServer } = (await import(pathToFileURL(`${output}index.js`).href)) as {
    Server: new (
      manifest: unknown,
    ) => {
      init(options: { env: Record<string, string> }): Promise<void>;
      respond(request: Request, options: { getClientAddress: () => string; platform?: unknown }): Promise<Response>;
    };
  };
  const { manifest } = (await import(pathToFileURL(`${output}manifest.js`).href)) as { manifest: unknown };
  const server = new KitServer(manifest);
  await server.init({ env: {} });
  const respond = (request: Request, platform?: unknown) =>
    server.respond(request, { getClientAddress: () => "127.0.0.1", platform });
  const { getRequest, setResponse } = (await untyped("@sveltejs/kit/node")) as {
    getRequest(options: { request: IncomingMessage; base: string }): Request;
    setResponse(res: ServerResponse, response: Response): Promise<void>;
  };
  const http = await listen(
    createServer(async (req, res) => {
      const request = getRequest({ request: req, base: `http://${req.headers.host}` });
      // adapter-node passes the Node.js request as platform.req.
      setResponse(res, await respond(request, { req }));
    }),
  );
  return {
    respond,
    port: http.port,
    close: async () => {
      await http.close();
      build.remove();
    },
  };
}

/**
 * The Astro app, run by Astro's development server (`dev()` from "astro") in this process: its
 * middleware and endpoints render on demand, over a real socket.
 */
/**
 * One Astro development server on the test app at a time, across test files (which Vitest runs
 * side by side): two servers on one app folder share its `.astro` folder, and one of them
 * occasionally ended the other's in-flight request ("transport was disconnected"). A folder made
 * with mkdir is the lock; a lock older than two minutes was left by a run that died and is taken.
 */
async function astroLock(): Promise<() => void> {
  const lock = join(
    tmpdir(),
    `latticegate-astro-${createHash("sha256").update(appsDir).digest("hex").slice(0, 16)}.lock`,
  );
  for (;;) {
    try {
      mkdirSync(lock);
      return () => rmSync(lock, { recursive: true, force: true });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      try {
        if (Date.now() - statSync(lock).mtimeMs > 120_000) rmSync(lock, { recursive: true, force: true });
      } catch {
        // The holder released it between the two calls: try again at once.
      }
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
  }
}

export async function astroApp() {
  const unlock = await astroLock();
  const { dev } = (await untyped("astro")) as {
    dev(config: object): Promise<{ address: AddressInfo; stop(): Promise<void> }>;
  };
  // Astro leaves out its dev server's request handling when it sees Vitest (VITEST, read in
  // vite-plugin-astro-server's configureServer), for Vitest's own use of Astro's Vite config.
  const vitest = process.env.VITEST;
  delete process.env.VITEST;
  // Outside the app's folder: a cache that appears and disappears inside it, made by another test
  // file that runs at the same time, is a change in the folder this server serves.
  const cache = mkdtempSync(join(tmpdir(), "latticegate-astro-"));
  let server: { address: AddressInfo; stop(): Promise<void> };
  try {
    server = await dev({
      root: `${appsDir}astro`,
      configFile: false,
      // Caches of their own, so that test files that run at the same time do not share one.
      cacheDir: join(cache, "astro"),
      logLevel: "silent",
      server: { host: "127.0.0.1", port: 0 },
      devToolbar: { enabled: false },
      telemetry: false,
      // Vite's dev server answers OPTIONS itself (its CORS middleware), before Astro; a built app does not.
      // No file watching: nothing changes while a test runs, and a restart in the middle of a
      // request closes its connection.
      vite: { cacheDir: join(cache, "vite"), server: { cors: false, watch: null } },
    });
  } catch (error) {
    rmSync(cache, { recursive: true, force: true });
    unlock();
    throw error;
  } finally {
    if (vitest !== undefined) process.env.VITEST = vitest;
  }
  return {
    port: server.address.port,
    close: async () => {
      try {
        await server.stop();
      } finally {
        rmSync(cache, { recursive: true, force: true });
        unlock();
      }
    },
  };
}

/**
 * The React Router app (framework mode), built with React Router's Vite plugin, and its server
 * build run by React Router's own request handler (`createRequestHandler` of "react-router"), which
 * takes a Fetch Request: its middleware pipeline, its loader and action, as on any server.
 */
export async function reactRouterApp() {
  const output = buildApp("react-router");
  const build = await import(pathToFileURL(`${output.dir}/server/index.js`).href);
  const { createRequestHandler } = (await untyped("react-router")) as {
    createRequestHandler(build: unknown, mode: string): (request: Request) => Promise<Response>;
  };
  const handler = createRequestHandler(build, "production");
  return { fetch: (request: Request) => handler(request), close: () => output.remove() };
}
