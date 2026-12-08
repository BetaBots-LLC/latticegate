// Serves the prerendered site (.output/public) the way vercel.json says
// Vercel serves it: clean URLs (/x is x.html), and every header rule of
// vercel.json, the Content-Security-Policy among them. For the browser test
// of the playground (scripts/test-playground.ts).

import { readFileSync, statSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { extname, join, normalize } from "node:path";
import { sourceToRegExp } from "./vercel-source.ts";

const TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".wasm": "application/wasm",
  ".woff2": "font/woff2",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".md": "text/markdown; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
  ".xml": "application/xml; charset=utf-8",
  ".webmanifest": "application/manifest+json; charset=utf-8",
};

type HeaderRule = { source: string; headers: { key: string; value: string }[] };

const fileOf = (root: string, path: string): string | undefined => {
  const clean = normalize(decodeURIComponent(path)).replace(/^(\.\.[/\\])+/, "");
  for (const candidate of clean === "/" ? ["index.html"] : [clean.slice(1), `${clean.slice(1)}.html`]) {
    const file = join(root, candidate);
    try {
      if (statSync(file).isFile()) return file;
    } catch {
      // Try the next candidate.
    }
  }
  return undefined;
};

/** Starts the server on a free port of 127.0.0.1; resolves with its origin and a way to stop it. */
export const serveSite = async (root: string, vercelJson: { headers: HeaderRule[] }) => {
  const rules = vercelJson.headers.map((rule) => ({ pattern: sourceToRegExp(rule.source), headers: rule.headers }));
  const server: Server = createServer((request, response) => {
    const path = new URL(request.url ?? "/", "http://localhost").pathname;
    const file = fileOf(root, path);
    // Header rules apply in order; a later rule's value for a key replaces an earlier one's.
    const headers = new Map<string, string>();
    for (const rule of rules) {
      if (rule.pattern.test(path)) for (const { key, value } of rule.headers) headers.set(key, value);
    }
    // Over plain HTTP on 127.0.0.1, upgrade-insecure-requests would send the page's own requests elsewhere.
    const csp = headers.get("Content-Security-Policy");
    if (csp) headers.set("Content-Security-Policy", csp.replace(/;\s*upgrade-insecure-requests/, ""));
    for (const [key, value] of headers) response.setHeader(key, value);
    if (!file) {
      response.statusCode = 404;
      response.setHeader("Content-Type", "text/html; charset=utf-8");
      response.end(readFileSync(join(root, "404.html")));
      return;
    }
    response.setHeader("Content-Type", TYPES[extname(file)] ?? "application/octet-stream");
    response.end(readFileSync(file));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  return {
    origin: `http://127.0.0.1:${port}`,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
};
