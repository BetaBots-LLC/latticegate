#!/usr/bin/env node
// Prints the shipped sizes (raw and gzip -9) of the built package, as
// Markdown tables for the README. Run `pnpm build` first.
//
// The first table is per file kind. The second is per entry point: what
// `import "latticegate"` loads (dist/node.js and every module it imports),
// and for each auth-kit subpath what it adds on top of that. The kit's
// modules import the root through "#platform", so a subpath always costs
// the root plus its own row. latticegate/client is the exception: it loads
// neither the root nor the WebAssembly module, so its row is all it loads.
// The self-test vectors are loaded by a dynamic import(), and only where the
// runtime's own ML-DSA or ML-KEM is tried; they have their own row.

import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

const dist = join(resolve(dirname(fileURLToPath(import.meta.url)), ".."), "dist");
const size = (files) => {
  const data = files.map((f) => readFileSync(join(dist, f)));
  const raw = data.reduce((n, d) => n + d.length, 0);
  const gz = files.length === 0 ? 0 : gzipSync(Buffer.concat(data), { level: 9 }).length;
  return [raw, gz];
};
const fmt = (n) => n.toLocaleString("en-US");

/** Every dist module `entry` loads: relative imports, and "#platform" as dist/node.js (Node.js, Deno, Bun). */
const closure = (entry, seen = new Set()) => {
  if (seen.has(entry)) return seen;
  seen.add(entry);
  const text = readFileSync(join(dist, entry), "utf8");
  for (const [, target] of text.matchAll(/(?:from|import)\s*"\.\/([\w/-]+\.js)"/g)) closure(target, seen);
  if (/import\s*"#platform"/.test(text)) closure("node.js", seen);
  return seen;
};

const ours = readdirSync(dist).filter((f) => f.endsWith(".js"));
console.log("| File | Bytes | gzip -9 |\n| --- | ---: | ---: |");
for (const [name, [raw, gz]] of [
  ["WebAssembly module (`dist/wasm/latticegate_bg.wasm`)", size(["wasm/latticegate_bg.wasm"])],
  ["wasm-bindgen glue (`dist/wasm/latticegate.js`)", size(["wasm/latticegate.js"])],
  [`TypeScript wrapper (\`dist/*.js\`, ${ours.length} files, unminified)`, size(ours)],
]) {
  console.log(`| ${name} | ${fmt(raw)} | ${fmt(gz)} |`);
}

const root = closure("node.js");
const rootFiles = [...root].filter((f) => !f.startsWith("wasm/"));
console.log("\n| Entry point (Node.js) | JavaScript it loads | gzip -9 |\n| --- | ---: | ---: |");
const [rootRaw, rootGz] = size(rootFiles);
console.log(
  `| \`latticegate\` (${rootFiles.length} modules, plus the glue and the module above) | ${fmt(rootRaw)} | ${fmt(rootGz)} |`,
);
for (const subpath of [
  "jwks",
  "issuer",
  "session",
  "auth",
  "hono",
  "express",
  "fastify",
  "tanstack-start",
  "koa",
  "elysia",
  "nestjs",
  "sveltekit",
  "h3",
  "astro",
  "react-router",
  "exchange",
  "better-auth",
  "testing",
]) {
  const own = [...closure(`${subpath}.js`)].filter((f) => !root.has(f));
  const [raw, gz] = size(own);
  console.log(`| \`latticegate/${subpath}\`: in addition (${own.join(", ")}) | +${fmt(raw)} | +${fmt(gz)} |`);
}
// Loaded with a dynamic import() by primitives.js, once per process, only where the runtime has
// ML-DSA or ML-KEM in its own WebCrypto (decision record 0014); not part of the rows above.
const [vectorsRaw, vectorsGz] = size(["selftest-vectors.js"]);
console.log(
  `| \`latticegate\`, where the runtime has ML-DSA or ML-KEM: the self-test vectors (selftest-vectors.js, loaded on first use) | +${fmt(vectorsRaw)} | +${fmt(vectorsGz)} |`,
);
const client = [...closure("client.js")];
if (client.some((f) => f.startsWith("wasm/") || f === "node.js"))
  throw new Error("latticegate/client loads the root entry");
const [clientRaw, clientGz] = size(client);
console.log(
  `| \`latticegate/client\` alone (${client.join(", ")}; no root entry, no glue, no module) | ${fmt(clientRaw)} | ${fmt(clientGz)} |`,
);
