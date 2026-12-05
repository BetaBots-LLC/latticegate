#!/usr/bin/env node
// Prints the shipped sizes (raw and gzip -9) of the built package, as a
// Markdown table for the README. Run `pnpm build` first.

import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

const dist = join(resolve(dirname(fileURLToPath(import.meta.url)), ".."), "dist");
const size = (files) => {
  const raw = files.reduce((n, f) => n + readFileSync(f).length, 0);
  const gz = gzipSync(Buffer.concat(files.map((f) => readFileSync(f))), { level: 9 }).length;
  return [raw, gz];
};
const ours = readdirSync(dist)
  .filter((f) => f.endsWith(".js"))
  .map((f) => join(dist, f));
const rows = [
  ["WebAssembly module (`dist/wasm/latticegate_bg.wasm`)", size([join(dist, "wasm/latticegate_bg.wasm")])],
  ["wasm-bindgen glue (`dist/wasm/latticegate.js`)", size([join(dist, "wasm/latticegate.js")])],
  [`TypeScript wrapper (\`dist/*.js\`, ${ours.length} files, unminified)`, size(ours)],
];
const fmt = (n) => n.toLocaleString("en-US");
console.log("| File | Bytes | gzip -9 |\n| --- | ---: | ---: |");
for (const [name, [raw, gz]] of rows) console.log(`| ${name} | ${fmt(raw)} | ${fmt(gz)} |`);
