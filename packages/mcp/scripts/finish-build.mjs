// After tsc: makes the bin executable and copies the licence files into the
// package, as packages/latticegate's build does.

import { chmodSync, copyFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const packageDir = dirname(dirname(fileURLToPath(import.meta.url)));
const root = dirname(dirname(packageDir));
chmodSync(join(packageDir, "dist", "index.js"), 0o755);
for (const name of ["LICENSE-MIT", "LICENSE-APACHE"]) copyFileSync(join(root, name), join(packageDir, name));
console.log("finish-build: dist/index.js is executable; licence files copied");
