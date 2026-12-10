// After tsc: copies the licence files into the package, as the builds of
// packages/latticegate and packages/mcp do.

import { copyFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const packageDir = dirname(dirname(fileURLToPath(import.meta.url)));
const root = dirname(dirname(packageDir));
for (const name of ["LICENSE-MIT", "LICENSE-APACHE"]) copyFileSync(join(root, name), join(packageDir, name));
console.log("finish-build: licence files copied");
