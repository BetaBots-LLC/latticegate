#!/usr/bin/env node
// Packs the package as npm would publish it, installs the tarball into a
// temporary project, and checks that:
//   1. the tarball holds exactly the files "files" promises (the .wasm as a
//      separate asset, never inlined as base64; no sources, tests or maps);
//   2. every "exports" condition resolves to the promised file, and
//      unexported paths are refused;
//   3. the package works when imported by name from Node.js, Deno and Bun
//      (each runtime that is installed; missing ones are reported, not
//      faked);
//   4. a TypeScript consumer type-checks with moduleResolution NodeNext and
//      Bundler;
//   5. a server bundle that inlines the package (Vite SSR with
//      ssr.noExternal: true, which copies no .wasm file) still loads the
//      module from the installed package, and where the package is not
//      installed fails with ERR_WASM_LOAD and a message naming the fix, and
//      works after init() with the bytes.
// Run `pnpm build` first. Usage: node scripts/test-exports.mjs [--keep]

import { execFileSync, spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const packageDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const keep = process.argv.includes("--keep");
const work = mkdtempSync(join(process.env.LATTICEGATE_TMP ?? tmpdir(), "latticegate-exports-"));
const failures = [];
const notes = [];

function check(condition, message) {
  if (condition) {
    console.log(`  ok   ${message}`);
  } else {
    console.log(`  FAIL ${message}`);
    failures.push(message);
  }
}

function run(command, args, options = {}) {
  return spawnSync(command, args, { encoding: "utf8", ...options });
}

function have(command) {
  return run(command, ["--version"]).status === 0;
}

// 1. Pack and inspect the tarball.
console.log("> pack");
execFileSync("pnpm", ["pack", "--pack-destination", work], { cwd: packageDir, stdio: "inherit" });
const tarball = join(
  work,
  readdirSync(work).find((f) => f.endsWith(".tgz")),
);
const listing = execFileSync("tar", ["-tzf", tarball], { encoding: "utf8" })
  .trim()
  .split("\n")
  .map((f) => f.replace(/^package\//, ""))
  .sort();
const expected = [
  "LICENSE-APACHE",
  "LICENSE-MIT",
  "README.md",
  "package.json",
  ...[
    "browser",
    "errors",
    "index",
    "info",
    "jwk",
    "jwt",
    "loader",
    "mldsa",
    "mlkem",
    "node",
    "policy",
    "util",
    "workerd",
  ].flatMap((m) => [`dist/${m}.d.ts`, `dist/${m}.js`]),
  "dist/wasm/latticegate.d.ts",
  "dist/wasm/latticegate.js",
  "dist/wasm/latticegate_bg.wasm",
].sort();
console.log("> tarball contents");
check(
  JSON.stringify(listing) === JSON.stringify(expected),
  `tarball holds exactly the ${expected.length} expected files`,
);
if (JSON.stringify(listing) !== JSON.stringify(expected)) {
  console.log(`    got:      ${listing.join(" ")}\n    expected: ${expected.join(" ")}`);
}

// Install into a fresh project.
const project = join(work, "project");
mkdirSync(project);
writeFileSync(join(project, "package.json"), JSON.stringify({ name: "consumer", private: true, type: "module" }));
execFileSync("npm", ["install", "--no-audit", "--no-fund", "--ignore-scripts", "--offline", tarball], {
  cwd: project,
  stdio: "inherit",
});
const installed = join(project, "node_modules/latticegate");
for (const file of readdirSync(join(installed, "dist")).filter((f) => f.endsWith(".js"))) {
  const text = readFileSync(join(installed, "dist", file), "utf8");
  // "AGFzbQ" is base64 for "\0asm", the start of every WebAssembly module.
  check(!text.includes("AGFzbQ"), `dist/${file} does not inline the WebAssembly module`);
}
const wasmHeader = readFileSync(join(installed, "dist/wasm/latticegate_bg.wasm")).subarray(0, 4);
check(wasmHeader.toString("latin1") === "\0asm", "dist/wasm/latticegate_bg.wasm is a WebAssembly module");

// 2. Export conditions, resolved by Node.js itself.
console.log("> exports map");
const resolveWith = (specifier, conditions) => {
  const args = [...conditions.map((c) => `--conditions=${c}`), "--input-type=module", "-e"];
  const out = run("node", [...args, `console.log(import.meta.resolve(${JSON.stringify(specifier)}))`], {
    cwd: project,
  });
  return out.status === 0
    ? out.stdout.trim().replace(/^file:\/\/.*node_modules\/latticegate\//, "")
    : `error: ${out.stderr.split("\n").find((l) => l.includes("ERR_")) ?? out.stderr}`;
};
for (const [conditions, file] of [
  [[], "dist/node.js"],
  [["browser"], "dist/node.js"], // "node" is listed first and Node.js always sets it
  [["workerd"], "dist/workerd.js"],
  [["deno"], "dist/node.js"],
  [["bun"], "dist/node.js"],
]) {
  check(resolveWith("latticegate", conditions) === file, `latticegate with [${conditions}] -> ${file}`);
}
check(
  resolveWith("latticegate/latticegate.wasm", []) === "dist/wasm/latticegate_bg.wasm",
  "latticegate/latticegate.wasm -> the .wasm file",
);
check(resolveWith("latticegate/package.json", []) === "package.json", "latticegate/package.json is exported");
check(
  resolveWith("latticegate/dist/index.js", []).includes("ERR_PACKAGE_PATH_NOT_EXPORTED"),
  "internal files are not exported",
);
// What bundlers see: the export map's condition order, browser first in "browser" builds.
const exportsMap = JSON.parse(readFileSync(join(installed, "package.json"), "utf8")).exports["."];
const pick = (conditions) =>
  Object.entries(exportsMap).find(([key]) => key === "default" || conditions.includes(key))?.[1];
check(
  pick(["import", "browser", "module"]) === "./dist/browser.js",
  "a browser bundler (conditions import, browser) gets dist/browser.js",
);
check(
  pick(["workerd", "worker", "browser", "import"]) === "./dist/workerd.js",
  "Wrangler (workerd, worker, browser) gets dist/workerd.js",
);
check(pick(["import"]) === "./dist/browser.js", "an unknown runtime gets the fetch-based default");
check(Object.keys(exportsMap)[0] === "types", '"types" is the first condition');

// 3. Use it by name from each runtime.
console.log("> runtimes");
writeFileSync(
  join(project, "smoke.mjs"),
  `import { info, jwk, jwt, mldsa, mlkem, policy } from "latticegate";
const privateKey = await jwk.generate();
const token = await jwt.sign({ iss: "https://id.example.com", sub: "u", aud: "api" }, privateKey);
const { claims } = await jwt.verify(token, await jwk.toPublic(privateKey), { algorithms: ["ML-DSA-65"], issuer: "https://id.example.com", audience: "api" });
const k = await mlkem.generateKeyPair();
const e = await mlkem.encapsulate(k.algorithm, k.publicKey);
const s = await mlkem.decapsulate(k.algorithm, k.privateKey, e.ciphertext);
const d = await mldsa.generateKeyPair("ML-DSA-87");
const ok = await mldsa.verify("ML-DSA-87", d.publicKey, "x", await mldsa.sign("ML-DSA-87", d.privateKey, "x"));
const decision = await policy.check("pq-web", "ES256", "verify");
const i = await info();
console.log(JSON.stringify({ entry: import.meta.resolve("latticegate").replace(/^.*latticegate\\//, ""), sub: claims.sub, kem: s.every((b, j) => b === e.sharedSecret[j]), ok, decision: decision.decision, backend: i.backend }));
`,
);
const runtimes = [
  ["node", ["smoke.mjs"]],
  ["deno", ["run", "--allow-read", "--allow-env", "smoke.mjs"]],
  ["bun", ["smoke.mjs"]],
];
for (const [runtime, args] of runtimes) {
  if (!have(runtime)) {
    notes.push(`${runtime} is not installed: not tested`);
    console.log(`  skip ${runtime} (not installed)`);
    continue;
  }
  const version = run(runtime, ["--version"]).stdout.trim().split("\n")[0];
  const out = run(runtime, args, { cwd: project });
  let result = null;
  try {
    result = JSON.parse(out.stdout.trim().split("\n").at(-1));
  } catch {
    console.log(out.stdout, out.stderr);
  }
  check(
    result?.entry === "dist/node.js" &&
      result.sub === "u" &&
      result.kem === true &&
      result.ok === true &&
      result.decision === "denied" &&
      result.backend === "wasm",
    `${runtime} (${version}) imports "latticegate" (${result?.entry ?? "?"}), signs, verifies, encapsulates`,
  );
}

// 4. TypeScript consumers.
console.log("> TypeScript consumers");
writeFileSync(
  join(project, "consumer.ts"),
  `import { jwt, jwk, LatticegateError, type VerifiedJwt } from "latticegate";
const key = await jwk.generate("ML-DSA-44");
const token: string = await jwt.sign({ iss: "i", aud: "a" }, key);
try {
  const v: VerifiedJwt<{ iss?: string; role?: string }> = await jwt.verify(token, await jwk.toPublic(key), { algorithms: ["ML-DSA-44"], issuer: "i", audience: "a" });
  console.log(v.claims.role);
} catch (error) {
  if (error instanceof LatticegateError && error.code === "ERR_JWT_EXPIRED") console.log("expired");
}
`,
);
const tsc = join(packageDir, "node_modules/.bin/tsc");
for (const [module, moduleResolution] of [
  ["NodeNext", "NodeNext"],
  ["ESNext", "Bundler"],
]) {
  const out = run(
    tsc,
    [
      "--noEmit",
      "--strict",
      "--target",
      "ES2022",
      "--lib",
      "ES2022,DOM",
      "--module",
      module,
      "--moduleResolution",
      moduleResolution,
      "--types",
      "",
      "consumer.ts",
    ],
    { cwd: project },
  );
  check(
    out.status === 0,
    `type-checks with moduleResolution ${moduleResolution}${out.status === 0 ? "" : `: ${out.stdout}`}`,
  );
}

// 5. Server bundles that inline the package (review finding WASM-3).
console.log("> server bundle (Vite SSR, ssr.noExternal: true)");
const vite = join(packageDir, "node_modules/.bin/vite");
mkdirSync(join(project, "srv"));
writeFileSync(
  join(project, "srv/server.js"),
  `import { jwk, jwt } from "latticegate";
const key = await jwk.generate("ML-DSA-44");
const token = await jwt.sign({ iss: "i", aud: "a", sub: "u" }, key);
const { claims } = await jwt.verify(token, await jwk.toPublic(key), { algorithms: ["ML-DSA-44"], issuer: "i", audience: "a" });
console.log(JSON.stringify({ sub: claims.sub }));
`,
);
writeFileSync(
  join(project, "srv/server-init.js"),
  `import { readFile } from "node:fs/promises";
import { init, mlkem } from "latticegate";
await init(await readFile(process.env.LATTICEGATE_WASM));
const k = await mlkem.generateKeyPair();
const e = await mlkem.encapsulate(k.algorithm, k.publicKey);
console.log(JSON.stringify({ kem: (await mlkem.decapsulate(k.algorithm, k.privateKey, e.ciphertext)).length }));
`,
);
for (const entry of ["server", "server-init"]) {
  writeFileSync(
    join(project, `vite.${entry}.config.mjs`),
    `export default { logLevel: "warn", build: { ssr: "srv/${entry}.js", outDir: "ssrdist", emptyOutDir: false }, ssr: { noExternal: true, target: "node" } };\n`,
  );
  const built = run(vite, ["build", "--config", `vite.${entry}.config.mjs`], { cwd: project });
  check(built.status === 0, `vite build --ssr srv/${entry}.js${built.status === 0 ? "" : `: ${built.stderr}`}`);
}
const bundled = readFileSync(join(project, "ssrdist/server.js"), "utf8");
check(
  !readdirSync(join(project, "ssrdist")).some((f) => f.endsWith(".wasm")) && bundled.includes("setDefaultLoader"),
  "the bundle inlines latticegate and copies no .wasm file (the case that broke)",
);
const lastJson = (out) => {
  try {
    return JSON.parse(out.stdout.trim().split("\n").at(-1));
  } catch {
    return null;
  }
};
const inProject = run("node", ["ssrdist/server.js"], { cwd: project });
check(
  lastJson(inProject)?.sub === "u",
  `the bundle runs where latticegate is installed (found through latticegate/latticegate.wasm)${inProject.status === 0 ? "" : `: ${inProject.stderr}`}`,
);
const deploy = join(work, "deploy");
mkdirSync(deploy);
cpSync(join(project, "ssrdist"), deploy, { recursive: true });
writeFileSync(join(deploy, "package.json"), JSON.stringify({ type: "module" }));
const alone = run("node", ["server.js"], { cwd: deploy });
check(
  alone.status !== 0 &&
    alone.stderr.includes("ERR_WASM_LOAD") &&
    alone.stderr.includes("ssr.noExternal") &&
    alone.stderr.includes("init("),
  "without the package installed it fails with ERR_WASM_LOAD naming the fixes",
);
const withInit = run("node", ["server-init.js"], {
  cwd: deploy,
  env: { ...process.env, LATTICEGATE_WASM: join(installed, "dist/wasm/latticegate_bg.wasm") },
});
check(lastJson(withInit)?.kem === 32, "and works after init(await readFile(path))");
// A different installed release is never paired with this bundle's glue.
const other = join(work, "other");
mkdirSync(join(other, "node_modules"), { recursive: true });
cpSync(installed, join(other, "node_modules/latticegate"), { recursive: true });
const otherManifest = join(other, "node_modules/latticegate/package.json");
writeFileSync(otherManifest, readFileSync(otherManifest, "utf8").replace(/"version": "[^"]+"/, '"version": "9.9.9"'));
cpSync(join(project, "ssrdist"), other, { recursive: true });
writeFileSync(join(other, "package.json"), JSON.stringify({ type: "module" }));
const mismatched = run("node", ["server.js"], { cwd: other });
check(
  mismatched.status !== 0 && mismatched.stderr.includes("ERR_WASM_LOAD"),
  "an installed latticegate of another version is not used",
);

if (!keep) rmSync(work, { recursive: true, force: true });
else console.log(`kept ${work}`);
for (const note of notes) console.log(`note: ${note}`);
if (failures.length > 0) {
  console.log(`\n${failures.length} check(s) failed`);
  process.exit(1);
}
console.log("\nall export checks passed");
