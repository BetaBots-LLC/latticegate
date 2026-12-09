#!/usr/bin/env node
// Builds the npm package from the Rust sources. Every step is here, in order:
//
//   1. cargo build --release --target wasm32-unknown-unknown   (bindings/wasm)
//   2. wasm-bindgen --target web                                (the CLI version must
//      equal the wasm-bindgen crate version in bindings/wasm/Cargo.lock; it is
//      installed under target/tools if missing)
//   3. wasm-opt -Oz --strip-debug --strip-producers             (binaryen, pinned in
//      package.json)
//   4. the self-test vectors (scripts/build-selftest-vectors.mjs: vectors/ -> dist/)
//   5. tsc                                                      (src/ -> dist/)
//   6. copy the licence files; print sizes
//
// Usage: node scripts/build.mjs [--ts-only] [--no-wasm-opt]
// Requirements: Rust with the wasm32-unknown-unknown target (rustup target add
// wasm32-unknown-unknown), Node.js 20.19+, pnpm install done.

import { execFileSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

const packageDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const repoRoot = resolve(packageDir, "../..");
const crateDir = join(repoRoot, "bindings/wasm");
const targetDir = join(repoRoot, "target/wasm");
const toolsDir = join(repoRoot, "target/tools");
const distDir = join(packageDir, "dist");
const wasmOut = join(distDir, "wasm");
const bin = (name) => join(packageDir, "node_modules/.bin", name);

const args = new Set(process.argv.slice(2));

function step(title, command, commandArgs, options = {}) {
  console.log(`\n> ${title}\n  ${command} ${commandArgs.join(" ")}`);
  execFileSync(command, commandArgs, { stdio: "inherit", ...options });
}

function wasmBindgenVersion() {
  const lock = readFileSync(join(crateDir, "Cargo.lock"), "utf8");
  const match = lock.match(/name = "wasm-bindgen"\nversion = "([^"]+)"/);
  if (!match) throw new Error("wasm-bindgen not found in bindings/wasm/Cargo.lock");
  return match[1];
}

function ensureWasmBindgenCli(version) {
  const cli = join(toolsDir, "bin/wasm-bindgen");
  let installed = null;
  if (existsSync(cli)) {
    installed = execFileSync(cli, ["--version"], { encoding: "utf8" }).trim().split(" ")[1];
  }
  if (installed !== version) {
    step(
      `install wasm-bindgen-cli ${version} under target/tools`,
      "cargo",
      ["install", "--root", toolsDir, "wasm-bindgen-cli", "--version", `=${version}`, "--locked"],
      { env: { ...process.env, CARGO_TARGET_DIR: join(repoRoot, "target/wasm-tools-build") } },
    );
  }
  return cli;
}

if (!args.has("--ts-only")) {
  rmSync(distDir, { recursive: true, force: true });
  mkdirSync(wasmOut, { recursive: true });

  step(
    "compile the Rust bindings to WebAssembly",
    "cargo",
    [
      "build",
      "--release",
      "--locked",
      "--target",
      "wasm32-unknown-unknown",
      "--manifest-path",
      join(crateDir, "Cargo.toml"),
    ],
    { env: { ...process.env, CARGO_TARGET_DIR: targetDir } },
  );

  const version = wasmBindgenVersion();
  const cli = ensureWasmBindgenCli(version);
  step(`generate the JavaScript glue (wasm-bindgen ${version})`, cli, [
    "--target",
    "web",
    "--out-dir",
    wasmOut,
    "--out-name",
    "latticegate",
    join(targetDir, "wasm32-unknown-unknown/release/latticegate_wasm.wasm"),
  ]);

  if (!args.has("--no-wasm-opt")) {
    const wasmFile = join(wasmOut, "latticegate_bg.wasm");
    step("optimise the module (binaryen wasm-opt)", bin("wasm-opt"), [
      wasmFile,
      "-Oz",
      "--strip-debug",
      "--strip-producers",
      "-o",
      wasmFile,
    ]);
  }
} else {
  rmSync(join(distDir, "index.js"), { force: true });
}

step("embed the self-test vectors", process.execPath, [
  join(packageDir, "scripts/build-selftest-vectors.mjs"),
  distDir,
]);

step("compile TypeScript", bin("tsc"), ["-p", join(packageDir, "tsconfig.json")]);

for (const licence of ["LICENSE-MIT", "LICENSE-APACHE"]) {
  copyFileSync(join(repoRoot, licence), join(packageDir, licence));
}

const report = (file) => {
  const data = readFileSync(file);
  return `${String(statSync(file).size).padStart(9)} B   gzip ${String(gzipSync(data, { level: 9 }).length).padStart(8)} B   ${file.slice(packageDir.length + 1)}`;
};
console.log("\nSizes:");
for (const file of [
  "dist/wasm/latticegate_bg.wasm",
  "dist/wasm/latticegate.js",
  "dist/index.js",
  "dist/browser.js",
  "dist/node.js",
  "dist/workerd.js",
  "dist/primitives.js",
  "dist/selftest-vectors.js",
]) {
  console.log(`  ${report(join(packageDir, file))}`);
}
