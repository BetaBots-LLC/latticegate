#!/usr/bin/env node
// Writes examples/<framework>/ in the repository: for every npm framework with a minimal app,
// exactly what `npm create latticegate -- --framework <framework> --no-install` writes into an empty
// folder named after it (an issuer with its JWK Set route, requireAuth on GET /api/orders, the test
// of that route, the server, package.json and a README), so that people can read an example on
// GitHub, copy it, or open it in a browser-based editor. Not the signing key and nothing else that
// git ignores: the starter makes the key on the next run, after the install (the README says so).
// TanStack Start has none: examples/tanstack-start-auth is its example, the full sign-in flow.
//
// The folders are generated, never edited by hand; `--check` (in CI) fails when one differs from
// what the starter writes. test/e2e.mjs checks the same with the packed starter, then gives a copy
// of each folder the node_modules of the app it just made with the repository's packed latticegate,
// makes its key as the README says, and runs its test.
//
// They name latticegate `^<the starter's version>`, the workspace version, which
// scripts/check-release-version.py checks: at a release, run this script again (docs/releasing.md).
//
// Usage: node scripts/build-examples.mjs           write the folders
//        node scripts/build-examples.mjs --check   exit 1 if a folder differs from the starter's output

import { execFileSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { PassThrough } from "node:stream";
import { fileURLToPath } from "node:url";

const packageDir = join(dirname(fileURLToPath(import.meta.url)), "..");
export const root = join(packageDir, "../..");
const templates = JSON.parse(readFileSync(join(packageDir, "templates.json"), "utf8"));

/** The examples under examples/ that this script does not make. */
const OWN = new Set(["tanstack-start-auth", "axum"]);
/** Frameworks whose example is another folder. */
const ELSEWHERE = new Set(["tanstack-start"]);

/** The frameworks that have a generated example: those with a minimal app, but TanStack Start. */
export const exampleIds = templates.frameworks
  .filter((framework) => framework.app && !ELSEWHERE.has(framework.id))
  .map((framework) => framework.id);

/** The starter's arguments for an example: a new app of that framework, nothing installed. */
export const exampleArgs = (id) => ["--framework", id, "--no-install"];

/** Every file under a directory, as { relative path: text }, sorted. */
export function tree(directory) {
  const files = {};
  const walk = (dir) => {
    for (const name of readdirSync(dir).sort()) {
      const path = join(dir, name);
      if (statSync(path).isDirectory()) walk(path);
      else files[relative(directory, path).split("\\").join("/")] = readFileSync(path, "utf8");
    }
  };
  if (existsSync(directory)) walk(directory);
  return files;
}

/** The files of examples/<id> that git does not ignore (tracked or not), as { path: text }. */
export function checkedIn(id) {
  const folder = `examples/${id}`;
  const listed = execFileSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", folder], {
    cwd: root,
    encoding: "utf8",
  });
  const files = {};
  for (const path of listed.split("\0").filter(Boolean).sort()) {
    // A file deleted from the working tree but still in the index is not there.
    if (existsSync(join(root, path))) files[path.slice(folder.length + 1)] = readFileSync(join(root, path), "utf8");
  }
  return files;
}

/** What differs between a checked-in example and the starter's output, as sentences. */
export function differences(id, current, expected) {
  if (Object.keys(current).length === 0) return [`examples/${id} is missing`];
  const problems = [];
  for (const path of Object.keys(expected)) {
    if (!(path in current)) problems.push(`examples/${id}/${path} is missing`);
    else if (current[path] !== expected[path])
      problems.push(`examples/${id}/${path} differs from what the starter writes`);
  }
  for (const path of Object.keys(current)) {
    if (!(path in expected)) problems.push(`examples/${id}/${path} is not something the starter writes`);
  }
  return problems;
}

/** What this checkout's starter (src/main.js) writes for an example, in an empty temporary folder. */
async function starterOutput(id, work) {
  const { main } = await import("../src/main.js");
  const dir = join(work, id);
  mkdirSync(dir);
  let output = "";
  const sink = { write: (text) => (output += text) };
  // npm, as for most people: no lockfile above the temporary folder, and no npm_config_user_agent.
  const env = { ...process.env };
  delete env.npm_config_user_agent;
  const status = await main({
    argv: exampleArgs(id),
    cwd: dir,
    env,
    stdin: new PassThrough(),
    stdout: sink,
    stderr: sink,
  });
  if (status !== 0) throw new Error(`the starter exited with ${status} for ${id}:\n${output}`);
  return tree(dir);
}

async function run() {
  const check = process.argv.includes("--check");
  const work = mkdtempSync(join(tmpdir(), "latticegate-examples-"));
  const problems = [];
  try {
    for (const name of existsSync(join(root, "examples")) ? readdirSync(join(root, "examples")) : []) {
      if (statSync(join(root, "examples", name)).isDirectory() && !OWN.has(name) && !exampleIds.includes(name)) {
        problems.push(
          `examples/${name} is no framework's example: the starter has no minimal app "${name}" (remove the folder, or add the app under packages/create-latticegate/apps/)`,
        );
      }
    }
    for (const id of exampleIds) {
      const expected = await starterOutput(id, work);
      const current = checkedIn(id);
      const found = differences(id, current, expected);
      if (check) {
        problems.push(...found);
        continue;
      }
      if (found.length === 0) continue;
      for (const path of Object.keys(current)) {
        if (!(path in expected)) rmSync(join(root, "examples", id, path));
      }
      for (const [path, text] of Object.entries(expected)) {
        mkdirSync(dirname(join(root, "examples", id, path)), { recursive: true });
        writeFileSync(join(root, "examples", id, path), text);
      }
      console.log(`wrote examples/${id}`);
    }
  } finally {
    rmSync(work, { recursive: true, force: true, maxRetries: 5 });
  }
  if (problems.length > 0) {
    for (const problem of problems) console.error(`build-examples: ${problem}`);
    if (check) {
      console.error(
        "build-examples: run `node packages/create-latticegate/scripts/build-examples.mjs` (after build-templates.mjs) and commit the result; the folders are generated, never edited by hand.",
      );
    }
    process.exit(1);
  }
  console.log(
    check
      ? `examples are up to date (${exampleIds.length}: ${exampleIds.join(", ")})`
      : `examples written (${exampleIds.length})`,
  );
}

// Run as a script, not when test/e2e.mjs imports it.
if (process.argv[1] && realpathSync(resolve(process.argv[1])) === realpathSync(fileURLToPath(import.meta.url))) {
  await run();
}
