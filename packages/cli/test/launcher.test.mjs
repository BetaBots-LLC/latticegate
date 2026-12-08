// Tests of bin/latticegate.js, the launcher of the npm package
// latticegate-cli. Run with `node --test test/launcher.test.mjs` (Node.js 20
// or later); CI runs them on Linux, macOS and Windows.
//
// Each test installs the launcher into a node_modules tree of its own, next
// to a stand-in for the platform package whose "binary" is a copy of the
// running Node.js. The launcher runs it with a small script as the first
// argument, so the stand-in reports exactly the arguments, input,
// environment and exit it was given. The real binaries are tested by the
// release workflow, which installs the assembled packages in containers.

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { copyFileSync, linkSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

const packageDir = join(dirname(fileURLToPath(import.meta.url)), "..");
const manifest = JSON.parse(readFileSync(join(packageDir, "package.json"), "utf8"));
const here = `latticegate-cli-${process.platform}-${process.arch}`;
const binaryName = process.platform === "win32" ? "latticegate.exe" : "latticegate";
const unix = process.platform !== "win32";

const STAND_IN = `
const mode = process.env.STAND_IN_MODE ?? "";
if (mode === "stdin") {
  const chunks = [];
  process.stdin.on("data", (c) => chunks.push(c));
  process.stdin.on("end", () => process.stdout.write("got: " + Buffer.concat(chunks).toString("utf8")));
} else if (mode.startsWith("signal:")) {
  process.kill(process.pid, mode.slice(7));
} else if (mode === "wait") {
  process.on("SIGTERM", () => { process.stdout.write("stand-in received SIGTERM\\n"); process.exit(42); });
  process.stdout.write("ready\\n");
  // Never left behind if the signal does not arrive.
  setTimeout(() => process.exit(9), 10000);
} else {
  process.stdout.write(JSON.stringify(process.argv.slice(2)) + "\\n");
  process.exit(Number(mode || 0));
}
`;

let work;
let node;
let standIn;
let count = 0;

before(() => {
  work = mkdtempSync(join(tmpdir(), "latticegate-cli-launcher-"));
  // One copy of Node.js, hard-linked into each tree (a copy if linking fails).
  node = join(work, binaryName);
  copyFileSync(process.execPath, node);
  standIn = join(work, "stand-in.cjs");
  writeFileSync(standIn, STAND_IN);
});

after(() => rmSync(work, { recursive: true, force: true, maxRetries: 5 }));

/** A node_modules tree with the launcher and, unless left out, a platform package. */
function install({ platformVersion = manifest.version, platformPackage = true, binary = true, packages } = {}) {
  const root = join(work, `tree-${++count}`);
  const launcherDir = join(root, "node_modules", "latticegate-cli");
  mkdirSync(join(launcherDir, "bin"), { recursive: true });
  copyFileSync(join(packageDir, "bin", "latticegate.js"), join(launcherDir, "bin", "latticegate.js"));
  const own = { ...manifest };
  if (packages) own.optionalDependencies = Object.fromEntries(packages.map((p) => [p, manifest.version]));
  writeFileSync(join(launcherDir, "package.json"), JSON.stringify(own));
  if (platformPackage) {
    const dir = join(root, "node_modules", here);
    mkdirSync(join(dir, "bin"), { recursive: true });
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: here, version: platformVersion }));
    if (binary) {
      try {
        linkSync(node, join(dir, "bin", binaryName));
      } catch {
        copyFileSync(node, join(dir, "bin", binaryName));
      }
    }
  }
  return join(launcherDir, "bin", "latticegate.js");
}

/** Runs the launcher with the stand-in script and these arguments. */
function run(launcher, args = [], { mode, input } = {}) {
  return spawnSync(process.execPath, [launcher, standIn, ...args], {
    encoding: "utf8",
    input,
    env: { ...process.env, STAND_IN_MODE: mode ?? "" },
  });
}

test("the package lists one platform package per target, at its own version, and runs nothing at install time", () => {
  assert.deepEqual(Object.keys(manifest.optionalDependencies).sort(), [
    "latticegate-cli-darwin-arm64",
    "latticegate-cli-darwin-x64",
    "latticegate-cli-linux-arm64",
    "latticegate-cli-linux-x64",
    "latticegate-cli-win32-x64",
  ]);
  for (const version of Object.values(manifest.optionalDependencies)) assert.equal(version, manifest.version);
  assert.deepEqual(manifest.bin, { latticegate: "bin/latticegate.js" });
  assert.equal(manifest.dependencies, undefined);
  for (const hook of ["preinstall", "install", "postinstall", "prepare"])
    assert.equal(manifest.scripts?.[hook], undefined);
  assert.match(readFileSync(join(packageDir, "bin", "latticegate.js"), "utf8"), /^#!\/usr\/bin\/env node\n/);
});

test("runs the binary of this platform with exactly the arguments it was given", () => {
  const args = [
    "doctor",
    "with space",
    "",
    "ünïcödé",
    'say "hi"',
    "trailing\\",
    "--json",
    "-",
    "--",
    "%PATH%",
    "$HOME",
  ];
  const result = run(install(), args);
  assert.equal(result.stderr, "");
  assert.equal(result.status, 0);
  assert.deepEqual(JSON.parse(result.stdout), args);
});

test("passes the binary's exit status through", () => {
  const launcher = install();
  for (const status of [0, 1, 2, 3, 4, 5, 42]) {
    assert.equal(run(launcher, [], { mode: String(status) }).status, status, `exit status ${status}`);
  }
});

test("standard input and output reach the binary", () => {
  const result = run(install(), [], { mode: "stdin", input: "a token\n" });
  assert.equal(result.status, 0);
  assert.equal(result.stdout, "got: a token\n");
});

test("a binary ended by a signal ends the launcher with the same signal", { skip: !unix && "no POSIX signals" }, () => {
  const launcher = install();
  for (const signal of ["SIGTERM", "SIGKILL"]) {
    const result = run(launcher, [], { mode: `signal:${signal}` });
    assert.equal(result.signal, signal);
    assert.equal(result.status, null);
  }
});

test("a signal sent to the launcher reaches the binary", { skip: !unix && "no POSIX signals" }, async () => {
  const launcher = spawn(process.execPath, [install(), standIn], {
    env: { ...process.env, STAND_IN_MODE: "wait" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stdout = "";
  await new Promise((resolve, reject) => {
    launcher.stdout.on("data", (chunk) => {
      stdout += chunk;
      if (stdout.includes("ready\n")) resolve();
    });
    launcher.on("exit", () => reject(new Error(`launcher exited early: ${stdout}`)));
  });
  launcher.kill("SIGTERM");
  // A launcher that swallows the signal would wait for the stand-in's own
  // time limit (status 9); one that does not wait would end by the signal.
  const [status, signal] = await new Promise((resolve) => launcher.on("close", (...result) => resolve(result)));
  assert.deepEqual([status, signal], [42, null]);
  assert.match(stdout, /stand-in received SIGTERM/);
});

test("a platform package of another version is refused, with what to do next", () => {
  const result = run(install({ platformVersion: "0.0.1-other" }), ["info"]);
  assert.equal(result.status, 5);
  assert.equal(result.stdout, "");
  assert.match(result.stderr, new RegExp(`latticegate-cli ${manifest.version} found ${here} 0\\.0\\.1-other`));
  assert.match(result.stderr, new RegExp(`hint: .*npm install latticegate-cli@${manifest.version}`));
});

test("a missing platform package (optional dependencies left out) says what to do next", () => {
  const result = run(install({ platformPackage: false }), ["info"]);
  assert.equal(result.status, 5);
  assert.match(
    result.stderr,
    new RegExp(`error: the package ${here}, which holds the binary for this platform, is not installed`),
  );
  assert.match(result.stderr, /--omit=optional/);
  assert.match(result.stderr, /cargo install latticegate-cli --locked/);
  assert.match(result.stderr, /https:\/\/github\.com\/BetaBots-LLC\/latticegate\/releases/);
});

test("a platform without a binary is named, with what to do next", () => {
  const others = Object.keys(manifest.optionalDependencies).filter((p) => p !== here);
  const result = run(install({ platformPackage: false, packages: others }), ["info"]);
  assert.equal(result.status, 5);
  assert.match(result.stderr, new RegExp(`no prebuilt binary for ${process.platform} on ${process.arch}`));
  assert.match(result.stderr, /hint: build the tool from source with `cargo install latticegate-cli --locked`/);
  assert.match(result.stderr, /https:\/\/github\.com\/BetaBots-LLC\/latticegate\/releases/);
});

test("a platform package without its binary says what to do next", () => {
  const result = run(install({ binary: false }), ["info"]);
  assert.equal(result.status, 5);
  assert.match(result.stderr, /error: could not start .*latticegate/);
  assert.match(result.stderr, /hint: reinstall with `npm install latticegate-cli@/);
});

test("with --json, a launcher error is one JSON object on standard output", () => {
  const result = run(install({ platformPackage: false }), ["doctor", "--json"]);
  assert.equal(result.status, 5);
  assert.equal(result.stderr, "");
  const output = JSON.parse(result.stdout);
  assert.deepEqual(Object.keys(output), ["schema", "command", "ok", "exit_code", "error"]);
  assert.equal(output.schema, 1);
  assert.equal(output.ok, false);
  assert.equal(output.exit_code, 5);
  assert.equal(output.error.code, "binary-not-installed");
  assert.match(output.error.hint, /cargo install latticegate-cli --locked/);
  // After `--`, `--json` is an operand, not the option.
  assert.match(run(install({ platformPackage: false }), ["--", "--json"]).stderr, /^error: /);
});
