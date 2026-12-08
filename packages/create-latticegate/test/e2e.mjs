#!/usr/bin/env node
// End to end: for each framework of templates.json, `npm create latticegate` (the packed starter,
// through `npm exec`, as `npm create` runs it) makes an app in an empty temporary folder with the
// packed latticegate of this repository, and this script checks the result by running it:
//
//   1. the starter exits 0 and makes the signing key: mode 0600, ignored by git (`git check-ignore`);
//   2. the app's own test passes (`npm test`: the generated test, with latticegate/testing);
//   3. the app type-checks (`npm run typecheck`);
//   4. the app's dev server, started with the key, serves the JWK Set, answers GET /api/orders
//      without a token with 401, and with a token from the app's issuer (`npm run -s token`) with
//      200 and the token's subject;
//   5. running the starter a second time changes nothing (every file outside node_modules and .git,
//      byte for byte and mode) and says so;
//   6. the app's README.md: its commands are the ones run above (the install, the starter again,
//      the test, the dev server), and its two curl commands, run as written while the dev server
//      runs, print what the comment under each says;
//   7. examples/<framework> of the repository, where there is one (scripts/build-examples.mjs):
//      it is exactly what the packed starter writes into an empty folder with --no-install, and,
//      copied out and given this app's node_modules (the packed latticegate), the README's starter
//      line makes its key and its own test passes.
//
// And once, in an existing Hono project: the framework is detected from package.json, a file that
// is already there is left as it is, .gitignore and package.json get only their additions, and the
// test passes. What runs without installing anything (--dry-run, the refusals, the prompt) is in
// test/starter.test.mjs.
//
// Needs the built package (pnpm --filter latticegate build), npm, git and the network (npm installs
// each app's framework from the registry).
//
// Usage: node test/e2e.mjs [--frameworks hono,express] [--jobs 4] [--keep]

import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { checkedIn, differences, exampleArgs, exampleIds, tree } from "../scripts/build-examples.mjs";

const packageDir = join(dirname(fileURLToPath(import.meta.url)), "..");
const latticegateDir = join(packageDir, "../latticegate");
const templates = JSON.parse(readFileSync(join(packageDir, "templates.json"), "utf8"));
const { values } = parseArgs({
  options: { frameworks: { type: "string" }, jobs: { type: "string" }, keep: { type: "boolean" } },
});
const selected = values.frameworks
  ? values.frameworks.split(",").map((id) => {
      const framework = templates.frameworks.find((f) => f.id === id);
      if (!framework) throw new Error(`no framework "${id}" in templates.json`);
      return framework;
    })
  : templates.frameworks.filter((framework) => framework.app);
const jobs = Number(values.jobs ?? 4);
const unix = process.platform !== "win32";
const started = Date.now();
const seconds = (since) => `${((Date.now() - since) / 1000).toFixed(1)} s`;

if (!existsSync(join(latticegateDir, "dist/index.js"))) {
  console.error("e2e: packages/latticegate/dist is missing: run `pnpm --filter latticegate build` first");
  process.exit(2);
}

const work = mkdtempSync(join(process.env.LATTICEGATE_TMP ?? tmpdir(), "create-latticegate-e2e-"));
// npm's own settings for every command here: no audit, no funding notes, no update check.
const npmEnv = {
  ...process.env,
  npm_config_audit: "false",
  npm_config_fund: "false",
  npm_config_update_notifier: "false",
  NO_COLOR: "1",
};
delete npmEnv.npm_config_user_agent;

function run(command, args, options = {}) {
  return new Promise((resolve) => {
    const child = spawn(command, args, { env: npmEnv, shell: !unix, ...options });
    let output = "";
    let stdout = "";
    child.stdout?.on("data", (chunk) => {
      output += chunk;
      stdout += chunk;
    });
    child.stderr?.on("data", (chunk) => {
      output += chunk;
    });
    if (options.input !== undefined) child.stdin.end(options.input);
    child.on("close", (status) => resolve({ status, output, stdout }));
  });
}

console.log(`> pack latticegate and create-latticegate into ${work}`);
execFileSync("pnpm", ["pack", "--pack-destination", work], { cwd: latticegateDir, stdio: "ignore" });
execFileSync("npm", ["pack", "--pack-destination", work], { cwd: packageDir, stdio: "ignore", env: npmEnv });
const tarball = (prefix) =>
  join(
    work,
    readdirSync(work).find((name) => name.startsWith(prefix) && name.endsWith(".tgz")),
  );
const latticegateTarball = tarball("latticegate-");
const starterTarball = tarball("create-latticegate-");

/** `npm create latticegate -- <args>`, with the packed starter instead of the registry's. */
const create = (cwd, args) =>
  run("npm", ["exec", "--yes", `--package=${starterTarball}`, "--", "create-latticegate", ...args], {
    cwd,
    stdio: ["ignore", "pipe", "pipe"],
  });

/** Every file outside node_modules and .git: path, SHA-256 and mode. */
function snapshot(dir) {
  const files = {};
  const walk = (current) => {
    for (const name of readdirSync(current)) {
      if (name === "node_modules" || name === ".git") continue;
      const path = join(current, name);
      const stat = statSync(path);
      if (stat.isDirectory()) walk(path);
      else {
        const hash = createHash("sha256").update(readFileSync(path)).digest("hex");
        files[relative(dir, path)] = `${hash} ${(stat.mode & 0o777).toString(8)}`;
      }
    }
  };
  walk(dir);
  return files;
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const answers = async (port) => {
  try {
    await fetch(`http://localhost:${port}/`, { signal: AbortSignal.timeout(2000) });
    return true;
  } catch {
    return false;
  }
};

/**
 * The dev server of an app, in a process group of its own so that all of it can be stopped, and
 * checked to be stopped: a server left behind would answer the next run on its port. Astro runs
 * its dev server detached, in the background, when it sees a coding agent in the environment;
 * ASTRO_DEV_BACKGROUND, which it sets on that detached server itself, keeps it in the foreground.
 */
async function withServer(dir, port, body) {
  if (await answers(port)) throw new Error(`something already answers on port ${port}: stop it, then run again`);
  const child = spawn("npm", ["run", "dev"], {
    cwd: dir,
    env: { ...npmEnv, PORT: String(port), ASTRO_DEV_BACKGROUND: "1" },
    detached: unix,
    shell: !unix,
    stdio: ["ignore", "pipe", "pipe"],
  });
  let log = "";
  child.stdout.on("data", (chunk) => {
    log += chunk;
  });
  child.stderr.on("data", (chunk) => {
    log += chunk;
  });
  const exited = new Promise((resolve) => child.on("close", resolve));
  let result;
  try {
    const deadline = Date.now() + 120_000;
    for (;;) {
      if (child.exitCode !== null) throw new Error(`the dev server exited with ${child.exitCode}:\n${log}`);
      try {
        const response = await fetch(`http://localhost:${port}/.well-known/jwks.json`);
        if (response.status === 200) break;
      } catch {
        // not listening yet
      }
      if (Date.now() > deadline) throw new Error(`the dev server did not answer within 120 s:\n${log}`);
      await sleep(250);
    }
    result = await body();
  } catch (error) {
    error.message += `\n--- dev server output ---\n${log}`;
    throw error;
  } finally {
    try {
      if (unix) process.kill(-child.pid, "SIGTERM");
      else execFileSync("taskkill", ["/pid", String(child.pid), "/T", "/F"], { stdio: "ignore" });
    } catch {
      // already gone
    }
    await Promise.race([exited, sleep(10_000)]);
  }
  for (let tries = 0; await answers(port); tries += 1) {
    if (tries === 40) throw new Error(`the dev server on port ${port} still answers after it was stopped`);
    await sleep(250);
  }
  return result;
}

function check(condition, message) {
  if (!condition) throw new Error(message);
}

/**
 * The shell block of an app's README: its commands (without their comments), and each curl command
 * with what the comment under it says it prints: the protocol and status code, and after " ... " the
 * last line.
 */
function readmeScript(text) {
  const block = /```sh\n([\s\S]*?)\n```/.exec(text)?.[1];
  check(block !== undefined, `the README has no sh block:\n${text}`);
  const commands = [];
  const requests = [];
  const lines = block.split("\n");
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (line.startsWith("curl ")) {
      const said = lines[i + 1] ?? "";
      check(said.startsWith("# "), `the README says nothing under ${line}`);
      const [status, last] = said.slice(2).split(" ... ");
      requests.push({ command: line, status, last });
      i += 1;
    } else {
      commands.push(line.replace(/\s+#.*$/, ""));
    }
  }
  return { commands, requests };
}

/** Runs a README's curl command as written, in the app's folder; checks what it prints. */
async function request(dir, { command, status, last }) {
  const result = await run("sh", ["-c", command], { cwd: dir });
  check(result.status === 0, `${command} exited with ${result.status}:\n${result.output}`);
  // Standard output only: what a terminal shows (curl writes its progress meter to standard error
  // when its output is not a terminal).
  const lines = result.stdout.split(/\r?\n/).filter((line) => line !== "");
  const statusLine = lines[0]?.split(" ").slice(0, 2).join(" ");
  check(statusLine === status, `${command} printed ${lines[0]}, not ${status} as the README says:\n${result.output}`);
  if (last !== undefined) {
    check(lines.at(-1) === last, `${command} printed ${lines.at(-1)} last, not ${last} as the README says`);
  }
}

/** Writes { path: text } into a new folder. */
function writeTree(dir, files) {
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), text);
  }
}

async function scenario(framework, index) {
  const dir = join(work, framework.id);
  mkdirSync(dir);
  const port = 4100 + index;
  const url = `http://localhost:${port}`;
  const args = ["--framework", framework.id, "--url", url, "--latticegate", `file:${latticegateTarball}`];
  const steps = [];
  const step = async (name, body) => {
    const since = Date.now();
    await body();
    steps.push(`${name} ${seconds(since)}`);
  };

  await step("create", async () => {
    const first = await create(dir, args);
    check(first.status === 0, `the starter exited with ${first.status}:\n${first.output}`);
    check(first.output.includes("Made the signing key"), `the starter made no key:\n${first.output}`);
    check(first.output.includes(framework.quickStart), "the starter did not print the quick start's link");
  });

  const keyFile = join(dir, ".latticegate/issuer.env");
  if (unix) check((statSync(keyFile).mode & 0o777) === 0o600, "the key file is not mode 0600");
  const line = readFileSync(keyFile, "utf8")
    .split("\n")
    .find((l) => l.startsWith("ISSUER_PRIVATE_JWK="));
  const key = JSON.parse(line?.slice("ISSUER_PRIVATE_JWK=".length) ?? "null");
  check(key?.kty === "AKP" && typeof key.priv === "string", "the key file holds no private ML-DSA JWK");
  execFileSync("git", ["init", "-q"], { cwd: dir });
  check(
    (await run("git", ["check-ignore", "-q", ".latticegate/issuer.env"], { cwd: dir })).status === 0,
    "git does not ignore .latticegate/issuer.env",
  );
  const status = execFileSync("git", ["status", "--porcelain", "--untracked-files=all"], {
    cwd: dir,
    encoding: "utf8",
  });
  check(!status.includes(".latticegate"), `git would commit the key:\n${status}`);

  // The README's commands are those this scenario runs: the install (the starter ran it), the
  // starter again (it finds the key there, and changes nothing), the test and the dev server.
  const readme = readmeScript(readFileSync(join(dir, "README.md"), "utf8"));
  check(
    JSON.stringify(readme.commands) ===
      JSON.stringify(["npm install", "npm create latticegate", "npm test", "npm run dev"]),
    `the README's commands are not the ones this test runs: ${readme.commands.join("; ")}`,
  );
  check(
    readme.requests.length === 2 && readme.requests.every((r) => r.command.includes(`${url}/api/orders`)),
    "the README does not show the two requests",
  );

  await step("test", async () => {
    const test = await run("npm", ["test"], { cwd: dir });
    check(test.status === 0, `npm test failed:\n${test.output}`);
  });

  if (exampleIds.includes(framework.id)) {
    await step("example", async () => {
      // examples/<id> is what the packed starter writes into an empty folder.
      const fresh = join(work, "fresh", framework.id);
      mkdirSync(fresh, { recursive: true });
      const made = await create(fresh, exampleArgs(framework.id));
      check(made.status === 0, `the starter exited with ${made.status} for the example:\n${made.output}`);
      const current = checkedIn(framework.id);
      const found = differences(framework.id, current, tree(fresh));
      check(
        found.length === 0,
        `${found.join("\n")}\nRun node packages/create-latticegate/scripts/build-examples.mjs and commit the result.`,
      );
      // Copied out, with this app's node_modules (the packed latticegate and the same dependencies):
      // the README's starter line makes the key, and the folder's own test passes.
      const copy = join(work, "example", framework.id);
      writeTree(copy, current);
      symlinkSync(join(dir, "node_modules"), join(copy, "node_modules"), "dir");
      const before = snapshot(copy);
      const key = await create(copy, []);
      check(key.status === 0 && key.output.includes("Made the signing key"), `npm create latticegate:\n${key.output}`);
      const after = snapshot(copy);
      check(after[".latticegate/issuer.env"] !== undefined, "the README's starter line made no key file");
      delete after[".latticegate/issuer.env"];
      check(JSON.stringify(before) === JSON.stringify(after), "the README's starter line changed the example");
      const test = await run("npm", ["test"], { cwd: copy });
      check(test.status === 0, `npm test failed in examples/${framework.id}:\n${test.output}`);
    });
  }

  await step("server", async () => {
    await withServer(dir, port, async () => {
      if (unix) for (const said of readme.requests) await request(dir, said);
      const jwks = await fetch(`${url}/.well-known/jwks.json`);
      const set = await jwks.json();
      check(set.keys?.[0]?.kid === key.kid, "the JWK Set does not hold the app's key");
      check(!JSON.stringify(set).includes('"priv"'), "the JWK Set holds a private key");
      const refused = await fetch(`${url}/api/orders`);
      check(refused.status === 401, `GET /api/orders without a token answered ${refused.status}, not 401`);
      check(refused.headers.get("www-authenticate") === "Bearer", "the 401 has no WWW-Authenticate: Bearer");
      const token = await run("npm", ["run", "-s", "token"], { cwd: dir });
      check(token.status === 0, `npm run token failed:\n${token.output}`);
      const ok = await fetch(`${url}/api/orders`, { headers: { authorization: `Bearer ${token.output.trim()}` } });
      const body = await ok.text();
      check(ok.status === 200, `GET /api/orders with a token answered ${ok.status}, not 200: ${body}`);
      check(JSON.parse(body).user === "user-123", `GET /api/orders answered ${body}`);
    });
  });

  // After the server: the dev server writes its own generated files (route trees, types) first.
  await step("typecheck", async () => {
    const typecheck = await run("npm", ["run", "typecheck"], { cwd: dir });
    check(typecheck.status === 0, `npm run typecheck failed:\n${typecheck.output}`);
  });

  await step("again", async () => {
    const before = snapshot(dir);
    const again = await create(dir, args);
    check(again.status === 0, `the second run exited with ${again.status}:\n${again.output}`);
    check(again.output.includes("Nothing to do"), `the second run did not say it had nothing to do:\n${again.output}`);
    // The README's line, without arguments: the project is found from package.json.
    const readmeLine = await create(dir, []);
    check(
      readmeLine.status === 0 && readmeLine.output.includes("Nothing to do"),
      `npm create latticegate, as the README has it:\n${readmeLine.output}`,
    );
    const after = snapshot(dir);
    check(JSON.stringify(before) === JSON.stringify(after), "the second run changed a file");
  });
  return steps;
}

/** An existing Hono project with a file of its own where the starter would write one. */
async function existingProject() {
  const dir = join(work, "existing-hono");
  mkdirSync(join(dir, "src/latticegate"), { recursive: true });
  const hono = templates.frameworks.find((framework) => framework.id === "hono").app.dependencies.hono;
  writeFileSync(
    join(dir, "package.json"),
    `${JSON.stringify({ name: "shop", private: true, type: "module", dependencies: { hono } }, null, 2)}\n`,
  );
  writeFileSync(join(dir, ".gitignore"), "node_modules/");
  const mine = "// my own orders module\nexport const mine = true;\n";
  writeFileSync(join(dir, "src/latticegate/orders.ts"), mine);
  const first = await create(dir, ["--latticegate", `file:${latticegateTarball}`]);
  check(first.status === 0, `the starter exited with ${first.status}:\n${first.output}`);
  check(first.output.includes("Hono, in "), `the starter did not detect Hono:\n${first.output}`);
  check(readFileSync(join(dir, "src/latticegate/orders.ts"), "utf8") === mine, "an existing file was overwritten");
  check(
    readFileSync(join(dir, ".gitignore"), "utf8") === "node_modules/\n.latticegate/\n",
    ".gitignore got more than its line",
  );
  const pkg = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
  check(pkg.dependencies.latticegate === `file:${latticegateTarball}`, "latticegate was not added to dependencies");
  check(pkg.devDependencies?.vitest === templates.versions.vitest, "vitest was not added to devDependencies");
  check(pkg.scripts?.test === "vitest run", "the test script was not added");
  check(pkg.dependencies.hono === hono && pkg.name === "shop", "package.json lost what it had");
  const test = await run("npm", ["test"], { cwd: dir });
  check(test.status === 0, `npm test failed:\n${test.output}`);
  const before = snapshot(dir);
  const again = await create(dir, ["--latticegate", `file:${latticegateTarball}`]);
  check(again.status === 0 && again.output.includes("Nothing to do"), `the second run:\n${again.output}`);
  check(JSON.stringify(before) === JSON.stringify(snapshot(dir)), "the second run changed a file");
}

const results = [];
let failed = 0;
const queue = selected.map((framework, index) => ({ framework, index }));
const worker = async () => {
  for (let next = queue.shift(); next; next = queue.shift()) {
    const since = Date.now();
    try {
      const steps = await scenario(next.framework, next.index);
      results.push(`  ok   ${next.framework.id.padEnd(15)} ${seconds(since).padStart(7)}  (${steps.join(", ")})`);
    } catch (error) {
      failed += 1;
      results.push(`  FAIL ${next.framework.id.padEnd(15)} ${seconds(since).padStart(7)}\n${error.message}`);
    }
    console.log(results.at(-1));
  }
};
console.log(`> ${selected.length} frameworks, ${jobs} at a time`);
const existing = (async () => {
  const since = Date.now();
  try {
    await existingProject();
    console.log(`  ok   existing Hono project ${seconds(since)}`);
  } catch (error) {
    failed += 1;
    console.log(`  FAIL existing Hono project\n${error.message}`);
  }
})();
await Promise.all([...Array.from({ length: Math.min(jobs, selected.length) }, worker), existing]);

if (values.keep) console.log(`kept ${work}`);
else rmSync(work, { recursive: true, force: true, maxRetries: 5 });
console.log(
  failed === 0
    ? `e2e: ${selected.length} frameworks (${selected.filter((f) => exampleIds.includes(f.id)).length} with an example) and an existing project passed in ${seconds(started)}`
    : `e2e: ${failed} failed (${seconds(started)})`,
);
process.exit(failed === 0 ? 0 : 1);
