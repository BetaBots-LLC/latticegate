// Tests of create-latticegate that install nothing and need no network: what --dry-run prints and
// that it writes nothing, the refusals and what they list, the numbered prompt, the additions to
// .gitignore and package.json, that a file already there is never replaced, the package manager it
// picks, and (with the built package of this repository linked in as the project's latticegate) the
// key: its file, its mode and that a second run changes nothing. test/e2e.mjs installs real apps
// and runs them. Run with `node --test test/*.test.mjs` (Node.js 20 or later).

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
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
import { PassThrough, Writable } from "node:stream";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";
import { commands, main, packageManager, readmeText } from "../src/main.js";

const packageDir = join(dirname(fileURLToPath(import.meta.url)), "..");
const bin = join(packageDir, "bin/create-latticegate.js");
const built = join(packageDir, "../latticegate");
const templates = JSON.parse(readFileSync(join(packageDir, "templates.json"), "utf8"));
const version = JSON.parse(readFileSync(join(packageDir, "package.json"), "utf8")).version;
const work = mkdtempSync(join(tmpdir(), "create-latticegate-test-"));
after(() => rmSync(work, { recursive: true, force: true, maxRetries: 5 }));

let count = 0;
/** A new folder, with the files given ({ path: text }). */
function folder(files = {}) {
  const dir = join(work, `p${++count}`);
  mkdirSync(dir);
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), text);
  }
  return dir;
}

/** Every file of a folder outside node_modules: { path: text }. */
function contents(dir) {
  const files = {};
  const walk = (current) => {
    for (const name of readdirSync(current)) {
      if (name === "node_modules") continue;
      const path = join(current, name);
      if (statSync(path).isDirectory()) walk(path);
      else files[relative(dir, path)] = readFileSync(path, "utf8");
    }
  };
  walk(dir);
  return files;
}

/** The starter as a program, with standard input that is not a terminal. */
function starter(cwd, args, env = {}) {
  const result = spawnSync(process.execPath, [bin, ...args], {
    cwd,
    encoding: "utf8",
    input: "",
    env: { ...process.env, npm_config_user_agent: "", NO_COLOR: "", ...env },
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

/** The starter in this process, with a terminal that answers `answers`. */
async function interactive(cwd, args, answers) {
  const stdin = new PassThrough();
  stdin.isTTY = true;
  stdin.end(answers);
  let stdout = "";
  let stderr = "";
  const sink = (append) =>
    new Writable({
      write(chunk, _encoding, done) {
        append(String(chunk));
        done();
      },
    });
  const status = await main({
    argv: args,
    cwd,
    env: {},
    stdin,
    stdout: sink((text) => {
      stdout += text;
    }),
    stderr: sink((text) => {
      stderr += text;
    }),
  });
  return { status, stdout, stderr };
}

const pkg = (fields) => `${JSON.stringify({ name: "shop", private: true, ...fields }, null, 2)}\n`;

test("--help names every framework and the options; --version prints the package's", () => {
  const help = starter(work, ["--help"]);
  assert.equal(help.status, 0);
  for (const framework of templates.frameworks) assert.match(help.stdout, new RegExp(`\\b${framework.id}\\b`));
  for (const option of ["--framework", "--dry-run", "--no-install", "--url", "--latticegate"]) {
    assert.ok(help.stdout.includes(option), option);
  }
  assert.match(help.stdout, /unaudited/);
  assert.equal(starter(work, ["--version"]).stdout.trim(), version);
});

test("--dry-run in an empty folder prints every file and the install, and writes nothing", () => {
  const dir = folder();
  const out = starter(dir, ["--framework", "hono", "--dry-run"]);
  assert.equal(out.status, 0, out.stderr);
  assert.deepEqual(readdirSync(dir), []);
  for (const path of [
    "src/latticegate/issuer.ts",
    "src/latticegate/orders.ts",
    "src/latticegate/orders.test.ts",
    "src/server.ts",
    "package.json",
    ".gitignore",
  ]) {
    assert.ok(out.stdout.includes(path), path);
  }
  assert.match(out.stdout, /examples\/kit\/hono\.ts/);
  assert.match(out.stdout, /Would run: npm install/);
  assert.match(out.stdout, /\.latticegate\/issuer\.env \(mode 0600, ignored by git\)/);
  assert.match(out.stdout, /Dry run: nothing was written\./);
  assert.ok(!out.stdout.includes("\u001b["), "no colour");
});

test("--dry-run in a directory that does not exist does not create it", () => {
  const out = starter(work, ["my-app", "--framework", "express", "--dry-run"]);
  assert.equal(out.status, 0, out.stderr);
  assert.match(out.stdout, /a new Express app in .*my-app/);
  assert.equal(existsSync(join(work, "my-app")), false);
});

test("--dry-run in an existing project shows the additions and changes nothing", () => {
  const dir = folder({ "package.json": pkg({ dependencies: { express: "^5.0.0" } }), ".gitignore": "dist\n" });
  const before = contents(dir);
  const out = starter(dir, ["--dry-run"]);
  assert.equal(out.status, 0, out.stderr);
  assert.match(out.stdout, /Express, in /);
  assert.match(out.stdout, /Would add to \.gitignore: the line \.latticegate\//);
  assert.match(
    out.stdout,
    new RegExp(`Would add to package.json: latticegate \\^${version.replaceAll(".", "\\.")} \\(dependencies\\)`),
  );
  assert.match(out.stdout, /vitest \^\S+ \(devDependencies\) and "test": "vitest run" \(scripts\)/);
  assert.deepEqual(contents(dir), before);
});

test("a new app goes only into an empty folder, or one with what a new repository starts with", () => {
  const fresh = folder({ "README.md": "# api\n", LICENSE: "MIT\n", ".gitignore": "dist/\n", ".git/HEAD": "" });
  const ok = starter(fresh, ["--framework", "koa", "--dry-run"]);
  assert.equal(ok.status, 0, ok.stderr);
  assert.match(ok.stdout, /Would add to \.gitignore: the line \.latticegate\//);
  const busy = folder({ "main.py": "print('hi')\n", "README.md": "# api\n" });
  const out = starter(busy, ["--framework", "koa", "--dry-run"]);
  assert.equal(out.status, 1);
  assert.match(
    out.stderr,
    /has files but no package\.json \(main\.py\)\. To add latticegate to a project, run this where its package\.json is/,
  );
  assert.deepEqual(readdirSync(busy).sort(), ["README.md", "main.py"]);
});

test("without a terminal, an ambiguous project stops and lists the candidates", () => {
  const dir = folder({ "package.json": pkg({ dependencies: { hono: "^4.0.0", express: "^5.0.0" } }) });
  const out = starter(dir, []);
  assert.equal(out.status, 1);
  assert.match(out.stderr, /package\.json lists hono and express/);
  assert.match(out.stderr, /no terminal to ask on\. Run again with --framework <name>/);
  assert.match(out.stderr, /\n {2}hono {12}Hono\n {2}express {9}Express$/m);
  assert.doesNotMatch(out.stderr, /fastify/);
  assert.deepEqual(readdirSync(dir), ["package.json"]);
});

test("without a terminal, an empty folder stops and lists every framework, the suggestion first", () => {
  const out = starter(folder(), []);
  assert.equal(out.status, 1);
  assert.match(
    out.stderr,
    /no package\.json, so a new app would be made.*--framework <name>, one of:\n {2}tanstack-start /s,
  );
  for (const framework of templates.frameworks) assert.ok(out.stderr.includes(`  ${framework.id} `), framework.id);
});

test("a project without a framework is not given one: the starter says to install it first", async () => {
  const dir = folder({ "package.json": pkg({ dependencies: { lodash: "^4.0.0" } }) });
  for (const out of [starter(dir, []), await interactive(dir, [], "1\n")]) {
    assert.equal(out.status, 1);
    assert.match(out.stderr, /lists none of the frameworks latticegate has middleware for: hono, express, /);
    assert.match(out.stderr, /Install yours first \(for example npm install hono\), then run this again/);
    assert.equal(out.stdout, "", "no prompt");
  }
  assert.deepEqual(readdirSync(dir), ["package.json"]);
});

test("refusals say what to do next", () => {
  const hono = folder({ "package.json": pkg({ dependencies: { hono: "^4.0.0" } }) });
  const cases = [
    [hono, ["--framework", "rails"], /there is no framework "rails"\. Use one of:\n {2}hono/],
    [
      hono,
      ["--framework", "express"],
      /does not list express, so this project does not use Express\. Install express first/,
    ],
    [
      hono,
      ["--url", "http://api.example.com"],
      /plain http is accepted only for localhost.*use https:\/\/api\.example\.com/,
    ],
    [hono, ["--url", "https://api.example.com/v1"], /give only the origin, such as https:\/\/api\.example\.com/],
    [hono, ["--url", "not a url"], /is not a URL/],
    [hono, ["--colour"], /Unknown option '--colour'.*See --help/],
    [hono, ["a", "b"], /one directory at most/],
    [folder({ "package.json": "{ nope" }), [], /is not valid JSON .*fix it, then run this again/],
  ];
  for (const [dir, args, message] of cases) {
    const out = starter(dir, args);
    assert.equal(out.status, 1, args.join(" "));
    assert.match(out.stderr, message);
    assert.match(out.stderr, /^create-latticegate: /);
  }
});

test("the prompt: a number picks, Enter takes the suggestion for a new app, the end of input stops", async () => {
  const empty = folder();
  const suggested = await interactive(empty, ["--dry-run"], "\n");
  assert.equal(suggested.status, 0, suggested.stderr);
  assert.match(suggested.stdout, /Which framework for the new app\? \(TanStack Start is the suggestion/);
  assert.match(suggested.stdout, /\n {2}1\. TanStack Start\n/);
  assert.match(suggested.stdout, /Number \[1\]: /);
  assert.match(suggested.stdout, /a new TanStack Start app/);

  const both = folder({ "package.json": pkg({ dependencies: { hono: "^4.0.0", koa: "^3.0.0" } }) });
  const picked = await interactive(both, ["--dry-run"], "9\nkoa\n2\n");
  assert.equal(picked.status, 0, picked.stderr);
  assert.match(picked.stdout, /package\.json lists hono and koa\. Which one serves the API\?/);
  assert.equal(picked.stdout.match(/Type a number from 1 to 2\./g)?.length, 2);
  assert.match(picked.stdout, /Koa, in /);

  const ended = await interactive(both, ["--dry-run"], "");
  assert.equal(ended.status, 1);
  assert.match(ended.stderr, /no framework was chosen\. Run again with --framework <name>/);
});

test("an existing project: new files only, the two additions, never a file that is there", () => {
  const mine = "// my own orders module\n";
  const dir = folder({
    "package.json": `{\n\t"name": "@acme/Shop",\n\t"scripts": { "build": "tsc" },\n\t"dependencies": { "zod": "^4.0.0", "hono": "^4.0.0" }\n}\n`,
    ".gitignore": "node_modules",
    "src/latticegate/orders.ts": mine,
  });
  const out = starter(dir, ["--no-install", "--url", "https://shop.example.com"]);
  assert.equal(out.status, 0, out.stderr);
  assert.equal(readFileSync(join(dir, "src/latticegate/orders.ts"), "utf8"), mine);
  assert.match(out.stdout, /Already there, left as it is: src\/latticegate\/orders\.ts/);
  assert.equal(readFileSync(join(dir, ".gitignore"), "utf8"), "node_modules\n.latticegate/\n");
  const json = readFileSync(join(dir, "package.json"), "utf8");
  assert.match(json, /^\{\n\t"name"/, "the file keeps its tabs");
  assert.deepEqual(JSON.parse(json), {
    name: "@acme/Shop",
    scripts: { build: "tsc", test: "vitest run" },
    dependencies: { hono: "^4.0.0", latticegate: `^${version}`, zod: "^4.0.0" },
    devDependencies: { vitest: templates.versions.vitest },
  });
  const issuer = readFileSync(join(dir, "src/latticegate/issuer.ts"), "utf8");
  assert.match(issuer, /issuer: "https:\/\/shop\.example\.com"/);
  assert.match(issuer, /audience: "shop"/);
  const test = readFileSync(join(dir, "src/latticegate/orders.test.ts"), "utf8");
  assert.match(test, /createTestIssuer\(\{ audience: "shop" \}\)/);
  assert.match(out.stdout, /Not installed \(--no-install\)\. Run: npm install/);
  assert.match(
    out.stdout,
    /No signing key yet: latticegate is not installed here\. After npm install, run this starter again/,
  );
  assert.equal(existsSync(join(dir, ".latticegate")), false);
  assert.match(out.stdout, /Wire it into your app: serve jwksRoute\(\)/);
  assert.match(out.stdout, /https:\/\/latticegate\.dev\/docs\/start\/hono/);

  // Again: nothing is written, and the install is still asked for.
  const before = contents(dir);
  const again = starter(dir, ["--no-install", "--url", "https://shop.example.com"]);
  assert.equal(again.status, 0, again.stderr);
  assert.deepEqual(contents(dir), before);
  assert.doesNotMatch(again.stdout, /Writing:|Adding/);
});

test("a test script of the project's own is kept, and the next step runs the new test with vitest", () => {
  const dir = folder({
    "package.json": pkg({
      scripts: { test: "jest" },
      dependencies: { fastify: "^5.0.0" },
      devDependencies: { vitest: "^4.0.0" },
    }),
    "pnpm-lock.yaml": "",
  });
  const out = starter(dir, ["--no-install"]);
  assert.equal(out.status, 0, out.stderr);
  const json = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
  assert.equal(json.scripts.test, "jest");
  assert.equal(json.devDependencies.vitest, "^4.0.0");
  assert.match(out.stdout, /Not installed \(--no-install\)\. Run: pnpm install/);
  assert.match(out.stdout, /1\. pnpm exec vitest run src\/latticegate/);
});

test("the package manager: the lockfile, here or above, else the one that ran the starter, else npm", () => {
  const nested = folder({ "yarn.lock": "", "packages/api/package.json": "{}" });
  assert.deepEqual(packageManager(join(nested, "packages/api"), {}), { name: "yarn", from: "yarn.lock" });
  assert.deepEqual(packageManager(folder({ "bun.lock": "" }), {}), { name: "bun", from: "bun.lock" });
  const empty = folder({ ".git/HEAD": "" });
  assert.deepEqual(packageManager(empty, { npm_config_user_agent: "pnpm/10.20.0 npm/? node/v24.0.0" }), {
    name: "pnpm",
    from: "npm_config_user_agent",
  });
  assert.deepEqual(packageManager(empty, { npm_config_user_agent: "bun/1.3.0 npm/? node/v24.0.0" }).name, "bun");
  assert.deepEqual(packageManager(empty, {}), { name: "npm", from: "default" });
});

const builtPackage = existsSync(join(built, "dist/node.js"));
test("the key: made by the project's latticegate, mode 0600, never replaced; a second run changes nothing", {
  skip: builtPackage ? false : "packages/latticegate is not built (pnpm --filter latticegate build)",
}, () => {
  const dir = folder({
    "package.json": pkg({
      type: "module",
      scripts: { test: "vitest run" },
      dependencies: { koa: "^3.0.0", latticegate: "^0.1.0" },
      devDependencies: { vitest: "^5.0.0" },
    }),
    ".gitignore": "node_modules/\n.latticegate/\n",
  });
  mkdirSync(join(dir, "node_modules"));
  symlinkSync(built, join(dir, "node_modules/latticegate"), "dir");
  const out = starter(dir, ["--no-install"]);
  assert.equal(out.status, 0, out.stderr);
  assert.doesNotMatch(out.stdout, /Running:|Not installed/, "nothing to install");
  const file = join(dir, ".latticegate/issuer.env");
  if (process.platform !== "win32") {
    assert.equal(statSync(file).mode & 0o777, 0o600);
    assert.equal(statSync(join(dir, ".latticegate")).mode & 0o777, 0o700);
  }
  const lines = readFileSync(file, "utf8").split("\n");
  assert.ok(lines.slice(0, 3).every((line) => line.startsWith("# ")));
  const key = JSON.parse(lines[3].replace(/^ISSUER_PRIVATE_JWK=/, ""));
  assert.equal(key.kty, "AKP");
  assert.equal(key.alg, "ML-DSA-65");
  assert.match(key.priv, /^[\w-]{43}$/);
  assert.match(
    out.stdout,
    new RegExp(`Made the signing key: \\.latticegate/issuer\\.env \\(ML-DSA-65, key ID ${key.kid};`),
  );
  assert.match(out.stdout, /In production, put ISSUER_PRIVATE_JWK in your secret manager/);
  assert.doesNotMatch(out.stdout, new RegExp(key.priv), "the private key is never printed");

  // The env file is what Node.js reads: the JSON comes back whole.
  const read = spawnSync(process.execPath, [`--env-file=${file}`, "-p", "process.env.ISSUER_PRIVATE_JWK"], {
    encoding: "utf8",
  });
  assert.deepEqual(JSON.parse(read.stdout), key);

  const before = contents(dir);
  const again = starter(dir, ["--no-install"]);
  assert.equal(again.status, 0, again.stderr);
  assert.match(again.stdout, /Nothing to do: every file is already there, and none was changed\./);
  assert.deepEqual(contents(dir), before);
});

test("the README names every framework and the dependency it is found by", () => {
  const readme = readFileSync(join(packageDir, "README.md"), "utf8");
  for (const framework of templates.frameworks) {
    assert.ok(readme.includes(`| ${framework.name}`), framework.name);
    assert.ok(readme.includes(`| \`${framework.dependency}\` |`), framework.dependency);
    assert.ok(readme.includes(`(${framework.quickStart})`), framework.quickStart);
  }
});

test("a new app's README: every placeholder filled, the package manager's commands, the app's URL", () => {
  for (const framework of templates.frameworks.filter((f) => f.app)) {
    for (const [name, cmd] of Object.entries(commands)) {
      const url = `http://localhost:${framework.defaultPort}`;
      const text = readmeText({ name: "shop", framework, cmd, url });
      assert.doesNotMatch(text, /\{\{/, `${framework.id}, ${name}`);
      assert.match(text, /^# shop\n/);
      assert.ok(text.includes(`A ${framework.name} app`), framework.id);
      assert.ok(text.includes(framework.quickStart), framework.id);
      assert.ok(text.includes(`\n${cmd.create}  `), `${framework.id}, ${name}: ${cmd.create}`);
      assert.ok(text.includes(`$(${cmd.quiet} token)" ${url}/api/orders\n`), `${framework.id}, ${name}`);
      assert.match(text, /\nExperimental and unaudited\.\n/);
      assert.doesNotMatch(text, /Not in 0\.|not released yet/);
    }
  }
  // Written into a new app, next to the other files, and never over a README that is there.
  const dir = folder({ "README.md": "# mine\n" });
  const out = starter(dir, ["--framework", "koa", "--no-install"]);
  assert.equal(out.status, 0, out.stderr);
  assert.equal(readFileSync(join(dir, "README.md"), "utf8"), "# mine\n");
  assert.match(out.stdout, /Already there, left as it is: README\.md/);
  const empty = folder();
  assert.equal(starter(empty, ["--framework", "koa", "--no-install"]).status, 0);
  assert.match(readFileSync(join(empty, "README.md"), "utf8"), /curl -i http:\/\/localhost:3000\/api\/orders\n/);
});
