// npm create latticegate: adds post-quantum access tokens to an app, or makes a minimal app in an
// empty folder. What it writes is templates.json (scripts/build-templates.mjs), made from the
// examples that the latticegate repository tests, changed only as src/transform.js says.
//
// Rules it keeps (docs/decisions/0009-starter-create-latticegate.md):
// - It never overwrites a file and never edits one it did not create, except two additions it shows
//   first: the line `.latticegate/` at the end of .gitignore, and, in package.json, the
//   dependencies it needs and a `test` script, each only when absent. --dry-run shows everything
//   and changes nothing; a second run changes nothing and says so.
// - The signing key goes to .latticegate/issuer.env (mode 0600 on Unix, ignored by git), made by
//   `jwk.generate()` of the latticegate the project installed; the code reads it from the
//   environment variable ISSUER_PRIVATE_JWK. The starter has no cryptography of its own.
// - The only program it starts is the project's package manager, to install. It sends nothing
//   anywhere itself.
// - Plain text: no colour, no emoji, no spinner.
//
// No dependencies: Node.js 20 or later and nothing else.

import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { basename, dirname, join, relative, resolve } from "node:path";
import { createInterface } from "node:readline";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";
import { adapt, audienceFrom, parseOrigin } from "./transform.js";

const KEY_DIR = ".latticegate";
const KEY_FILE = ".latticegate/issuer.env";
const KEY_VARIABLE = "ISSUER_PRIVATE_JWK";
const IGNORE_LINE = ".latticegate/";
const IGNORE_LINES = new Set([".latticegate", ".latticegate/", "/.latticegate", "/.latticegate/"]);
const SUGGESTED = "tanstack-start";
/** What a folder may hold and still count as empty for a new app. */
const STARTS_EMPTY =
  /^(\.git|\.gitignore|\.gitattributes|\.github|\.editorconfig|\.vscode|\.idea|\.DS_Store|README.*|LICEN[CS]E.*|COPYING.*)$/i;

const HELP = `Usage: npm create latticegate [-- [directory] [options]]
       (or pnpm create latticegate, yarn create latticegate, bun create latticegate)

Adds post-quantum (ML-DSA) access tokens to the app in the directory (default: the current one):
a signing key kept out of git, an issuer with its JWK Set route, requireAuth on one route, and a
test of that route with latticegate/testing. In an empty folder it makes a minimal app. It never
overwrites a file.

Options:
  --framework <name>   the framework, when package.json does not say: FRAMEWORKS
  --dry-run            print what it would write and run, and change nothing
  --no-install         do not run the package manager; print the command instead
  --url <origin>       where the app runs (default http://localhost and the framework's dev port);
                       the issuer and the JWK Set URL are made from it
  --latticegate <spec> install latticegate from this version, tarball or directory instead of
                       the release that matches this starter (to try a build of your own)
  -h, --help           this text
  -v, --version        the version

Experimental and unaudited: latticegate's ML-DSA has not been independently audited and is not
FIPS 140-3 validated. https://latticegate.dev/docs/start`;

/** An error the user can act on: what happened, and what to do. */
class Stop extends Error {}

const readJson = (path) => JSON.parse(readFileSync(path, "utf8"));
const templates = readJson(new URL("../templates.json", import.meta.url));
const self = readJson(new URL("../package.json", import.meta.url));

/** The package manager of the project: its lockfile (here or above), else the one that ran us. */
export function packageManager(dir, env) {
  const lockfiles = [
    ["bun.lock", "bun"],
    ["bun.lockb", "bun"],
    ["pnpm-lock.yaml", "pnpm"],
    ["yarn.lock", "yarn"],
    ["package-lock.json", "npm"],
    ["npm-shrinkwrap.json", "npm"],
  ];
  for (let current = dir; ; current = dirname(current)) {
    for (const [file, name] of lockfiles) if (existsSync(join(current, file))) return { name, from: file };
    if (existsSync(join(current, ".git")) || dirname(current) === current) break;
  }
  const agent = /^(npm|pnpm|yarn|bun)\//.exec(env.npm_config_user_agent ?? "")?.[1];
  return agent ? { name: agent, from: "npm_config_user_agent" } : { name: "npm", from: "default" };
}

// `bun test` would run Bun's own test runner, not the test script.
export const commands = {
  npm: {
    install: ["npm", "install"],
    run: (s) => `npm run ${s}`,
    test: "npm test",
    quiet: "npm run -s",
    exec: "npx",
    create: "npm create latticegate",
  },
  pnpm: {
    install: ["pnpm", "install"],
    run: (s) => `pnpm ${s}`,
    test: "pnpm test",
    quiet: "pnpm -s",
    exec: "pnpm exec",
    create: "pnpm create latticegate",
  },
  yarn: {
    install: ["yarn", "install"],
    run: (s) => `yarn ${s}`,
    test: "yarn test",
    quiet: "yarn -s",
    exec: "yarn",
    create: "yarn create latticegate",
  },
  bun: {
    install: ["bun", "install"],
    run: (s) => `bun run ${s}`,
    test: "bun run test",
    quiet: "bun run --silent",
    exec: "bunx",
    create: "bun create latticegate",
  },
};

/**
 * The README of a new app: apps/_common/README.md with its placeholders filled. Its shell block is
 * what test/e2e.mjs runs: the commands, then each curl command followed by a comment that says
 * what it prints: the protocol and status code (the reason phrase varies by server), and after
 * " ... " the last line, the body.
 */
export function readmeText({ name, framework, cmd, url }) {
  const steps = [
    [cmd.install.join(" "), ""],
    [cmd.create, "makes the development signing key in .latticegate/, if it is not there"],
    [cmd.test, "the route's test, with tokens from latticegate/testing"],
    [cmd.run("dev"), `serves ${url}; then, in another terminal:`],
  ];
  const width = Math.max(...steps.map(([command]) => command.length)) + 2;
  const commands = [
    ...steps.map(([command, comment]) => (comment ? `${command.padEnd(width)}# ${comment}` : command)),
    `curl -i ${url}/api/orders`,
    '# HTTP/1.1 401 ... {"error":"unauthorized","message":"Authentication required."}',
    `curl -i -H "Authorization: Bearer $(${cmd.quiet} token)" ${url}/api/orders`,
    '# HTTP/1.1 200 ... {"user":"user-123"}',
  ].join("\n");
  return templates.readme.text
    .replaceAll("{{name}}", name)
    .replaceAll("{{framework}}", framework.name)
    .replaceAll("{{commands}}", commands)
    .replaceAll("{{quickStart}}", framework.quickStart);
}

/** latticegate as installed in the project, or null. */
function installedLatticegate(dir) {
  try {
    return createRequire(join(dir, "package.json")).resolve("latticegate");
  } catch {
    return null;
  }
}

const listOf = (items) =>
  items.length <= 1 ? (items[0] ?? "") : `${items.slice(0, -1).join(", ")} and ${items.at(-1)}`;
const choices = () =>
  templates.frameworks.map((framework) => `  ${framework.id.padEnd(16)}${framework.name}`).join("\n");

/** Asks for a number on the terminal; resolves to a framework, or null at the end of input. */
async function ask(io, question, options, defaultIndex) {
  const lines = [question, ...options.map((framework, index) => `  ${index + 1}. ${framework.name}`)];
  io.stdout.write(`${lines.join("\n")}\n`);
  const reader = createInterface({ input: io.stdin, output: io.stdout, terminal: false });
  const iterator = reader[Symbol.asyncIterator]();
  try {
    for (;;) {
      io.stdout.write(defaultIndex === undefined ? "Number: " : `Number [${defaultIndex + 1}]: `);
      const { value, done } = await iterator.next();
      if (done) return null;
      const answer = value.trim();
      if (answer === "" && defaultIndex !== undefined) return options[defaultIndex];
      const index = Number(answer) - 1;
      if (Number.isInteger(index) && options[index]) return options[index];
      io.stdout.write(`Type a number from 1 to ${options.length}.\n`);
    }
  } finally {
    reader.close();
  }
}

/** The framework to set up: --framework, package.json, or the person at the terminal. */
async function chooseFramework(io, flag, pkg) {
  const byId = (id) => templates.frameworks.find((framework) => framework.id === id);
  const all = templates.frameworks;
  const deps = pkg ? { ...pkg.dependencies, ...pkg.devDependencies } : {};
  if (flag !== undefined) {
    const chosen = byId(flag);
    if (!chosen) throw new Stop(`there is no framework "${flag}". Use one of:\n${choices()}`);
    if (pkg && deps[chosen.dependency] === undefined) {
      throw new Stop(
        `package.json does not list ${chosen.dependency}, so this project does not use ${chosen.name}. Install ${chosen.dependency} first, or run this in an empty folder to make a new ${chosen.name} app.`,
      );
    }
    return chosen;
  }
  const candidates = pkg ? all.filter((framework) => deps[framework.dependency] !== undefined) : [];
  if (candidates.length === 1) return candidates[0];
  if (pkg && candidates.length === 0) {
    // The starter adds to the project's framework; it does not add a framework to a project.
    throw new Stop(
      `package.json lists none of the frameworks latticegate has middleware for: ${listOf(all.map((f) => f.dependency))}. Install yours first (for example npm install hono), then run this again; or run it in an empty folder to make a new app.`,
    );
  }
  const several = candidates.length > 1;
  const options = several
    ? candidates
    : [byId(SUGGESTED), ...all.filter((framework) => framework.id !== SUGGESTED)].filter(Boolean);
  if (!io.stdin.isTTY) {
    const reason = several
      ? `package.json lists ${listOf(candidates.map((f) => f.dependency))}, so the framework is not clear`
      : "this folder has no package.json, so a new app would be made, and its framework is not known";
    const names = options.map((f) => `  ${f.id.padEnd(16)}${f.name}`).join("\n");
    throw new Stop(
      `${reason}, and there is no terminal to ask on. Run again with --framework <name>, one of:\n${names}`,
    );
  }
  const question = several
    ? `package.json lists ${listOf(candidates.map((f) => f.dependency))}. Which one serves the API?`
    : "Which framework for the new app? (TanStack Start is the suggestion for a new web app)";
  const chosen = await ask(io, question, options, several ? undefined : 0);
  if (!chosen) throw new Stop(`no framework was chosen. Run again with --framework <name>, one of:\n${choices()}`);
  return chosen;
}

/** package.json additions: the dependencies and the test script the files need, each only when absent. */
function packageChanges(pkg, latticegate) {
  const has = (name) => pkg.dependencies?.[name] !== undefined || pkg.devDependencies?.[name] !== undefined;
  const changes = [];
  if (!has("latticegate")) changes.push({ field: "dependencies", name: "latticegate", value: latticegate });
  if (!has("vitest")) changes.push({ field: "devDependencies", name: "vitest", value: templates.versions.vitest });
  if (pkg.scripts?.test === undefined) changes.push({ field: "scripts", name: "test", value: "vitest run" });
  return changes;
}

/** package.json with the additions, in its own indentation, keys of each added-to section sorted as npm does. */
function withChanges(text, pkg, changes) {
  const indent = /^(\s+)"/m.exec(text)?.[1] ?? "  ";
  const next = structuredClone(pkg);
  for (const { field, name, value } of changes) {
    next[field] = { ...next[field], [name]: value };
    if (field !== "scripts")
      next[field] = Object.fromEntries(Object.entries(next[field]).sort(([a], [b]) => (a < b ? -1 : 1)));
  }
  return `${JSON.stringify(next, null, indent)}\n`;
}

/** The new app's package.json. */
function newPackageJson(name, app, latticegate) {
  const dependencies = Object.fromEntries(
    Object.entries({ ...app.dependencies, latticegate }).sort(([a], [b]) => (a < b ? -1 : 1)),
  );
  const pkg = { name, version: "0.0.0", private: true, type: "module", scripts: app.scripts, dependencies };
  pkg.devDependencies = app.devDependencies;
  return `${JSON.stringify(pkg, null, 2)}\n`;
}

/** The .gitignore change: { action: "keep" | "append" | "create", text }. */
function gitignoreChange(dir, lines) {
  const path = join(dir, ".gitignore");
  if (!existsSync(path)) return { action: "create", text: `${lines.join("\n")}\n` };
  const current = readFileSync(path, "utf8");
  const present = current.split(/\r?\n/).some((line) => IGNORE_LINES.has(line.trim()));
  if (present) return { action: "keep", text: current };
  const separator = current === "" || current.endsWith("\n") ? "" : "\n";
  return { action: "append", text: `${current}${separator}${IGNORE_LINE}\n` };
}

/** Writes a new file; never replaces one (the `wx` flag fails if it exists). */
function writeNew(path, text, mode) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, text, { flag: "wx", mode });
}

const pad = (text, width) => (text.length >= width ? `${text}  ` : text.padEnd(width));

export async function main(io) {
  const say = (text = "") => io.stdout.write(`${text}\n`);
  try {
    return await run(io, say);
  } catch (error) {
    if (error instanceof Stop) {
      io.stderr.write(`create-latticegate: ${error.message}\n`);
      return 1;
    }
    throw error;
  }
}

async function run(io, say) {
  let parsed;
  try {
    parsed = parseArgs({
      args: io.argv,
      allowPositionals: true,
      options: {
        framework: { type: "string" },
        "dry-run": { type: "boolean" },
        "no-install": { type: "boolean" },
        url: { type: "string" },
        latticegate: { type: "string" },
        help: { type: "boolean", short: "h" },
        version: { type: "boolean", short: "v" },
      },
    });
  } catch (error) {
    throw new Stop(`${error.message}. See --help.`);
  }
  const { values, positionals } = parsed;
  if (values.help) {
    say(HELP.replace("FRAMEWORKS", templates.frameworks.map((framework) => framework.id).join(", ")));
    return 0;
  }
  if (values.version) {
    say(self.version);
    return 0;
  }
  if (positionals.length > 1) throw new Stop(`one directory at most, not ${positionals.length}. See --help.`);

  const dryRun = Boolean(values["dry-run"]);
  const dir = resolve(io.cwd, positionals[0] ?? ".");
  const shown = (path) => relative(io.cwd, join(dir, path)) || ".";
  if (existsSync(dir) && !statSync(dir).isDirectory()) throw new Stop(`${dir} is a file, not a directory.`);
  const pkgPath = join(dir, "package.json");
  const existing = existsSync(pkgPath);
  let pkgText = null;
  let pkg = null;
  if (existing) {
    pkgText = readFileSync(pkgPath, "utf8");
    try {
      pkg = JSON.parse(pkgText);
    } catch (error) {
      throw new Stop(`${pkgPath} is not valid JSON (${error.message}): fix it, then run this again.`);
    }
  } else if (existsSync(dir)) {
    // A new app goes into an empty folder, or one with only what a new repository starts with.
    const others = readdirSync(dir).filter((name) => !STARTS_EMPTY.test(name));
    if (others.length > 0) {
      throw new Stop(
        `${dir} has files but no package.json (${listOf(others.slice(0, 3))}${others.length > 3 ? ", ..." : ""}). To add latticegate to a project, run this where its package.json is; to make a new app, run it in an empty folder or name a new one: npm create latticegate my-app`,
      );
    }
  }

  const framework = await chooseFramework(io, values.framework, pkg);
  if (!existing && !framework.app) {
    throw new Stop(
      `there is no minimal ${framework.name} app to start from yet. Create the app with ${framework.name}'s own tool first, then run this again in its folder: ${framework.quickStart}`,
    );
  }
  const app = existing ? null : framework.app;
  const origin = parseOrigin(values.url ?? `http://localhost:${framework.defaultPort}`);
  if (origin.error) throw new Stop(origin.error);
  const url = origin.url;
  const folderName = basename(dir);
  const audience = audienceFrom(pkg?.name, folderName);
  const latticegate = values.latticegate ?? `^${self.version}`;
  const pm = packageManager(dir, io.env);
  const cmd = commands[pm.name];

  // What would be written, in order; each new unless a file is already there.
  const files = [];
  const add = (path, text, what) => files.push({ path, text, what, exists: existsSync(join(dir, path)) });
  const derived = framework.dir;
  const from = (source) => source.replace(/^packages\/latticegate\//, "");
  add(
    `${derived}/issuer.ts`,
    adapt(templates.issuer.text, { source: templates.issuer.source, url, audience }),
    `the issuer and its JWK Set route (${from(templates.issuer.source)})`,
  );
  add(
    `${derived}/orders.ts`,
    adapt(framework.protect.text, { source: framework.protect.source, url, audience }),
    `requireAuth on GET /api/orders (${from(framework.protect.source)})`,
  );
  add(
    `${derived}/orders.test.ts`,
    adapt(framework.test.text, { source: framework.test.source, url, audience }),
    `its test, with latticegate/testing (${from(framework.test.source)})`,
  );
  if (app) {
    const token = `${derived}/token.ts`;
    add(token, app.files[token], "prints a token to try the route with");
    const names = (deps) => listOf(Object.keys(deps).sort());
    add(
      "package.json",
      newPackageJson(audienceFrom(folderName), app, latticegate),
      `${names({ ...app.dependencies, latticegate })}; ${names(app.devDependencies)}`,
    );
    for (const [path, text] of Object.entries(app.files)) {
      if (path !== token) add(path, text, app.describe[path] ?? "");
    }
    add(
      "README.md",
      readmeText({ name: audienceFrom(folderName), framework, cmd, url }),
      "how to run it, and what the two requests print",
    );
  }
  const ignore = gitignoreChange(dir, app ? app.gitignore : [IGNORE_LINE]);
  const pkgChanges = pkg ? packageChanges(pkg, latticegate) : [];
  const keyExists = existsSync(join(dir, KEY_FILE));
  const installed = installedLatticegate(dir);
  const needsInstall = !existing || pkgChanges.length > 0 || installed === null;
  const toWrite = files.filter((file) => !file.exists);
  const leftAlone = files.filter((file) => file.exists);

  const headline = existing
    ? `create-latticegate ${self.version}: ${framework.name}, in ${dir}`
    : `create-latticegate ${self.version}: a new ${framework.name} app in ${dir}`;
  say(headline);
  say();

  if (toWrite.length === 0 && ignore.action === "keep" && pkgChanges.length === 0 && keyExists && !needsInstall) {
    say("Nothing to do: every file is already there, and none was changed.");
    say();
    nextSteps(say, { framework, app, existing, pkg, cmd, derived, url, shown });
    return 0;
  }

  const width = Math.max(24, ...files.map((file) => shown(file.path).length + 2), shown(".gitignore").length + 2);
  if (toWrite.length > 0 || ignore.action === "create") {
    say(dryRun ? "Would write:" : "Writing:");
    for (const file of toWrite) say(`  ${pad(shown(file.path), width)}${file.what}`.trimEnd());
  }
  if (ignore.action === "create")
    say(`  ${pad(shown(".gitignore"), width)}${listOf(app ? app.gitignore : [IGNORE_LINE])}`);
  if (ignore.action === "append") {
    say(`${dryRun ? "Would add" : "Adding"} to ${shown(".gitignore")}: the line ${IGNORE_LINE}`);
  }
  if (pkgChanges.length > 0) {
    const listed = pkgChanges.map(({ field, name, value }) =>
      field === "scripts" ? `"${name}": "${value}" (scripts)` : `${name} ${value} (${field})`,
    );
    say(`${dryRun ? "Would add" : "Adding"} to ${shown("package.json")}: ${listOf(listed)}`);
  }
  if (leftAlone.length > 0) {
    say(`Already there, left as it is: ${listOf(leftAlone.map((file) => shown(file.path)))}`);
  }

  const installLine = cmd.install.join(" ");
  if (dryRun) {
    if (needsInstall)
      say(`Would run: ${values["no-install"] ? `nothing (--no-install); you would run ${installLine}` : installLine}`);
    const where = `${shown(KEY_FILE)} (mode 0600, ignored by git)`;
    if (!keyExists && installed !== null) say(`Would make the signing key: ${where}`);
    else if (!keyExists && !values["no-install"]) say(`Would make the signing key: ${where}, after the install`);
    else if (!keyExists) say(`Would make no signing key yet: that takes latticegate, installed by ${installLine}`);
    say();
    say(`Issuer ${url}, audience ${audience}.`);
    say("Dry run: nothing was written.");
    return 0;
  }

  // Write: new files first, then the two additions.
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
  for (const file of toWrite) {
    try {
      writeNew(join(dir, file.path), file.text);
    } catch (error) {
      if (error.code === "EEXIST") {
        say(`  ${shown(file.path)} appeared meanwhile; left as it is.`);
        continue;
      }
      throw new Stop(
        `could not write ${shown(file.path)}: ${error.message}. Check the folder's permissions, then run this again.`,
      );
    }
  }
  if (ignore.action === "create") writeNew(join(dir, ".gitignore"), ignore.text);
  if (ignore.action === "append") writeFileSync(join(dir, ".gitignore"), ignore.text);
  if (pkgChanges.length > 0) writeFileSync(pkgPath, withChanges(pkgText, pkg, pkgChanges));

  // Install.
  let latticegatePath = installed;
  if (needsInstall) {
    if (values["no-install"]) {
      say();
      say(`Not installed (--no-install). Run: ${installLine}`);
    } else {
      say();
      say(`Running: ${installLine}`);
      const result = spawnSync(cmd.install[0], cmd.install.slice(1), {
        cwd: dir,
        stdio: "inherit",
        shell: process.platform === "win32",
      });
      if (result.status !== 0) {
        const why = result.error ? result.error.message : `it exited with status ${result.status}`;
        throw new Stop(
          `${installLine} failed (${why}). The files are written; fix what it printed, then run ${installLine} and this starter again: it makes the key and changes nothing else.`,
        );
      }
      latticegatePath = installedLatticegate(dir);
    }
  }

  // The key, from the project's own latticegate.
  say();
  if (keyExists) {
    say(`The signing key is already there: ${shown(KEY_FILE)}; left as it is.`);
  } else if (latticegatePath === null) {
    say(
      `No signing key yet: latticegate is not installed here. After ${installLine}, run this starter again: it makes the key (${shown(KEY_FILE)}) and changes nothing else.`,
    );
  } else {
    const { jwk } = await import(pathToFileURL(latticegatePath).href);
    const key = await jwk.generate();
    const json = JSON.stringify(key);
    // An unquoted .env value ends at a "#"; a JWK never contains one.
    if (json.includes("#") || json.includes("\n")) {
      throw new Stop(
        "the generated key holds a character that a .env file cannot: nothing was written for it. This is a bug; please report it at https://github.com/BetaBots-LLC/latticegate/issues",
      );
    }
    const text = [
      "# The development signing key of this app's issuer (create-latticegate). Never commit it:",
      "# .gitignore leaves .latticegate/ out. In production, keep ISSUER_PRIVATE_JWK in your secret",
      "# manager instead, and never log it.",
      `${KEY_VARIABLE}=${json}`,
      "",
    ].join("\n");
    mkdirSync(join(dir, KEY_DIR), { recursive: true, mode: 0o700 });
    writeNew(join(dir, KEY_FILE), text, 0o600);
    if (process.platform !== "win32") chmodSync(join(dir, KEY_FILE), 0o600);
    say(`Made the signing key: ${shown(KEY_FILE)} (${key.alg}, key ID ${key.kid}; mode 0600, ignored by git).`);
  }
  say(
    `It is for development. In production, put ${KEY_VARIABLE} in your secret manager: never in the repository or a log.`,
  );
  say();
  nextSteps(say, { framework, app, existing, pkg, pkgChanges, cmd, derived, url, shown });
  return 0;
}

/** The three next steps, and the quick start. */
function nextSteps(say, { framework, app, pkg, pkgChanges = [], cmd, derived, url, shown }) {
  // The project's own test script runs the new test only if it runs Vitest.
  const added = pkgChanges.find((change) => change.field === "scripts")?.value;
  const runsVitest = app || /\bvitest\b/.test(added ?? pkg?.scripts?.test ?? "");
  say("Next:");
  say(`  1. ${runsVitest ? cmd.test : `${cmd.exec} vitest run ${shown(derived)}`}`);
  say("     runs the route's test: real ML-DSA tokens from latticegate/testing, no key and no network.");
  if (app) {
    say(`  2. ${cmd.run("dev")}, then, in another terminal, the route without a token (401) and with one (200):`);
    say(`     curl -i ${url}/api/orders`);
    say(`     curl -i -H "Authorization: Bearer $(${cmd.quiet} token)" ${url}/api/orders`);
  } else {
    say(`  2. Wire it into your app: serve jwksRoute() of ${shown(`${derived}/issuer.ts`)} at`);
    say(`     GET /.well-known/jwks.json, and use the requireAuth of ${shown(`${derived}/orders.ts`)} on your`);
    say(`     routes. Start the app with ${KEY_VARIABLE} set: node --env-file=${KEY_FILE} ..., or your .env.`);
  }
  say(`  3. Before production: ${url} becomes your app's URL in ${shown(derived)},`);
  say(`     and the key moves into your secret manager. The ${framework.name} quick start has the rest:`);
  say(`     ${framework.quickStart}`);
}
