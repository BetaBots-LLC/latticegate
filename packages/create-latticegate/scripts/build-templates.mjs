#!/usr/bin/env node
// Writes templates.json, everything create-latticegate writes into a project, from the repository:
//
//   - which frameworks there are, the dependency that detects each one, and which tested files are
//     its protected route and its test: site/start.manifest.ts, the same entries that make the
//     quick starts at latticegate.dev/docs/start/<framework>; the issuer is the file of the quick
//     starts' "Your own sign-in" step;
//   - the text of those files: their region between `// readme:start` and `// readme:end`,
//     verbatim, exactly what the quick start shows (the starter changes it only as
//     src/transform.js says, at run time, and this script checks that its rules still apply);
//   - for an empty folder, the minimal app of each framework: apps/<id>/ (app.json and files/),
//     with apps/_common/, and the versions of its dependencies: the ones this repository tests
//     with (packages/latticegate and examples/tanstack-start-auth), or apps/versions.json;
//   - the README of a new app, apps/_common/README.md, with placeholders the starter fills.
//
// A file of the manifest that a test does not run, or that has no readme region, fails here, as it
// fails the site's build. The output depends only on these files.
//
// Usage: node scripts/build-templates.mjs           write templates.json
//        node scripts/build-templates.mjs --check   exit 1 if templates.json is out of date
// Node.js 22.18 or later (it imports the TypeScript manifest).

import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, posix, relative } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { missing } from "../src/transform.js";

const here = dirname(fileURLToPath(import.meta.url));
const packageDir = join(here, "..");
const root = join(packageDir, "../..");
const OUTPUT = join(packageDir, "templates.json");
const MANIFEST = "site/start.manifest.ts";
const SITE = "https://latticegate.dev";

const problems = [];
const fail = (message) => problems.push(message);
const read = (path) => readFileSync(join(root, path), "utf8").replace(/\r\n/g, "\n");

const { frameworks, providers } = await import(pathToFileURL(join(root, MANIFEST)).href);
const { testedBy, shownText } = await import(pathToFileURL(join(root, "site/plugins/tested-sources.ts")).href);

/** A tested file's readme region, checked against the transformation's rules. */
function example(path, kind) {
  try {
    testedBy(root, path);
  } catch (error) {
    fail(error.message);
    return { source: path, text: "" };
  }
  const text = shownText(root, path);
  for (const problem of missing(kind, text)) {
    fail(`${path}: ${problem}; change the example back, or the rule in packages/create-latticegate/src/transform.js`);
  }
  return { source: path, text };
}

// Versions: what the repository tests with, as ^ ranges.
const tested = {};
for (const manifest of ["packages/latticegate/package.json", "examples/tanstack-start-auth/package.json"]) {
  const json = JSON.parse(read(manifest));
  for (const [name, version] of Object.entries({ ...json.dependencies, ...json.devDependencies })) {
    if (/^\d+\.\d+\.\d+$/.test(version)) tested[name] ??= `^${version}`;
  }
}
const pinned = JSON.parse(read("packages/create-latticegate/apps/versions.json"));
delete pinned.comment;
const range = (name, where) => {
  const found = pinned[name] ?? tested[name];
  if (found === undefined) {
    fail(
      `${where} needs ${name}, which no package of the repository depends on: give its version range in packages/create-latticegate/apps/versions.json`,
    );
  }
  return found;
};
const COMMON_DEV = ["vitest", "typescript", "@types/node", "tsx"];

/** Every file under a directory, as { relative path: text }, sorted. */
function tree(directory) {
  const files = {};
  const walk = (dir) => {
    for (const name of readdirSync(dir).sort()) {
      const path = join(dir, name);
      if (statSync(path).isDirectory()) walk(path);
      else files[relative(directory, path).split("\\").join("/")] = readFileSync(path, "utf8").replace(/\r\n/g, "\n");
    }
  };
  walk(directory);
  return files;
}

const appsDir = join(packageDir, "apps");
const common = tree(join(appsDir, "_common"));

// The README of a new app: apps/_common/README.md, whose placeholders the starter fills at run time
// (the commands are made for the project's package manager; test/e2e.mjs runs them).
const README_SOURCE = "packages/create-latticegate/apps/_common/README.md";
const README_PLACEHOLDERS = ["{{name}}", "{{framework}}", "{{commands}}", "{{quickStart}}"];
const readme = { source: README_SOURCE, text: common["README.md"] ?? "" };
for (const placeholder of README_PLACEHOLDERS) {
  if (!readme.text.includes(placeholder)) fail(`${README_SOURCE} has no ${placeholder}`);
}
for (const [placeholder] of readme.text.matchAll(/\{\{[^}]*\}\}/g)) {
  if (!README_PLACEHOLDERS.includes(placeholder)) {
    fail(`${README_SOURCE}: ${placeholder} is not a placeholder the starter fills (${README_PLACEHOLDERS.join(", ")})`);
  }
}
const KEYS = new Set([
  "dir",
  "dependencies",
  "devDependencies",
  "scripts",
  "tsconfig",
  "decorators",
  "gitignore",
  "defaultPort",
  "describe",
  "versions",
]);

/**
 * A framework's entry under apps/: where its files go, its development port, and its minimal app
 * for an empty folder. Null if it has none: then the files go to src/latticegate, the port is 3000,
 * and an empty folder gets no app.
 */
function app(id) {
  const directory = join(appsDir, id);
  if (!existsSync(directory)) return null;
  const where = `packages/create-latticegate/apps/${id}`;
  const spec = JSON.parse(readFileSync(join(directory, "app.json"), "utf8"));
  for (const key of Object.keys(spec)) if (!KEYS.has(key)) fail(`${where}/app.json: unknown key "${key}"`);
  const dir = spec.dir ?? "src/latticegate";
  const files = existsSync(join(directory, "files")) ? tree(join(directory, "files")) : {};
  if (spec.tsconfig === "node") {
    const tsconfig = JSON.parse(common["tsconfig.node.json"]);
    if (spec.decorators) tsconfig.compilerOptions.experimentalDecorators = true;
    files["tsconfig.json"] = `${JSON.stringify(tsconfig, null, 2)}\n`;
  } else if (files["tsconfig.json"] === undefined) {
    fail(`${where}: no files/tsconfig.json, and app.json does not say "tsconfig": "node"`);
  }
  files[posix.join(dir, "token.ts")] = common["token.ts"];
  for (const path of Object.keys(spec.describe ?? {})) {
    if (files[path] === undefined) fail(`${where}/app.json describes ${path}, which is not under files/`);
  }
  // An app's own "versions" win: SvelteKit 3, for one, accepts TypeScript 6 or 7.1 and later, not 7.0.
  const versions = (names) =>
    Object.fromEntries(
      [...new Set(names)].sort().map((name) => [name, spec.versions?.[name] ?? range(name, `${where}/app.json`)]),
    );
  const devNames = [...COMMON_DEV, ...(spec.devDependencies ?? [])];
  const dependencies = versions((spec.dependencies ?? []).filter((name) => !devNames.includes(name)));
  const minimal = {
    dir,
    dependencies,
    devDependencies: versions(devNames),
    scripts: {
      test: "vitest run",
      ...spec.scripts,
      token: `tsx --env-file=.latticegate/issuer.env ${posix.join(dir, "token.ts")}`,
    },
    gitignore: ["node_modules/", ".latticegate/", ...(spec.gitignore ?? [])],
    describe: spec.describe ?? {},
    files: Object.fromEntries(Object.entries(files).sort(([a], [b]) => a.localeCompare(b))),
  };
  return { dir, defaultPort: spec.defaultPort ?? 3000, app: minimal };
}

const own = providers.find((provider) => provider.id === "none");
if (!own) fail(`${MANIFEST} has no provider "none" (your own sign-in), whose file is the issuer`);
const issuer = own ? example(own.file, "issuer") : null;

const npm = frameworks.filter((framework) => framework.language === "ts");
const appIds = readdirSync(appsDir).filter(
  (name) => !name.startsWith("_") && statSync(join(appsDir, name)).isDirectory(),
);
for (const id of appIds) {
  if (!npm.some((framework) => framework.id === id)) {
    fail(`packages/create-latticegate/apps/${id} is the app of no npm framework of ${MANIFEST}`);
  }
}

const templates = {
  comment:
    "Written by scripts/build-templates.mjs from site/start.manifest.ts, the tested files it names and apps/. Do not edit: run `node scripts/build-templates.mjs`.",
  site: SITE,
  issuer,
  readme,
  frameworks: npm.map((framework) => {
    if (!framework.dependency) {
      fail(
        `${MANIFEST}: the npm framework "${framework.id}" has no \`dependency\`, the package that says a project uses it`,
      );
    }
    const found = app(framework.id);
    return {
      id: framework.id,
      name: framework.name,
      dependency: framework.dependency ?? "",
      quickStart: `${SITE}/docs/start/${framework.id}`,
      dir: found?.dir ?? "src/latticegate",
      defaultPort: found?.defaultPort ?? 3000,
      protect: example(framework.protect.file, "protect"),
      test: example(framework.test.file, "test"),
      app: found?.app ?? null,
    };
  }),
  versions: { vitest: range("vitest", "the test script") },
};

const output = `${JSON.stringify(templates, null, 2)}\n`;
if (problems.length > 0) {
  for (const problem of problems) console.error(`build-templates: ${problem}`);
  process.exit(1);
}
if (process.argv.includes("--check")) {
  const current = existsSync(OUTPUT) ? readFileSync(OUTPUT, "utf8") : "";
  if (current !== output) {
    console.error(
      "build-templates: packages/create-latticegate/templates.json is out of date: a tested example, site/start.manifest.ts or an app under apps/ changed. Run `node packages/create-latticegate/scripts/build-templates.mjs` and commit the result.",
    );
    process.exit(1);
  }
  console.log(`templates.json is up to date (${templates.frameworks.length} frameworks)`);
} else {
  writeFileSync(OUTPUT, output);
  console.log(`wrote templates.json (${templates.frameworks.length} frameworks)`);
}
