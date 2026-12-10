#!/usr/bin/env node
// Checks .github/workflows/ci.yml, read with a YAML parser (the `yaml`
// package the website already depends on: nothing vendored, nothing fetched;
// run `pnpm install` first):
//
//   a. every `matrix.<key> == '<value>'` (or `!=`, or `startsWith(matrix.<key>, '<prefix>')`)
//      names a value of that job's matrix, and every `matrix.<key>` a job reads is a key of it;
//   b. in a job whose steps are split by the values of a matrix key (its step
//      guards compare it with two or more values, or with a prefix), every value
//      of that key runs at least one of those steps (a value that runs none
//      checks nothing);
//   c. the gate job `ci` waits for every other job;
//   d. every `needs.changes.outputs.<name>` a job reads is an output of `changes`,
//      taken from the step that runs scripts/ci-areas.py, which writes it, and the
//      job needs `changes` directly;
//   e. matrix values are short ids (letters, digits, `.`, `_`, `-`; a display name
//      goes in a `title` key), so that no value can be split or misread;
//   f. the layout scripts/ci-areas.py reads without a parser: `jobs:` alone on its
//      line, each job a `  <id>:` line, no anchors or aliases;
//   g. the shards of packages/latticegate/scripts/mutate-kit.mjs that the matrix of
//      `js-planted-bugs` runs together run every mutant exactly once, and a
//      `--shard` without a value is refused.
//
// Usage: node scripts/check-ci-workflow.mjs [workflow.yml]

import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const YAML = createRequire(join(root, "site", "package.json"))("yaml");
// A path as the argument checks that file instead (a draft, say).
const path = process.argv[2] ? resolve(process.argv[2]) : join(root, ".github", "workflows", "ci.yml");
/** Every string in a value, with where it is. */
function strings(value, where = "") {
  if (typeof value === "string") return [[where, value]];
  if (Array.isArray(value)) return value.flatMap((item, i) => strings(item, `${where}[${i}]`));
  if (value && typeof value === "object") return Object.entries(value).flatMap(([k, v]) => strings(v, `${where}.${k}`));
  return [];
}

/** The values of each key of a job's matrix (its lists and its include entries). */
function matrixValues(job) {
  const matrix = job.strategy?.matrix;
  if (!matrix || typeof matrix !== "object") return new Map();
  const values = new Map();
  const add = (key, value) => {
    if (!values.has(key)) values.set(key, new Set());
    values.get(key).add(String(value));
  };
  for (const [key, list] of Object.entries(matrix)) {
    if (key === "include" || key === "exclude") continue;
    for (const value of Array.isArray(list) ? list : [list]) add(key, value);
  }
  for (const entry of matrix.include ?? []) for (const [key, value] of Object.entries(entry)) add(key, value);
  return values;
}

const comparison = /matrix\.([A-Za-z0-9_-]+)\s*(==|!=)\s*'([^']*)'|'([^']*)'\s*(==|!=)\s*matrix\.([A-Za-z0-9_-]+)/g;
const prefix = /startsWith\(\s*matrix\.([A-Za-z0-9_-]+)\s*,\s*'([^']*)'\s*\)/g;

/** The conditions on matrix values in an expression: [key, operator, literal]. */
function conditions(expression) {
  const found = [];
  for (const m of expression.matchAll(comparison)) {
    found.push(m[1] ? [m[1], m[2], m[3]] : [m[6], m[5], m[4]]);
  }
  for (const m of expression.matchAll(prefix)) found.push([m[1], "startsWith", m[2]]);
  return found;
}

/** Whether a step guard can be true for `key` = `value` (other terms are taken as true). */
function canRun(guard, key, value) {
  if (guard.includes("||")) return true;
  return conditions(guard)
    .filter(([k]) => k === key)
    .every(([, operator, literal]) =>
      operator === "==" ? value === literal : operator === "!=" ? value !== literal : value.startsWith(literal),
    );
}

/** The problems of checks a to f in the workflow `text`, and its jobs. */
function check(text) {
  const problems = [];
  const fail = (message) => problems.push(message);

  const doc = YAML.parseDocument(text);
  for (const error of doc.errors) fail(`ci.yml does not parse: ${error.message}`);
  YAML.visit(doc, (_, node) => {
    if (YAML.isAlias(node)) fail(`f. ci.yml uses the alias *${node.source}`);
    else if (YAML.isNode(node) && node.anchor) fail(`f. ci.yml defines the anchor &${node.anchor}`);
  });
  const workflow = doc.toJS();
  const jobs = workflow.jobs ?? {};
  const lines = text.split("\n");

  // f. The layout the workflow-edit rule of scripts/ci-areas.py reads.
  if (lines.filter((line) => /^jobs:\s*(#.*)?$/.test(line)).length !== 1) fail("f. ci.yml needs one `jobs:` line");
  for (const id of Object.keys(jobs)) {
    const at = lines.filter((line) => new RegExp(`^  ${id.replace(/[-]/g, "\\-")}:\\s*(#.*)?$`).test(line)).length;
    if (at !== 1) fail(`f. job ${id} is not one \`  ${id}:\` line`);
  }

  for (const [id, job] of Object.entries(jobs)) {
    const values = matrixValues(job);
    // e. Short ids.
    for (const [key, set] of values) {
      if (key === "title") continue;
      for (const value of set) {
        if (!/^[A-Za-z0-9._-]+$/.test(value)) fail(`e. ${id}: matrix.${key} has the value ${JSON.stringify(value)}`);
      }
    }
    // a. Every condition on a matrix value names one; every key read exists.
    for (const [where, value] of strings(job)) {
      for (const m of value.matchAll(/matrix\.([A-Za-z0-9_-]+)/g)) {
        if (!values.has(m[1])) fail(`a. ${id}${where}: matrix.${m[1]} is not a key of its matrix`);
      }
      for (const [key, operator, literal] of conditions(value)) {
        const set = values.get(key) ?? new Set();
        const ok = operator === "startsWith" ? [...set].some((v) => v.startsWith(literal)) : set.has(literal);
        if (!ok) fail(`a. ${id}${where}: no value of matrix.${key} is ${operator} '${literal}'`);
      }
    }
    // b. Every value of a key the steps are split by runs a guarded step.
    const guards = (job.steps ?? []).map((step) => (typeof step.if === "string" ? step.if : ""));
    for (const [key, set] of values) {
      const guarded = guards.filter((guard) => conditions(guard).some(([k]) => k === key));
      const terms = new Set(guarded.flatMap((guard) => conditions(guard).filter(([k]) => k === key).map((c) => c.join(" "))));
      const split = terms.size >= 2 || [...terms].some((term) => term.includes(" startsWith "));
      if (!split) continue;
      for (const value of set) {
        if (!guarded.some((guard) => canRun(guard, key, value))) {
          fail(`b. ${id}: matrix.${key} = ${value} runs none of the steps guarded on matrix.${key}`);
        }
      }
    }
    // d. Outputs of `changes` read directly.
    const reads = strings(job).some(([, value]) => value.includes("needs.changes."));
    const needs = [job.needs ?? []].flat();
    if (reads && !needs.includes("changes")) fail(`d. ${id} reads needs.changes but does not need changes`);
  }

  // c. The gate waits for every job.
  const gateNeeds = new Set([jobs.ci?.needs ?? []].flat());
  for (const id of Object.keys(jobs)) if (id !== "ci" && !gateNeeds.has(id)) fail(`c. the gate job ci does not need ${id}`);

  // d. The outputs of `changes` are what scripts/ci-areas.py writes.
  const all = spawnSync("python3", [join(root, "scripts", "ci-areas.py"), "--all"], { encoding: "utf8" });
  if (all.status !== 0) fail(`d. scripts/ci-areas.py --all failed: ${all.stderr}`);
  const written = new Set(all.stdout.split("\n").filter(Boolean).map((line) => line.split("=")[0]));
  const outputs = jobs.changes?.outputs ?? {};
  for (const [name, value] of Object.entries(outputs)) {
    if (value !== `\${{ steps.areas.outputs.${name} }}`) fail(`d. changes output ${name} is not steps.areas.outputs.${name}`);
    if (!written.has(name)) fail(`d. changes output ${name} is not written by scripts/ci-areas.py`);
  }
  for (const name of written) if (!(name in outputs)) fail(`d. scripts/ci-areas.py writes ${name}, which changes does not output`);
  for (const [where, value] of strings(jobs)) {
    for (const m of value.matchAll(/needs\.changes\.outputs\.([A-Za-z0-9_-]+)/g)) {
      if (!(m[1] in outputs)) fail(`d. jobs${where} reads needs.changes.outputs.${m[1]}, which changes does not output`);
    }
  }
  return { problems, jobs };
}

const { problems, jobs } = check(readFileSync(path, "utf8"));
const fail = (message) => problems.push(message);

// The checks themselves: each broken copy of the workflow must fail the check named.
const real = readFileSync(path, "utf8");
const broken = [
  // The bug these checks were written for: in a flow sequence, a comma splits a value.
  [
    "a",
    "the comma in a flow sequence",
    (w) =>
      w
        .replace("part: [dead-stack, frames-asm]", "part: [hazmat and dead stack, frames, stack and assembly]")
        .replaceAll("matrix.part == 'dead-stack'", "matrix.part == 'hazmat and dead stack'")
        .replaceAll("matrix.part == 'frames-asm'", "matrix.part == 'frames, stack and assembly'"),
  ],
  ["b", "a value no step runs", (w) => w.replace("part: [dead-stack, frames-asm]", "part: [dead-stack, frames-asm, spare]")],
  ["c", "a job the gate does not wait for", (w) => w.replace(/\n      - site\n/, "\n")],
  ["d", "an output the selection does not write", (w) => w.replace("needs.changes.outputs.site == 'true'", "needs.changes.outputs.website == 'true'")],
  ["e", "a value with a space", (w) => w.replace("suite: [all-features, first-party]", "suite: [all-features, first party]")],
  ["f", "an anchor", (w) => w.replace("    name: docs\n", "    name: &docs docs\n")],
];
for (const [letter, what, change] of broken) {
  const copy = change(real);
  if (copy === real) fail(`self-test: "${what}" no longer applies to ci.yml; update this script`);
  else if (!check(copy).problems.some((problem) => problem.startsWith(`${letter}.`))) {
    fail(`self-test: ${what} passes check ${letter}`);
  }
}

// g. The mutants' shards.
const kit = join(root, "packages", "latticegate", "scripts", "mutate-kit.mjs");
const list = (...args) => spawnSync(process.execPath, [kit, "--list", ...args], { encoding: "utf8" });
const shards = matrixValues(jobs["js-planted-bugs"] ?? {}).get("shard") ?? new Set();
if (shards.size === 0) fail("g. js-planted-bugs has no shard matrix");
if (!JSON.stringify(jobs["js-planted-bugs"] ?? {}).includes("strategy.job-total")) {
  fail("g. js-planted-bugs does not take the number of shards from strategy.job-total");
}
const everyMutant = list().stdout.split("\n").filter(Boolean);
const fromShards = [...shards].flatMap((_, i) => list("--shard", `${i + 1}/${shards.size}`).stdout.split("\n").filter(Boolean));
const count = (names) => names.reduce((map, name) => map.set(name, (map.get(name) ?? 0) + 1), new Map());
const expected = count(everyMutant);
const actual = count(fromShards);
if (everyMutant.length === 0) fail("g. mutate-kit.mjs --list lists no mutant");
for (const [name, n] of expected) {
  if (actual.get(name) !== n) fail(`g. the ${shards.size} shards run "${name}" ${actual.get(name) ?? 0} times, not ${n}`);
}
if (fromShards.length !== everyMutant.length) {
  fail(`g. the ${shards.size} shards run ${fromShards.length} mutants, the list has ${everyMutant.length}`);
}
if (spawnSync(process.execPath, [kit, "--shard"], { encoding: "utf8" }).status !== 2) {
  fail("g. mutate-kit.mjs --shard without a value is not refused with status 2");
}

if (problems.length > 0) {
  for (const problem of problems) console.error(`FAIL ${problem}`);
  process.exit(1);
}
console.log(
  `ok   ${Object.keys(jobs).length} jobs: matrix guards and values, the gate's needs, the outputs of changes; ` +
    `${everyMutant.length} mutants in ${shards.size} shards, each once`,
);
