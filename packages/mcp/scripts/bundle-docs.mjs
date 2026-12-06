// Bundles the documents the MCP server serves into src/generated/docs.ts, so
// that the server never reads the repository at run time:
//
//   llms.txt             -> LLMS_TXT
//   docs/errors.md       -> ERRORS_MD and ERROR_ENTRIES (one entry per code)
//   docs/recipes/*.md    -> RECIPES
//
// Relative links are rewritten to absolute URLs of the repository, because a
// document read through MCP has no location of its own. The output is
// deterministic: the same inputs give the same file.
//
// Fails if docs/errors.md cannot be parsed (a code without its three
// paragraphs, a missing row in the equivalents table). Prints a warning,
// without failing, if its codes differ from the ErrorCode type of the npm
// package: scripts/check-error-docs.py at the repository root is the gate.

import { mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, posix, relative } from "node:path";
import { fileURLToPath } from "node:url";

const packageDir = dirname(dirname(fileURLToPath(import.meta.url)));
const root = dirname(dirname(packageDir));
const RAW = "https://raw.githubusercontent.com/BetaBots-LLC/latticegate/main/";
// The pages a person opens: the website's error reference and recipes.
const SITE = "https://latticegate.dev/docs/";

const read = (path) => readFileSync(join(root, path), "utf8").replace(/\r\n/g, "\n");

/** Rewrites relative Markdown links of `file` (repository-relative) to absolute URLs. */
function absoluteLinks(markdown, file) {
  let inFence = false;
  return markdown
    .split("\n")
    .map((line) => {
      if (/^(```|~~~)/.test(line.trim())) inFence = !inFence;
      if (inFence) return line;
      return line.replace(/(?<!!)\[([^\]]*)\]\(([^)\s]+)\)/g, (match, label, target) => {
        if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(target)) return match;
        const [path, anchor] = target.split("#", 2);
        if (path === "") return match; // same-page anchor
        const resolved = posix.normalize(posix.join(posix.dirname(file), path));
        return `[${label}](${RAW}${resolved}${anchor === undefined ? "" : `#${anchor}`})`;
      });
    })
    .join("\n");
}

function paragraph(section, label) {
  const start = section.indexOf(label);
  if (start < 0) return undefined;
  const rest = section.slice(start + label.length);
  const end = rest.search(/\n\s*\n/);
  return (end < 0 ? rest : rest.slice(0, end)).replace(/\s+/g, " ").trim();
}

function parseErrors(markdown) {
  const lines = markdown.split("\n");
  const entries = [];
  let kind;
  let current;
  for (const line of lines) {
    const kindHeading = /^## Kind `([a-z]+)`\s*$/.exec(line);
    if (kindHeading) {
      kind = kindHeading[1];
      current = undefined;
      continue;
    }
    if (/^#{1,2} /.test(line)) {
      kind = undefined;
      current = undefined;
      continue;
    }
    const codeHeading = /^### (ERR_[A-Z0-9_]+)\s*$/.exec(line);
    if (codeHeading) {
      if (kind === undefined)
        throw new Error(`docs/errors.md: ${codeHeading[1]} is not under a "## Kind \`...\`" heading`);
      current = { code: codeHeading[1], kind, lines: [] };
      entries.push(current);
      continue;
    }
    if (/^### /.test(line)) {
      current = undefined;
      continue;
    }
    current?.lines.push(line);
  }

  const table = new Map();
  const tableStart = markdown.indexOf("## Rust and CLI equivalents");
  for (const line of markdown.slice(tableStart).split("\n")) {
    const cells = line.split("|").map((cell) => cell.trim());
    const code = /^\[`(ERR_[A-Z0-9_]+)`\]/.exec(cells[1] ?? "")?.[1];
    if (code === undefined) continue;
    table.set(code, {
      jose: cells[3] ?? "—",
      core: cells[4] ?? "—",
      cli: cells[5] ?? "—",
      possibleForgery: (cells[6] ?? "").includes("yes"),
    });
  }

  return entries.map(({ code, kind: entryKind, lines: body }) => {
    const section = body.join("\n").trim();
    const means = paragraph(section, "**What it means:**");
    const cause = paragraph(section, "**Most likely cause:**");
    const fix = paragraph(section, "**What to change:**");
    const raisedBy = paragraph(section, "Raised by:");
    const row = table.get(code);
    if (!means || !cause || !fix || !raisedBy || !row) {
      throw new Error(
        `docs/errors.md: the ${code} section needs "Raised by:", "**What it means:**", "**Most likely cause:**", "**What to change:**" and a row in the equivalents table`,
      );
    }
    const strip = (text) => text.replace(/`/g, "").replace(/\[([^\]]*)\]\([^)]*\)/g, "$1");
    return {
      code,
      kind: entryKind,
      raisedBy: strip(raisedBy).replace(/\.$/, ""),
      means: strip(means),
      cause: strip(cause),
      fix: strip(fix),
      possibleForgery: row.possibleForgery,
      rust: { jose: strip(row.jose), core: strip(row.core) },
      cli: strip(row.cli),
      url: `${SITE}reference/errors#${code.toLowerCase()}`,
      markdown: absoluteLinks(`### ${code}\n\n${section}`, "docs/errors.md"),
    };
  });
}

function sourceCodes() {
  const text = read("packages/latticegate/src/errors.ts");
  const body = /export type ErrorCode\s*=([\s\S]*?);/.exec(text)?.[1] ?? "";
  return new Set([...body.replace(/\/\/[^\n]*/g, "").matchAll(/"(ERR_[A-Z0-9_]+)"/g)].map((m) => m[1]));
}

function recipes() {
  const dir = join(root, "docs", "recipes");
  // The order of the index (docs/recipes/README.md), then any recipe it does not list.
  const listed = [...read("docs/recipes/README.md").matchAll(/^\| \[[^\]]*\]\(([a-z0-9-]+\.md)\)/gm)].map((m) => m[1]);
  const order = new Map(["README.md", ...listed].map((name, index) => [name, index]));
  const rank = (name) => order.get(name) ?? order.size;
  const names = readdirSync(dir)
    .filter((name) => name.endsWith(".md"))
    .sort((a, b) => rank(a) - rank(b) || a.localeCompare(b));
  return names.map((name) => {
    const file = `docs/recipes/${name}`;
    const markdown = read(file);
    const title = /^# (.+)$/m.exec(markdown)?.[1]?.trim() ?? name;
    const useWhen = /\*\*Use it when\*\*([\s\S]*?)(?:\n\s*\n)/.exec(markdown)?.[1];
    const paragraph = (
      useWhen === undefined ? "The index of all recipes, with what each one is for." : `Use it when${useWhen}`
    )
      .replace(/\s+/g, " ")
      .replace(/`|\*\*/g, "")
      .replace(/\[([^\]]*)\]\([^)]*\)/g, "$1")
      .trim();
    // The first sentence: "Use it when ...".
    const summary = paragraph.split(/(?<=\.)\s+(?=[A-Z])/)[0] ?? paragraph;
    return {
      id: name === "README.md" ? "index" : name.replace(/\.md$/, ""),
      title,
      summary,
      url: `${SITE}recipes${name === "README.md" ? "" : `/${name.replace(/\.md$/, "")}`}`,
      markdown: absoluteLinks(markdown, file),
    };
  });
}

const errorsMarkdown = read("docs/errors.md");
const entries = parseErrors(errorsMarkdown);
const documented = new Set(entries.map((entry) => entry.code));
const expected = sourceCodes();
const missing = [...expected].filter((code) => !documented.has(code));
const extra = [...documented].filter((code) => !expected.has(code));
if (missing.length > 0 || extra.length > 0) {
  console.warn(
    `bundle-docs: warning: docs/errors.md is out of step with packages/latticegate/src/errors.ts` +
      `${missing.length ? `; missing ${missing.join(", ")}` : ""}${extra.length ? `; extra ${extra.join(", ")}` : ""}` +
      " (run python3 scripts/check-error-docs.py)",
  );
}

const allRecipes = recipes();
const out = [
  "// Generated by scripts/bundle-docs.mjs from llms.txt, docs/errors.md and docs/recipes/*.md.",
  "// Do not edit: run `pnpm bundle-docs` (every build and test run does).",
  "",
  'import type { ErrorEntry, Recipe } from "../docs-types.js";',
  "",
  `export const SERVER_VERSION: string = ${JSON.stringify(JSON.parse(readFileSync(join(packageDir, "package.json"), "utf8")).version)};`,
  "",
  `export const LLMS_TXT: string = ${JSON.stringify(absoluteLinks(read("llms.txt"), "llms.txt"))};`,
  "",
  `export const ERRORS_MD: string = ${JSON.stringify(absoluteLinks(errorsMarkdown, "docs/errors.md"))};`,
  "",
  `export const ERROR_ENTRIES: readonly ErrorEntry[] = ${JSON.stringify(entries, null, 2)};`,
  "",
  `export const RECIPE_IDS = ${JSON.stringify(allRecipes.map((recipe) => recipe.id))} as const;`,
  "",
  `export const RECIPES: readonly Recipe[] = ${JSON.stringify(allRecipes, null, 2)};`,
  "",
].join("\n");

const target = join(packageDir, "src", "generated", "docs.ts");
mkdirSync(dirname(target), { recursive: true });
writeFileSync(target, out);
console.log(
  `bundle-docs: ${entries.length} error codes, ${allRecipes.length} recipes, llms.txt -> ${relative(packageDir, target)}`,
);
