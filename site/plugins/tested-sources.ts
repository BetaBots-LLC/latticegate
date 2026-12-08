// Which repository files count as tested, and what a page shows of them.
// Used by plugins/start-pages.ts and plugins/docs-content.ts (a page that
// names an untested file does not build) and by scripts/check-build.ts (every
// code block of a quick start, and every framework tab, must equal what this
// module extracts from a tested file).
//
// A file counts as tested when a test runs it:
//
//   packages/latticegate/examples/kit/<name>.ts  a test under packages/latticegate/test/ imports
//                                                 examples/kit/<name>.js; the page shows the lines
//                                                 between `// readme:start` and `// readme:end`
//   crates/<crate>/tests/<name>.rs               an integration test: `cargo test` runs it; shown whole
//   crates/<crate>/examples/<name>.rs            a test under crates/<crate>/tests/ includes it with
//                                                 #[path = "../examples/<name>.rs"]; shown whole
//   examples/<example>/tests/<name>.rs           an integration test of a workspace member (the Cargo
//                                                 workspace lists examples/axum): shown whole
//   examples/<example>/src/main.rs               a test under examples/<example>/tests/ includes it
//                                                 with #[path = "../src/main.rs"]; shown whole

import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, posix } from "node:path";

const KIT = /^packages\/latticegate\/examples\/kit\/([\w-]+)\.ts$/;
const RUST_TEST = /^crates\/([\w-]+)\/tests\/[\w-]+\.rs$/;
const RUST_EXAMPLE = /^crates\/([\w-]+)\/examples\/([\w-]+)\.rs$/;
const EXAMPLE_TEST = /^examples\/[\w-]+\/tests\/[\w-]+\.rs$/;
const EXAMPLE_MAIN = /^examples\/([\w-]+)\/src\/main\.rs$/;

const read = (root: string, path: string) => readFileSync(join(root, path), "utf8");

/** The test that runs `path`; throws, saying what is missing, if none does. */
export const testedBy = (root: string, path: string): string => {
  if (!existsSync(join(root, path))) throw new Error(`${path} does not exist`);
  const kit = KIT.exec(path);
  if (kit) {
    const directory = "packages/latticegate/test";
    const runner = readdirSync(join(root, directory))
      .filter((name) => name.endsWith(".test.ts"))
      .find((name) => read(root, posix.join(directory, name)).includes(`examples/kit/${kit[1]}.js`));
    if (runner) return posix.join(directory, runner);
    throw new Error(
      `${path}: no test under ${directory} imports examples/kit/${kit[1]}.js, so nothing runs it. Import it from a test (test/start-examples.test.ts runs the quick starts' own examples).`,
    );
  }
  if (RUST_TEST.test(path)) return path;
  const example = RUST_EXAMPLE.exec(path);
  if (example) {
    const directory = `crates/${example[1]}/tests`;
    const marker = `#[path = "../examples/${example[2]}.rs"]`;
    const runner = existsSync(join(root, directory))
      ? readdirSync(join(root, directory))
          .filter((name) => name.endsWith(".rs"))
          .find((name) => read(root, posix.join(directory, name)).includes(marker))
      : undefined;
    if (runner) return posix.join(directory, runner);
    throw new Error(`${path}: no test under ${directory} includes it (${marker}), so nothing runs it.`);
  }
  if (EXAMPLE_TEST.test(path)) return path;
  const main = EXAMPLE_MAIN.exec(path);
  if (main) {
    const directory = `examples/${main[1]}/tests`;
    const marker = '#[path = "../src/main.rs"]';
    const runner = existsSync(join(root, directory))
      ? readdirSync(join(root, directory))
          .filter((name) => name.endsWith(".rs"))
          .find((name) => read(root, posix.join(directory, name)).includes(marker))
      : undefined;
    if (runner) return posix.join(directory, runner);
    throw new Error(`${path}: no test under ${directory} includes it (${marker}), so nothing runs it.`);
  }
  throw new Error(
    `${path} is not a kind of file this site knows to be tested: use an example under packages/latticegate/examples/kit/ that a test imports, a Rust integration test, or a Rust example or example program that one includes (site/plugins/tested-sources.ts).`,
  );
};

/** What a page shows of a tested file: the readme region of a kit example, a Rust file whole. */
export const shownText = (root: string, path: string): string => {
  const text = read(root, path);
  if (!KIT.test(path)) return text.replace(/\s+$/, "");
  const region = text.split("// readme:start\n")[1]?.split("// readme:end")[0];
  if (region === undefined) throw new Error(`${path} has no // readme:start ... // readme:end region`);
  return region.replace(/\s+$/, "");
};

/** The fence language of a tested file. */
export const languageOf = (path: string): "ts" | "rust" => (path.endsWith(".rs") ? "rust" : "ts");
