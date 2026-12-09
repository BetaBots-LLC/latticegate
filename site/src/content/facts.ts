// The facts about the project that the landing page names: version, release
// date, frameworks, runtimes, profiles. None is typed in by hand; each is
// read from the repository at build time, so a merged feature shows up on
// the next build and a removed one disappears. Each entry says what it
// depends on. A source that no longer has the expected shape fails the build.

import { parse as parseToml } from "smol-toml";
import { headings, section, table } from "./markdown";
import { repo } from "./repository";

const profileFiles = import.meta.glob<string>("@repo/crates/policy/profiles/*.toml", {
  query: "?raw",
  import: "default",
  eager: true,
});

/** Depends on: packages/latticegate/package.json `version` (all crates and packages share it). */
export const version: string = (() => {
  const value = (JSON.parse(repo.npmPackage.text) as { version?: unknown }).version;
  if (typeof value !== "string") throw new Error("packages/latticegate/package.json has no version");
  return value;
})();

/** Depends on: CHANGELOG.md having a `## [<version>] - <date>` section for that version. */
export const release = (() => {
  const heading = headings(repo.changelog, 2).find((text) => text.startsWith(`[${version}]`));
  const date = heading?.match(/\d{4}-\d{2}-\d{2}/)?.[0];
  if (!heading || !date) throw new Error(`CHANGELOG.md has no "## [${version}] - YYYY-MM-DD" section`);
  return { heading, date, body: section(repo.changelog, heading) };
})();

const frameworkLabels: Record<string, string> = {
  hono: "Hono",
  express: "Express",
  fastify: "Fastify",
  "tanstack-start": "TanStack Start",
  koa: "Koa",
  elysia: "Elysia",
  nestjs: "NestJS",
  sveltekit: "SvelteKit",
  h3: "H3",
  astro: "Astro",
  "react-router": "React Router",
};
// The kit's own modules, the token exchange, the Better Auth plugin and the test helpers are not API middleware.
const kitSubpaths = new Set([
  "jwks",
  "issuer",
  "session",
  "auth",
  "exchange",
  "better-auth",
  "testing",
  "client",
  "latticegate.wasm",
  "package.json",
]);
// Adapters that `main` exports (or is about to) but the published npm version does not have yet.
// The site lists what can be installed today: empty this set in the release that ships them.
const unreleasedAdapters = new Set<string>(["sveltekit", "h3", "astro", "react-router"]);

/**
 * Depends on: the `exports` of packages/latticegate/package.json. Every
 * subpath that is not part of the kit itself is a framework adapter
 * (`latticegate/hono`, ...). A new export must be classified here, as a kit
 * module or as an adapter with its label, or the site does not build: a
 * guessed label once put "Exchange, Better Auth and Testing" in the list of
 * frameworks on the home page.
 */
export const frameworks: string[] = (() => {
  const exports = (JSON.parse(repo.npmPackage.text) as { exports?: Record<string, unknown> }).exports ?? {};
  const names = Object.keys(exports)
    .map((key) => key.replace(/^\.\/?/, ""))
    .filter((key) => key !== "" && !kitSubpaths.has(key));
  const labels = names
    .filter((name) => !unreleasedAdapters.has(name))
    .map((name) => {
      const label = frameworkLabels[name];
      if (label === undefined) {
        throw new Error(
          `packages/latticegate/package.json exports "./${name}", which site/src/content/facts.ts does not know: ` +
            "add it to kitSubpaths if it is a module of the kit, or to frameworkLabels if it is a framework adapter",
        );
      }
      return label;
    });
  if (labels.length === 0) throw new Error("packages/latticegate/package.json exports no framework adapter");
  return labels;
})();

/** Depends on: the first column of the "Where it runs" table in packages/latticegate/README.md. */
export const runtimes: string[] = (() => {
  const rows = table(section(repo.npmReadme, "Where it runs")).rows;
  return rows
    .map((row) => (row[0] ?? "").replace(/,.*$/, "").trim())
    .filter((name) => name !== "" && name !== "Vite" && name !== "Anything else");
})();

/** Depends on: `rust-version` in the workspace Cargo.toml. */
export const rustVersion: string = (() => {
  const cargo = parseToml(repo.cargo.text) as { workspace?: { package?: { "rust-version"?: unknown } } };
  const value = cargo.workspace?.package?.["rust-version"];
  if (typeof value !== "string") throw new Error("Cargo.toml has no workspace.package.rust-version");
  return value;
})();

/** Depends on: `engines.node` in packages/latticegate/package.json. */
export const nodeVersion: string = (() => {
  const engines = (JSON.parse(repo.npmPackage.text) as { engines?: { node?: unknown } }).engines;
  const match = typeof engines?.node === "string" ? engines.node.match(/\d+/) : null;
  if (!match) throw new Error("packages/latticegate/package.json has no engines.node");
  return match[0];
})();

/** Depends on: `license` in packages/latticegate/package.json (every crate and package carries the same). */
export const license: string = (() => {
  const value = (JSON.parse(repo.npmPackage.text) as { license?: unknown }).license;
  if (typeof value !== "string") throw new Error("packages/latticegate/package.json has no license");
  return value;
})();

/** Depends on: the file names in crates/policy/profiles/. */
export const profiles: string[] = Object.keys(profileFiles)
  .map(
    (path) =>
      path
        .split("/")
        .at(-1)
        ?.replace(/\.toml$/, "") ?? "",
  )
  .filter(Boolean)
  .sort();

type Basis = { id: string; source: string; url: string };
type Transitional = { algorithms: string[]; deprecated_after?: string; disallowed_after?: string };
type Profile = { basis: Basis[]; signatures?: { transitional?: Transitional[] } };

const readProfile = (name: string): Profile => {
  const entry = Object.entries(profileFiles).find(([path]) => path.endsWith(`/${name}.toml`));
  if (!entry) throw new Error(`crates/policy/profiles/${name}.toml is missing`);
  return parseToml(entry[1]) as unknown as Profile;
};

const basisOf = (profile: Profile, id: string, name: string): Basis => {
  const found = profile.basis.find((basis) => basis.id === id);
  if (!found) throw new Error(`crates/policy/profiles/${name}.toml has no basis "${id}"`);
  return found;
};

/**
 * Depends on: crates/policy/profiles/nist-default.toml (the transition
 * dates for RS256 and ES256 and their sources) and cnsa2-transitional.toml
 * (the CNSA 2.0 source). When NIST publishes new dates and the profile
 * changes, the landing page changes with it.
 */
export const migration = (() => {
  const nist = readProfile("nist-default");
  const cnsa = readProfile("cnsa2-transitional");
  const rule = nist.signatures?.transitional?.find(
    (t) => t.algorithms.includes("RS256") && t.algorithms.includes("ES256"),
  );
  if (!rule?.deprecated_after || !rule.disallowed_after) {
    throw new Error("nist-default.toml has no transition rule with dates for RS256 and ES256");
  }
  const monthOf = (source: string) => source.match(/\(([A-Z][a-z]+ \d{4})\)/)?.[1];
  const fips204 = basisOf(nist, "fips204", "nist-default");
  const rfc9964 = basisOf(nist, "rfc9964", "nist-default");
  const statement = basisOf(nist, "nist-statement-2026-12-03", "nist-default");
  return {
    deprecatedAfter: rule.deprecated_after,
    disallowedAfter: rule.disallowed_after,
    nistIr8547: basisOf(nist, "nist-ir-8547", "nist-default"),
    statement: { ...statement, date: statement.source.match(/\((\d{4}-\d{2}-\d{2})\)/)?.[1] ?? "" },
    cnsa: basisOf(cnsa, "nsa-cnsa2-faq", "cnsa2-transitional"),
    fips204: { ...fips204, month: monthOf(fips204.source) ?? "" },
    rfc9964: { ...rfc9964, month: monthOf(rfc9964.source) ?? "" },
  };
})();
