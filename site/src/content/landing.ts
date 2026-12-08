// The landing page's content. Everything that restates the repository is
// read from the repository's files at build time (src/content/repository.ts,
// src/content/facts.ts); the hand-written copy is short and marked as such.
// Prose is kept as Markdown, so that the HTML page and /index.md are made
// from the same strings.

import { slug as githubSlug } from "github-slugger";
import { frameworks as startFrameworks, providers as startProviders } from "../../start.manifest.ts";
import { frameworks, license, migration, release, version } from "./facts";
import { type Code, code } from "./highlight";
import {
  absolutize,
  between,
  callout,
  codeBlock,
  headings,
  listItems,
  paragraphStarting,
  paragraphs,
  section,
  table,
} from "./markdown";
import { type RepoFile, repo } from "./repository";

/** Markdown whose links already point where this site wants them. */
export type Md = string;

const from = (file: RepoFile, markdown: string): Md => absolutize(markdown, file.path);

// ------------------------------------------------------------ quick starts ---

/**
 * Every framework adapter the npm package exports (facts.ts) has a quick
 * start (start.manifest.ts); the build stops here otherwise, so that a new
 * adapter never ships without its page.
 */
const startOf = (label: string) => {
  const found = startFrameworks.find((framework) => framework.name === label);
  if (!found) {
    throw new Error(
      `packages/latticegate/package.json exports the ${label} adapter, which has no quick start: add an entry for it to site/start.manifest.ts (its protected route and its test, from tested files)`,
    );
  }
  return found;
};
for (const label of frameworks) startOf(label);

const startLink = (label: string) => `[${label}](/docs/start/${startOf(label).id})`;

/** The repository's TypeScript examples, as text; a quick start's file must be one of them. */
const kitFiles = import.meta.glob<string>("@repo/packages/latticegate/examples/kit/*.ts", {
  query: "?raw",
  import: "default",
  eager: true,
});
const kitRegion = (path: string) => {
  const entry = Object.entries(kitFiles).find(([key]) => path.endsWith(key.split("/").slice(-4).join("/")));
  if (!entry)
    throw new Error(`site/start.manifest.ts names ${path}, which is not under packages/latticegate/examples/kit`);
  return between({ path, text: entry[1] }, "readme:start", "readme:end");
};

/** Each npm framework's protected route, from the same tested files as its quick start (the order of start.manifest.ts). */
export const protectTabs = startFrameworks
  .filter((framework) => framework.language === "ts")
  .map((framework) => ({
    value: framework.id,
    label: framework.name,
    code: code("ts", kitRegion(framework.protect.file), framework.protect.file),
  }));

export const stack = {
  intro:
    "Pick your framework and how your users sign in. Its quick start has the install line, the route, its test, and what a refused request gets." as Md,
  /** One link per framework, for /index.md (the picker's links on the HTML page). */
  frameworks: startFrameworks.map((framework) => ({ id: framework.id, name: framework.name })),
  providers: startProviders.map((provider) => ({ id: provider.id, name: provider.name })),
  newcomers:
    "New to post-quantum signatures? [What changes for you](/docs/start/what-changes): bigger tokens, bigger keys, and nothing else in your code." as Md,
};

const listJoin = (items: string[]) =>
  items.length <= 1 ? (items[0] ?? "") : `${items.slice(0, -1).join(", ")} and ${items.at(-1)}`;

const longDate = (iso: string) =>
  new Date(`${iso}T00:00:00Z`).toLocaleDateString("en-GB", {
    day: "numeric",
    month: "long",
    year: "numeric",
    timeZone: "UTC",
  });

// ---------------------------------------------------------------- hero ---

const readmeOpening = paragraphs(repo.readme)[0] ?? "";
const [promise = "", spec = ""] = readmeOpening.split(/:\s(.+)/s);
if (!promise || !spec) throw new Error("README.md: the first paragraph no longer reads '<promise>: <what it is>'");

const installBlock = codeBlock(section(repo.readme, "Install"));

export const hero = {
  /** README's first sentence, up to its colon. */
  heading: `${promise}.`,
  /** The rest of that sentence. */
  spec: from(repo.readme, `${spec.charAt(0).toUpperCase()}${spec.slice(1)}`),
  /** Hand-written; the framework names come from the package's exports. */
  lede: `One middleware call protects an API in ${listJoin([...frameworks, "axum"].map(startLink))}, and it accepts nothing but post-quantum access tokens.`,
  status: {
    version,
    released: release.date,
    license,
    /** CHANGELOG.md, the first paragraph of this release's section. */
    text: from(repo.changelog, paragraphs(release.body)[0] ?? ""),
  },
  install: installBlock.code.split("\n").map((line) => {
    const [command = "", note = ""] = line.split(/\s+#\s+/);
    const label = command.startsWith("npm") ? "npm" : command.includes("install") ? "CLI" : "Rust";
    return { label, command: command.trim(), note: note.trim() };
  }),
  /** README, the first sentence after the install commands. */
  binaries: from(
    repo.readme,
    paragraphStarting(section(repo.readme, "Install"), "Prebuilt").split(/(?<=\.)\s/)[0] ?? "",
  ),
};

// ------------------------------------------------------------- why now ---

const year = (iso: string) => iso.slice(0, 4);
const MONTHS = [
  "January",
  "February",
  "March",
  "April",
  "May",
  "June",
  "July",
  "August",
  "September",
  "October",
  "November",
  "December",
];
/** "August 2024" as a fractional year. */
const monthYear = (text: string) => {
  const [month = "", y = "0"] = text.split(" ");
  return Number(y) + Math.max(0, MONTHS.indexOf(month)) / 12;
};
/** An ISO date as a fractional year. */
const dateYear = (iso: string) =>
  Number(iso.slice(0, 4)) + (Number(iso.slice(5, 7)) - 1) / 12 + Number(iso.slice(8, 10)) / 365;
export const TIMELINE_START = 2024;
export const TIMELINE_END = 2037;

/** Hand-written sentences around dates and sources read from the policy profiles. */
export const why = {
  paragraphs: [
    `A large quantum computer would forge the RS256 and ES256 signatures in today's access tokens. NIST deprecates those algorithms after ${year(migration.deprecatedAfter)} and disallows them after ${year(migration.disallowedAfter)} ([NIST IR 8547](${migration.nistIr8547.url})), and on ${longDate(migration.statement.date)} said it will soon publish a more aggressive timeline ([statement](${migration.statement.url})); NSA's [CNSA 2.0](${migration.cnsa.url}) moves national security systems sooner.`,
    `The standards are published: ML-DSA in [FIPS 204](${migration.fips204.url}) (${migration.fips204.month}), and ML-DSA in JSON Web Tokens in [RFC 9964](${migration.rfc9964.url}) (${migration.rfc9964.month}). Almost no identity provider or JWT library issues post-quantum tokens yet.`,
  ] as Md[],
  timeline: [
    { when: migration.fips204.month, label: "FIPS 204 standardises ML-DSA", at: monthYear(migration.fips204.month) },
    {
      when: migration.rfc9964.month,
      label: "RFC 9964 puts ML-DSA in JSON Web Tokens",
      at: monthYear(migration.rfc9964.month),
    },
    { when: longDate(release.date), label: `latticegate ${version}`, at: dateYear(release.date), current: true },
    {
      when: `After ${year(migration.deprecatedAfter)}`,
      label: "RS256 and ES256 deprecated",
      at: dateYear(migration.deprecatedAfter),
    },
    {
      when: `After ${year(migration.disallowedAfter)}`,
      label: "RS256 and ES256 disallowed",
      at: dateYear(migration.disallowedAfter),
    },
  ].map((event) => ({ ...event, position: (event.at - TIMELINE_START) / (TIMELINE_END - TIMELINE_START) })),
  timelineNote:
    `Dates from NIST IR 8547, as encoded in the \`nist-default\` policy profile. On ${longDate(migration.statement.date)} NIST announced a revised, more aggressive timeline.` as Md,
};

// ---------------------------------------------------------- quickstart ---

const npmFiveMinutes = section(repo.npmReadme, "Protect an API in five minutes");
const towerStart = section(repo.towerReadme, "Five-minute start");
const towerCargoAdd = towerStart.text.match(/`(cargo add latticegate-tower[^`]*)`/)?.[1];
if (!towerCargoAdd)
  throw new Error("crates/tower/README.md: the five-minute start no longer names its cargo add command");

/** `tabs`: the step shows `code`, or, on the HTML page, the same example in every framework (protectTabs). */
export type QuickstartStep = { title: string; text?: Md; code: Code; tabs?: "protect" };
export type QuickstartTab = { id: string; label: string; steps: QuickstartStep[]; more: Md };

export const quickstart = {
  /** packages/latticegate/README.md, the first sentence of "Protect an API in five minutes". */
  intro: from(repo.npmReadme, (paragraphs(npmFiveMinutes)[0] ?? "").split(/(?<=\.)\s/)[0] ?? ""),
  tabs: [
    {
      id: "typescript",
      label: "TypeScript",
      steps: [
        {
          title: "Make the issuer's key, once",
          text: from(repo.npmReadme, paragraphStarting(npmFiveMinutes, "With the command-line tool")),
          code: code("sh", "latticegate keygen --out issuer.jwk"),
        },
        {
          title: "Issue tokens and publish the public key",
          code: code("ts", between(repo.issuerTs, "readme:start", "readme:end"), repo.issuerTs.path),
        },
        {
          title: "Accept nothing else at the API",
          code: code("ts", between(repo.honoTs, "readme:start", "readme:end"), repo.honoTs.path),
          tabs: "protect",
        },
      ],
      more: `A quick start for each: ${listJoin(frameworks.map(startLink))}. Every option: [the full guide](/docs/guides/javascript#protect-an-api-in-five-minutes).`,
    },
    {
      id: "rust",
      label: "Rust (axum)",
      steps: [
        { title: "Add the crate", code: code("sh", towerCargoAdd) },
        {
          title: "Put the layer in front of your routes",
          code: code("rust", repo.axumApiRs.text, repo.axumApiRs.path),
        },
      ],
      more: "The [axum quick start](/docs/start/axum) adds the test. Defaults, refusals and key rotation: [Rust: Tower and axum](/docs/guides/axum).",
    },
    {
      id: "cli",
      label: "Command line",
      steps: [
        {
          title: "Keys, tokens and the size check",
          code: code("sh", codeBlock(section(repo.readme, "Five minutes"), "**Command line**").code),
        },
      ],
      more: "Every command, with real output: [the command-line reference](/docs/reference/cli).",
    },
  ] satisfies QuickstartTab[],
  /** The whole tour as one program, verbatim. */
  tour: code("ts", repo.quickstartTs.text, repo.quickstartTs.path),
};

// ---------------------------------------------------------- what you get ---

const box = table(section(repo.readme, "What's in the box"));

export const pieces = {
  intro: "Every piece works on its own, and all of them share one version number." as Md,
  /** README.md, "What's in the box", row by row. */
  rows: box.rows.map(([name = "", text = ""]) => ({ name: from(repo.readme, name), text: from(repo.readme, text) })),
};

// ------------------------------------------------------------- checks ---

const shortVersion = table(section(repo.compliance, "The short version"));
const pathToClaims = listItems(section(repo.compliance, "The path to stronger claims"));
const reviewTable = table(section(repo.aiAssistance, "Human review status"));

const remedy = (keyword: RegExp): Md => {
  const step = pathToClaims.find((item) => keyword.test(item));
  if (!step) throw new Error(`docs/compliance.md: no step of "The path to stronger claims" matches ${keyword}`);
  return from(repo.compliance, step);
};

const pendingReview = reviewTable.rows.filter((row) => /pending/i.test(row[2] ?? "")).map((row) => row[0] ?? "");
const notYet = shortVersion.rows.filter((row) => /\bno\b/i.test(row[1] ?? ""));

export const checks = {
  intro:
    "Evidence that anyone can re-run comes first. Here is what has been checked, and, with the same weight, what has not happened yet." as Md,
  /** README.md "How it is checked", then the AI review from docs/ai-assistance.md in this site's words. */
  done: [
    ...listItems(section(repo.readme, "How it is checked")).map((item) => from(repo.readme, item)),
    "**Automated adversarial review:** independent AI agents with different briefs (conformance to the standard, side channels, robustness) went through each primitive, and their findings were fixed with regression tests. That is testing, not an audit.",
  ] as Md[],
  /** docs/ai-assistance.md "Human review status" and the "No" rows of docs/compliance.md, each with its next step. */
  notDone: [
    {
      statement: "Human line-by-line review of the primitives",
      answer: "Pending",
      detail: from(
        repo.aiAssistance,
        `Pending for ${listJoin(pendingReview.map((name) => name.replace(/`/g, "")))} ([status](ai-assistance.md#human-review-status)). It comes first: nothing else changes the maturity label until it is done.`,
      ),
      next: "",
    },
    ...notYet.map(([statement = "", answer = ""]) => ({
      statement: from(repo.compliance, statement),
      answer: answer.replace(/\*/g, ""),
      detail: "",
      next: remedy(/audit/i.test(statement) ? /audit/i : /cavp/i.test(statement) ? /cavp/i : /140-3/),
    })),
  ],
  closing:
    "The words this project does and does not use about itself, and the steps that would change each answer: [Compliance and claims](/docs/concepts/compliance)." as Md,
};

// --------------------------------------------------------- assistants ---

const entryPoints = table(repo.aiAssistants);
const mcpSection = section(repo.aiAssistants, "The MCP server");

export const assistants = {
  /** README.md, "Using latticegate with an AI assistant", first paragraph. */
  intro: from(repo.readme, paragraphs(section(repo.readme, "Using latticegate with an AI assistant"))[0] ?? ""),
  /** docs/ai-assistants.md, the entry-point table, and one row for this site. */
  rows: [
    ...entryPoints.rows.map(([entry = "", what = "", best = ""]) => ({
      entry: from(repo.aiAssistants, entry),
      what: from(repo.aiAssistants, what),
      best: from(repo.aiAssistants, best),
    })),
    {
      entry: "[`/index.md`](/index.md) and every `.md` page",
      what: "This site as Markdown: the landing page at `/index.md`, and each documentation page at its own address with `.md` added.",
      best: "Assistants that fetch a page and should not have to read HTML.",
    },
  ],
  mcp: code("sh", codeBlock(mcpSection).code),
};

// ------------------------------------------------------ before you adopt ---

const tour = section(repo.cliReadme, "Five-minute tour");

export const adopt = {
  /** README.md, the "Post-quantum tokens are big" callout. */
  size: from(repo.readme, callout(repo.readme, "tip", "Post-quantum tokens are big")),
  /** crates/cli/README.md, step 5 of the tour: real output. */
  doctor: code("console", codeBlock(tour, "**5. Check the size budget").code),
  doctorNote: from(repo.cliReadme, paragraphStarting(tour, "(Lines marked")),
  classicalIntro:
    "latticegate changes how your services sign and check tokens. After a migration, these are typically still classical:" as Md,
  /** skills/latticegate/SKILL.md, "Report honestly". */
  classical: listItems(section(repo.agentSkill, "Report honestly")).map((item) => from(repo.agentSkill, item)),
  /** packages/latticegate/README.md, the first point of "What this build does not protect against". */
  timing: from(repo.npmReadme, listItems(section(repo.npmReadme, "What this build does not protect against"))[0] ?? ""),
};

// ------------------------------------------------------------- roadmap ---

export const roadmap = {
  intro: from(repo.roadmap, paragraphs(repo.roadmap)[0] ?? ""),
  /** docs/roadmap.md, its section headings, in order. */
  items: headings(repo.roadmap, 2).map((title, index) => ({
    title,
    href: `/docs/project/roadmap#${githubSlug(title)}`,
    current: index === 0,
  })),
};

// -------------------------------------------------------- contributing ---

export const contributing = {
  intro: from(repo.contributing, paragraphs(repo.contributing)[0] ?? ""),
  /** CONTRIBUTING.md, "Where to start". */
  items: listItems(section(repo.contributing, "Where to start")).map((item) => from(repo.contributing, item)),
};
