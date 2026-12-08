// Writes the quick starts (/docs/start and /docs/start/<framework>) as
// Markdown at build time, from start.manifest.ts and the repository's own
// files. plugins/docs-content.ts renders them like every other document, so
// each gets its HTML page, its Markdown twin, its place in search and in the
// sidebar.
//
// Code comes only from tested files (plugins/tested-sources.ts), each marked
// `<!-- tested: <path> -->` as the package README marks its blocks; the
// install command is copied from the install instructions of the README it
// belongs to, marked `<!-- from: <path>#<section> -->`. What a refused
// request gets is the README's own table. Every link in copied text is
// rewritten to be relative to docs/start/, where the pages would be if they
// were files.

import { readFileSync } from "node:fs";
import { join, posix } from "node:path";
import { slug as githubSlug } from "github-slugger";
import type { Root as MdastRoot, RootContent } from "mdast";
import { toString as mdastToString } from "mdast-util-to-string";
import remarkGfm from "remark-gfm";
import remarkParse from "remark-parse";
import { unified } from "unified";
import { type Framework, frameworks, languages, providers, START_MANIFEST } from "../start.manifest.ts";
import { languageOf, shownText, testedBy } from "./tested-sources.ts";

const DIR = "docs/start";
/** The playground (src/routes/playground.tsx), linked from every quick start. */
const PLAYGROUND = "/playground";

export type StartPage = { slug: string; markdown: string; inputs: string[] };

const fail = (what: string): never => {
  throw new Error(`[start] ${what} (${START_MANIFEST})`);
};

/** A link target in `from` as a path relative to docs/start/. */
const relink = (markdown: string, from: string): string =>
  markdown.replace(/(!?\[[^\]]*\])\(([^)\s]+)\)/g, (match, label: string, target: string) => {
    if (/^[a-z][a-z0-9+.-]*:/i.test(target) || target.startsWith("/")) return match;
    const [path = "", fragment] = target.split("#");
    const resolved = path === "" ? from : posix.normalize(posix.join(posix.dirname(from), path));
    return `${label}(${posix.relative(DIR, resolved)}${fragment ? `#${fragment}` : ""})`;
  });

const parser = unified().use(remarkParse).use(remarkGfm);

/** The top-level blocks of a section of a Markdown file, with their source text. */
const sectionBlocks = (root: string, file: string, heading: string): { node: RootContent; raw: string }[] => {
  const text = readFileSync(join(root, file), "utf8");
  const tree = parser.parse(text) as MdastRoot;
  const start = tree.children.findIndex(
    (node) => node.type === "heading" && node.depth === 2 && mdastToString(node) === heading,
  );
  if (start < 0) fail(`${file} has no section "## ${heading}"`);
  const blocks: { node: RootContent; raw: string }[] = [];
  for (const node of tree.children.slice(start + 1)) {
    if (node.type === "heading" && node.depth <= 2) break;
    const raw = text.slice(node.position?.start.offset ?? 0, node.position?.end.offset ?? 0);
    blocks.push({ node, raw });
  }
  return blocks;
};

/** The install command of a language, verbatim from its README. */
export const installCommand = (root: string, language: Framework["language"]) => {
  const { file, heading, pattern } = languages[language].install;
  const raw = sectionBlocks(root, file, heading)
    .map((block) => block.raw)
    .join("\n\n");
  const command = pattern.exec(raw)?.[1] ?? fail(`${file}, "${heading}": no install command matching ${pattern}`);
  return { command, from: `${file}#${githubSlug(heading)}` };
};

/** What a refused request gets, verbatim from the README of a language. */
const refusal = (root: string, language: Framework["language"]) => {
  const { file, heading, from, blocks: count } = languages[language].refusal;
  const blocks = sectionBlocks(root, file, heading);
  const start = blocks.findIndex((block) => block.node.type === "paragraph" && block.raw.startsWith(from));
  if (start < 0) fail(`${file}, "${heading}": no paragraph starting "${from}"`);
  return blocks
    .slice(start, start + count)
    .map((block) => relink(block.raw, file))
    .join("\n\n");
};

const tested = (root: string, file: string) => {
  testedBy(root, file);
  const fence = languageOf(file);
  return `<!-- tested: ${posix.relative(DIR, file)} -->\n\`\`\`${fence}\n${shownText(root, file)}\n\`\`\``;
};

const link = (framework: Framework) => `[${framework.name}](${framework.id}.md)`;

const listJoin = (items: string[]) =>
  items.length <= 1 ? (items[0] ?? "") : `${items.slice(0, -1).join(", ")} and ${items.at(-1)}`;

const frameworkPage = (root: string, framework: Framework): StartPage => {
  const language = languages[framework.language];
  const install = installCommand(root, framework.language);
  const others = frameworks.filter((other) => other.id !== framework.id).map(link);
  const step = (title: string) => `## ${title}`;
  const tokensIntro =
    framework.language === "ts"
      ? "Your API accepts access tokens from one issuer: your own sign-in, or your identity provider through a token exchange at your edge. Choose yours."
      : "Your service accepts access tokens from one issuer: your own sign-in, or your identity provider through a token exchange at your edge. The issuer and the exchange below are services written with the npm package, in TypeScript; your axum service only verifies their tokens. In Rust, `AccessTokenIssuer` signs the same tokens ([Issue tokens](../../crates/tower/README.md#issue-tokens)).";
  const markdown = [
    `# ${framework.name} quick start`,
    "",
    `Protect a ${framework.name} API so that it accepts only post-quantum access tokens: ML-DSA signatures (FIPS 204) in JSON Web Tokens (RFC 9964). Install the package, choose where the tokens come from, protect a route, test it, and see what a refused request gets. New to post-quantum signatures? Start with [What changes for you](../what-changes.md).`,
    "",
    `The same quick start for ${listJoin(others)}.`,
    "",
    ...(framework.example ? [framework.example, ""] : []),
    step("1. Install, and make a signing key"),
    "",
    `<!-- from: ${posix.relative(DIR, install.from)} -->`,
    "```sh",
    install.command,
    "```",
    "",
    "Whoever signs your tokens in step 2 (your issuer, or the token exchange) needs an ML-DSA private key. Make it once with the [command-line tool](../../crates/cli/README.md): `latticegate keygen --out issuer.jwk` writes it to a file that only you can read. Move the file's content into your secret manager, as `ISSUER_PRIVATE_JWK` for an issuer or `EXCHANGE_PRIVATE_JWK` for an exchange, and delete the file: the private key never belongs in the repository or in a log.",
    "",
    step("2. Where the tokens come from"),
    "",
    tokensIntro,
    "",
    "<!-- choice: idp -->",
    "",
    ...providers.flatMap((provider) => [
      `<!-- option: ${provider.id} -->`,
      "",
      `### ${provider.title}`,
      "",
      provider.text,
      "",
      tested(root, provider.file),
      "",
      provider.after,
      "",
    ]),
    "<!-- /choice -->",
    "",
    step("3. Protect a route"),
    "",
    framework.protect.text,
    "",
    tested(root, framework.protect.file),
    "",
    step("4. Test it"),
    "",
    framework.test.text,
    "",
    tested(root, framework.test.file),
    "",
    step("5. What a refused request gets"),
    "",
    refusal(root, framework.language),
    "",
    "## Read on",
    "",
    ...language.next.map((item) => `- ${item}`),
    `- [Token playground](${PLAYGROUND}): paste a token your API refused, or make a throwaway one, and see what is in it, whether it verifies and where it fits, in your browser.`,
    "",
  ].join("\n");
  return {
    slug: `start/${framework.id}`,
    markdown,
    inputs: [
      START_MANIFEST,
      framework.protect.file,
      framework.test.file,
      ...providers.map((provider) => provider.file),
      language.install.file,
      language.refusal.file,
    ],
  };
};

const indexPage = (): StartPage => {
  const markdown = [
    "# Choose your stack",
    "",
    "A quick start for each framework: install the package, choose where the tokens come from, protect a route, test it, and see what a refused request gets. Each one shows your own sign-in, and Clerk, Auth0, Supabase, Better Auth or any OpenID Connect provider through a token exchange.",
    "",
    "## Frameworks",
    "",
    ...frameworks.map(
      (framework) =>
        `- ${link(framework)}: \`${framework.package}\`${framework.language === "ts" ? "" : ` (${languages[framework.language].label})`}`,
    ),
    "",
    "Anything else that hands you a `Request`, a Node.js request or a header object (Cloudflare Workers, Bun, Deno, SvelteKit, React Router, Astro, Nuxt, Next.js): [Protect an API in any framework](../recipes/any-framework.md).",
    "",
    "## New to post-quantum signatures?",
    "",
    "[What changes for you](../what-changes.md): bigger tokens, bigger keys, and nothing else in your code.",
    "",
    `To see one, make a throwaway ML-DSA token in the [token playground](${PLAYGROUND}): it shows what is inside, whether it verifies and where it fits, in your browser.`,
    "",
  ].join("\n");
  return { slug: "start", markdown, inputs: [START_MANIFEST] };
};

/** Every generated page, by slug. A file that is not tested, or a source that moved, fails here. */
export const buildStartPages = (root: string): Map<string, StartPage> => {
  const ids = new Set<string>();
  for (const item of [...frameworks, ...providers]) {
    if (!/^[a-z0-9-]+$/.test(item.id)) fail(`id "${item.id}": use lower-case letters, digits and hyphens`);
  }
  for (const framework of frameworks) {
    if (ids.has(framework.id)) fail(`framework "${framework.id}" is listed twice`);
    ids.add(framework.id);
    if (
      languageOf(framework.protect.file) !== framework.language ||
      languageOf(framework.test.file) !== framework.language
    ) {
      fail(`${framework.id}: its files are not in its language (${framework.language})`);
    }
  }
  const pages = [indexPage(), ...frameworks.map((framework) => frameworkPage(root, framework))];
  return new Map(pages.map((page) => [page.slug, page]));
};

/**
 * The examples that are the same for several frameworks: each framework's
 * protected route, and each one's test. A code block of a documentation page
 * that shows one member gets tabs for the others of its language.
 */
export const exampleFamilies = (): { name: string; members: { framework: Framework; file: string }[] }[] => {
  const families: { name: string; members: { framework: Framework; file: string }[] }[] = [];
  for (const language of Object.keys(languages) as Framework["language"][]) {
    const of = frameworks.filter((framework) => framework.language === language);
    families.push({
      name: `protect-${language}`,
      members: of.map((framework) => ({ framework, file: framework.protect.file })),
    });
    families.push({
      name: `test-${language}`,
      members: of.map((framework) => ({ framework, file: framework.test.file })),
    });
  }
  return families.filter((family) => family.members.length > 1);
};
