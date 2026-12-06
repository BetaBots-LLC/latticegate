// Reading the repository's Markdown: sections, paragraphs, lists, tables and
// code blocks (through marked's lexer), links resolved for this site, and
// inline Markdown rendered to HTML or plain text. Every lookup that finds
// nothing throws, naming the file and what was expected, so that a changed
// document fails the build instead of leaving a gap on the page.

import { nav } from "virtual:docs/nav";
import { marked, type Token, type Tokens } from "marked";
import { REPOSITORY, repoUrl, SERVED_HERE } from "~/site";
import type { RepoFile } from "./repository";

const fail = (file: RepoFile, what: string): never => {
  throw new Error(`${file.path}: ${what} not found. The site imports it at build time; update src/content to match.`);
};

const HEADING = /^(#{1,6})\s+(.*?)\s*#*\s*$/;
const FENCE = /^\s*(```|~~~)/;

/** Headings of a document at one depth, outside code fences. */
export const headings = (file: RepoFile, depth: number): string[] => {
  let inFence = false;
  const found: string[] = [];
  for (const line of file.text.split("\n")) {
    if (FENCE.test(line)) inFence = !inFence;
    const match = inFence ? null : HEADING.exec(line);
    if (match?.[1]?.length === depth && match[2]) found.push(match[2]);
  }
  return found;
};

/** The text under a heading, up to the next heading of the same or a higher level. */
export const section = (file: RepoFile, heading: string, depth = 2): RepoFile => {
  const lines = file.text.split("\n");
  let inFence = false;
  let start = -1;
  let end = lines.length;
  for (const [index, line] of lines.entries()) {
    if (FENCE.test(line)) inFence = !inFence;
    const match = inFence ? null : HEADING.exec(line);
    if (!match?.[1]) continue;
    if (start < 0 && match[1].length === depth && match[2] === heading) {
      start = index;
    } else if (start >= 0 && match[1].length <= depth) {
      end = index;
      break;
    }
  }
  if (start < 0) fail(file, `the heading "${"#".repeat(depth)} ${heading}"`);
  return { path: file.path, text: lines.slice(start + 1, end).join("\n") };
};

const tokens = (file: RepoFile): Token[] => marked.lexer(file.text).filter((token) => token.type !== "space");

const flatten = (text: string) => text.replace(/\s*\n\s*/g, " ").trim();

/** The paragraphs of a document, each on one line. */
export const paragraphs = (file: RepoFile): string[] =>
  tokens(file)
    .filter((token): token is Tokens.Paragraph => token.type === "paragraph")
    .map((token) => flatten(token.text));

/** The first paragraph that starts with `prefix`. */
export const paragraphStarting = (file: RepoFile, prefix: string): string =>
  paragraphs(file).find((text) => text.startsWith(prefix)) ?? fail(file, `a paragraph starting "${prefix}"`);

/** The items of the n-th list of a document, each on one line. */
export const listItems = (file: RepoFile, index = 0): string[] => {
  const list = tokens(file).filter((token): token is Tokens.List => token.type === "list")[index];
  return list ? list.items.map((item) => flatten(item.text)) : fail(file, `list number ${index + 1}`);
};

/** The n-th table of a document. */
export const table = (file: RepoFile, index = 0): { header: string[]; rows: string[][] } => {
  const found = tokens(file).filter((token): token is Tokens.Table => token.type === "table")[index];
  if (!found) return fail(file, `table number ${index + 1}`);
  return {
    header: found.header.map((cell) => flatten(cell.text)),
    rows: found.rows.map((row) => row.map((cell) => flatten(cell.text))),
  };
};

/** The first code block after the paragraph that contains `marker` (or the first code block). */
export const codeBlock = (file: RepoFile, marker?: string): { lang: string; code: string } => {
  const all = tokens(file);
  const from = marker === undefined ? 0 : all.findIndex((t) => t.type === "paragraph" && t.raw.includes(marker));
  if (from < 0) return fail(file, `a paragraph containing "${marker}"`);
  const code = all.slice(from).find((token): token is Tokens.Code => token.type === "code");
  return code ? { lang: code.lang ?? "", code: code.text } : fail(file, `a code block after "${marker}"`);
};

/** The body of a callout (`> [!tip] Title`), without its title line, on one line. */
export const callout = (file: RepoFile, kind: string, title: string): string => {
  const quote = tokens(file).find(
    (token): token is Tokens.Blockquote =>
      token.type === "blockquote" && token.text.trimStart().startsWith(`[!${kind}] ${title}`),
  );
  return quote ? flatten(quote.text.split("\n").slice(1).join("\n")) : fail(file, `the callout "[!${kind}] ${title}"`);
};

/** The text between two marker lines of a source file (exclusive). */
export const between = (file: RepoFile, startMarker: string, endMarker: string): string => {
  const lines = file.text.split("\n");
  const start = lines.findIndex((line) => line.includes(startMarker));
  const end = lines.findIndex((line, index) => index > start && line.includes(endMarker));
  if (start < 0 || end < 0) return fail(file, `the markers "${startMarker}" and "${endMarker}"`);
  return lines.slice(start + 1, end).join("\n");
};

const posixJoin = (from: string, target: string) => {
  const parts = from.split("/").slice(0, -1);
  for (const segment of target.split("/")) {
    if (segment === "..") parts.pop();
    else if (segment !== "." && segment !== "") parts.push(segment);
  }
  return parts.join("/") + (target.endsWith("/") ? "/" : "");
};

const published = new Map(nav.flatMap((group) => group.entries).map((entry) => [entry.source, entry.href]));

/** The /docs route of a repository file (or of a directory's README), if it is published. */
export const docsRoute = (path: string): string | undefined => {
  const clean = path.replace(/\/$/, "");
  return published.get(clean) ?? published.get(`${clean}/README.md`);
};

/** Where a link in a repository file points, from this site. */
export const resolveLink = (target: string, fromPath: string): string => {
  if (/^[a-z][a-z0-9+.-]*:/i.test(target)) return target;
  const [path = "", fragment] = target.split("#");
  const resolved = path === "" ? fromPath : posixJoin(fromPath, path);
  const local = SERVED_HERE[resolved] ?? docsRoute(resolved);
  if (local) return fragment ? `${local}#${fragment}` : local;
  return repoUrl(fragment ? `${resolved}#${fragment}` : resolved);
};

/** Markdown from a repository file with every relative link made absolute. */
export const absolutize = (markdown: string, fromPath: string): string =>
  markdown.replace(
    /(!?\[[^\]]*\])\(([^)\s]+)\)/g,
    (_match, label: string, target: string) => `${label}(${resolveLink(target, fromPath)})`,
  );

/** Inline Markdown as HTML. */
export const inlineHtml = (markdown: string): string => {
  const html = marked.parseInline(markdown, { async: false, gfm: true });
  if (typeof html !== "string") throw new Error("marked returned a Promise for synchronous inline Markdown");
  return html;
};

const ENTITIES: Record<string, string> = { "&amp;": "&", "&lt;": "<", "&gt;": ">", "&quot;": '"', "&#39;": "'" };

/** Inline Markdown as plain text (for JSON-LD and meta tags). */
export const plainText = (markdown: string): string =>
  inlineHtml(markdown)
    .replace(/<[^>]+>/g, "")
    .replace(/&(amp|lt|gt|quot|#39);/g, (entity) => ENTITIES[entity] ?? entity)
    .replace(/\s+/g, " ")
    .trim();

export const repositoryUrl = REPOSITORY;
