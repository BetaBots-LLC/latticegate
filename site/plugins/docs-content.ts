// Builds the documentation from the repository's own Markdown at build time.
//
// For every entry of docs.manifest.ts it reads the source file (a missing or
// empty file fails the build), strips the front matter (its `title` is used),
// rewrites relative links (to /docs routes for published documents, to
// GitHub for everything else; a link to a path that does not exist fails the
// build), renders callouts, heading anchors and syntax highlighting, and
// produces a Markdown twin with absolute links. Nothing here runs in the
// browser: the results reach the site through three virtual modules and one
// emitted file.
//
//   virtual:docs/pages   server only: each page's rendered tree, table of
//                        contents, description, twin and metadata
//   virtual:docs/nav     the sidebar: groups, titles, routes (small; used in
//                        the browser by the navigation sheet and search)
//   virtual:docs/search  server only: the search documents, also emitted as
//                        /search-index.json (fetched when search first opens)

import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, posix } from "node:path";
import { fileURLToPath } from "node:url";
import type { Element, ElementContent, Root as HastRoot } from "hast";
import { toString as hastToString } from "hast-util-to-string";
import type { Blockquote, Heading, Link, Root as MdastRoot, Paragraph, Text } from "mdast";
import { toString as mdastToString } from "mdast-util-to-string";
import rehypeHighlight from "rehype-highlight";
import rehypeSlug from "rehype-slug";
import remarkFrontmatter from "remark-frontmatter";
import remarkGfm from "remark-gfm";
import remarkParse from "remark-parse";
import remarkRehype from "remark-rehype";
import remarkStringify from "remark-stringify";
import { unified } from "unified";
import { visit } from "unist-util-visit";
import type { Plugin } from "vite";
import { parse as parseYaml } from "yaml";
import { type DocsEntry, docsManifest, unpublished } from "../docs.manifest.ts";

const ROOT = fileURLToPath(new URL("../../", import.meta.url));
const REPOSITORY = "https://github.com/BetaBots-LLC/latticegate";
const SERVED_HERE: Record<string, string> = { "llms.txt": "/llms.txt", "llms-full.txt": "/llms-full.txt" };
const CALLOUT_KINDS = ["note", "tip", "info", "important", "warning", "caution", "danger"] as const;

export type TocEntry = { depth: 2 | 3; id: string; text: string };
export type NavEntry = { title: string; href: string; slug: string; source: string; section?: string };
export type NavGroup = { title: string; entries: NavEntry[] };
export type DocPage = NavEntry & {
  group: string;
  description: string;
  editUrl: string;
  sourceUrl: string;
  lastUpdated?: string;
  toc: TocEntry[];
  tree: HastRoot;
  markdown: string;
  prev?: NavEntry;
  next?: NavEntry;
};
export type SearchDocument = { id: string; page: string; heading: string; url: string; text: string };

const docHref = (slug: string) => (slug === "" ? "/docs" : `/docs/${slug}`);
const twinHref = (slug: string) => `${docHref(slug)}.md`;

const fail = (source: string, message: string): never => {
  throw new Error(`[docs] ${source}: ${message}`);
};

/** The date of the last commit that touched a file, when git can say. */
const lastCommitDate = (source: string): string | undefined => {
  try {
    const out = execFileSync("git", ["log", "-1", "--format=%cs", "--", source], { cwd: ROOT, encoding: "utf8" });
    return out.trim() || undefined;
  } catch {
    return undefined;
  }
};

const listMarkdown = (directory: string): string[] =>
  readdirSync(join(ROOT, directory), { withFileTypes: true }).flatMap((dirent) => {
    const path = posix.join(directory, dirent.name);
    if (dirent.isDirectory()) return listMarkdown(path);
    return dirent.name.endsWith(".md") ? [path] : [];
  });

/** A plain-text summary under 160 characters: whole sentences where they fit. */
export const summarise = (text: string, limit = 158): string => {
  const clean = text.replace(/\s+/g, " ").trim();
  if (clean.length <= limit) return clean;
  const sentences = clean.split(/(?<=[.!?])\s+(?=[A-Z0-9"'`(])/);
  let out = "";
  for (const sentence of sentences) {
    const candidate = out === "" ? sentence : `${out} ${sentence}`;
    if (candidate.length > limit) break;
    out = candidate;
  }
  if (out.length >= 60) return out;
  const cut = clean.slice(0, limit - 1);
  return `${cut.slice(0, cut.lastIndexOf(" ")).replace(/[,;:(\s]+$/, "")}…`;
};

type Resolved = { kind: "doc"; slug: string; fragment?: string } | { kind: "url"; url: string };

const buildResolver = (sources: Map<string, DocsEntry>) => {
  const docForPath = (path: string): DocsEntry | undefined => {
    const clean = path.replace(/\/$/, "");
    return sources.get(clean) ?? sources.get(posix.join(clean, "README.md"));
  };
  return (target: string, from: string): Resolved => {
    if (/^[a-z][a-z0-9+.-]*:/i.test(target) || target.startsWith("//")) return { kind: "url", url: target };
    const [pathPart = "", fragment] = target.split("#");
    if (pathPart === "") {
      const self = sources.get(from);
      return self ? { kind: "doc", slug: self.slug, fragment } : fail(from, `cannot resolve "${target}"`);
    }
    const resolved = posix.normalize(posix.join(posix.dirname(from), decodeURIComponent(pathPart)));
    if (resolved.startsWith("..")) return fail(from, `link "${target}" leaves the repository`);
    const served = SERVED_HERE[resolved];
    if (served) return { kind: "url", url: fragment ? `${served}#${fragment}` : served };
    const doc = docForPath(resolved);
    if (doc) return { kind: "doc", slug: doc.slug, fragment };
    const absolute = join(ROOT, resolved);
    if (!existsSync(absolute)) return fail(from, `link "${target}" points at ${resolved}, which does not exist`);
    const kind = statSync(absolute).isDirectory() ? "tree" : "blob";
    const url = `${REPOSITORY}/${kind}/main/${resolved.replace(/\/$/, "")}${fragment ? `#${fragment}` : ""}`;
    return { kind: "url", url };
  };
};

/** `> [!warning] Title` blockquotes, recognised by their first text. */
const calloutOf = (node: Blockquote): { kind: string; title: string } | undefined => {
  const first = node.children[0];
  if (first?.type !== "paragraph") return undefined;
  const text = first.children[0];
  if (text?.type !== "text") return undefined;
  const match = /^\[!(\w+)\][+-]?[ \t]*([^\n]*)/.exec(text.value);
  if (!match?.[1]) return undefined;
  const kind = match[1].toLowerCase();
  if (!(CALLOUT_KINDS as readonly string[]).includes(kind)) return undefined;
  return { kind, title: match[2]?.trim() ?? "" };
};

const markCallouts = (tree: MdastRoot) => {
  visit(tree, "blockquote", (node: Blockquote) => {
    const callout = calloutOf(node);
    if (!callout) return;
    const paragraph = node.children[0] as Paragraph;
    const text = paragraph.children[0] as Text;
    // The title line is the marker's own line; the rest of the paragraph is body.
    const rest = text.value.replace(/^\[!\w+\][+-]?[^\n]*\n?/, "");
    if (rest === "") paragraph.children.shift();
    else text.value = rest;
    if (paragraph.children.length === 0) node.children.shift();
    node.data = { hName: "callout", hProperties: { kind: callout.kind, title: callout.title } };
  });
};

const rewriteLinks = (
  tree: MdastRoot,
  from: string,
  resolve: ReturnType<typeof buildResolver>,
  mode: "site" | "twin",
  siteUrl: string,
) => {
  const rewrite = (url: string) => {
    const resolved = resolve(url, from);
    if (resolved.kind === "url")
      return mode === "twin" && resolved.url.startsWith("/") ? `${siteUrl}${resolved.url}` : resolved.url;
    const base = mode === "twin" ? `${siteUrl}${twinHref(resolved.slug)}` : docHref(resolved.slug);
    return resolved.fragment ? `${base}#${resolved.fragment}` : base;
  };
  visit(tree, (node) => {
    if (node.type === "link" || node.type === "definition") {
      const link = node as Link;
      link.url = rewrite(link.url);
    }
  });
};

/**
 * Links to a developer's own machine (http://localhost:3030 in the example's
 * README) are instructions, not destinations; on a public site they become
 * plain text.
 */
const unlinkLocalhost = (tree: MdastRoot) => {
  visit(tree, "link", (node: Link, index, parent) => {
    if (!parent || index === undefined || !/^https?:\/\/(localhost|127\.0\.0\.1)\b/.test(node.url)) return;
    parent.children.splice(index, 1, ...node.children);
    return index;
  });
};

/** Mermaid stays a labelled code block; GitHub renders it on the source page. */
const markDiagrams = () => (tree: HastRoot) => {
  visit(tree, "element", (node: Element) => {
    if (node.tagName !== "pre") return;
    const code = node.children[0];
    if (code?.type !== "element" || code.tagName !== "code") return;
    const classes = (code.properties.className as string[] | undefined) ?? [];
    const language = classes.find((c) => c.startsWith("language-"))?.slice("language-".length);
    node.properties = { ...node.properties, dataLanguage: language ?? "text" };
  });
};

const stripPositions = (tree: HastRoot) => {
  visit(tree, (node) => {
    delete (node as { position?: unknown }).position;
  });
};

const tocOf = (tree: HastRoot): TocEntry[] => {
  const toc: TocEntry[] = [];
  visit(tree, "element", (node: Element) => {
    if ((node.tagName === "h2" || node.tagName === "h3") && typeof node.properties.id === "string") {
      toc.push({ depth: node.tagName === "h2" ? 2 : 3, id: node.properties.id, text: hastToString(node) });
    }
  });
  return toc;
};

/** Sections of a page for search: the intro, then one per h2/h3. */
const searchDocumentsOf = (tree: HastRoot, page: NavEntry): SearchDocument[] => {
  const docs: SearchDocument[] = [{ id: page.href, page: page.title, heading: "", url: page.href, text: "" }];
  for (const node of tree.children as ElementContent[]) {
    if (node.type !== "element") continue;
    if ((node.tagName === "h2" || node.tagName === "h3") && typeof node.properties.id === "string") {
      const id = node.properties.id;
      docs.push({
        id: `${page.href}#${id}`,
        page: page.title,
        heading: hastToString(node),
        url: `${page.href}#${id}`,
        text: "",
      });
      continue;
    }
    if (node.tagName === "pre") continue;
    const current = docs.at(-1);
    if (current) current.text += ` ${hastToString(node)}`;
  }
  return docs.map((doc) => ({ ...doc, text: doc.text.replace(/\s+/g, " ").trim().slice(0, 1200) }));
};

const titleOf = (tree: MdastRoot, entry: DocsEntry): { title: string; frontTitle?: string; h1?: string } => {
  const front = tree.children.find((node) => node.type === "yaml");
  const frontTitle =
    front && "value" in front ? (parseYaml(front.value) as { title?: unknown } | null)?.title : undefined;
  const h1 = tree.children.find((node): node is Heading => node.type === "heading" && node.depth === 1);
  const title =
    entry.title ?? (typeof frontTitle === "string" ? frontTitle : undefined) ?? (h1 ? mdastToString(h1) : undefined);
  return title
    ? {
        title,
        frontTitle: typeof frontTitle === "string" ? frontTitle : undefined,
        h1: h1 ? mdastToString(h1) : undefined,
      }
    : fail(entry.source, "no title: give it one in docs.manifest.ts");
};

/** The opening prose of a page (paragraphs and lists, not callouts), summarised. */
const descriptionOf = (tree: MdastRoot, entry: DocsEntry): string => {
  let text = "";
  for (const node of tree.children) {
    if (text.length >= 110) break;
    if (node.type === "paragraph" || node.type === "list") text += ` ${mdastToString(node)}`;
    else if (node.type === "heading" && text !== "") break;
  }
  return text.trim() ? summarise(text) : fail(entry.source, "no paragraph to describe the page");
};

export type Built = { pages: DocPage[]; nav: NavGroup[]; search: SearchDocument[]; warnings: string[] };

export const buildDocs = (siteUrl: string): Built => {
  const warnings: string[] = [];
  const entries = docsManifest.flatMap((group) => group.entries.map((entry) => ({ ...entry, group: group.title })));
  const sources = new Map(entries.map((entry) => [entry.source, entry]));
  const slugs = new Set<string>();
  for (const entry of entries) {
    if (slugs.has(entry.slug)) fail(entry.source, `slug "${entry.slug}" is used twice in docs.manifest.ts`);
    slugs.add(entry.slug);
  }
  for (const path of listMarkdown("docs")) {
    if (!sources.has(path) && !unpublished.some((prefix) => path.startsWith(prefix))) {
      fail(
        path,
        "is in no group of site/docs.manifest.ts: add it to a group there to publish it on the website, or to `unpublished` to leave it out",
      );
    }
  }
  const resolve = buildResolver(sources);
  const parser = unified().use(remarkParse).use(remarkFrontmatter, ["yaml"]).use(remarkGfm);
  const stringify = unified()
    .use(remarkStringify, { bullet: "-", fences: true, rule: "-" })
    .use(remarkGfm, { tablePipeAlign: false })
    .use(remarkFrontmatter, ["yaml"]);
  const toHast = unified()
    .use(remarkRehype)
    .use(rehypeSlug)
    .use(rehypeHighlight, {
      detect: false,
      plainText: ["mermaid", "text", "txt", "plain"],
      aliases: { ini: ["toml"], shell: ["console"] },
    })
    .use(markDiagrams);

  const pages: DocPage[] = entries.map((entry) => {
    const absolute = join(ROOT, entry.source);
    if (!existsSync(absolute)) fail(entry.source, "is listed in docs.manifest.ts but does not exist");
    const text = readFileSync(absolute, "utf8");
    if (text.trim() === "") fail(entry.source, "is empty");
    const tree = parser.parse(text) as MdastRoot;
    const { title } = titleOf(tree, entry);
    // The page renders its title as the one h1; further h1s become h2s.
    tree.children = tree.children.filter((node) => node.type !== "yaml");
    const firstH1 = tree.children.findIndex((node) => node.type === "heading" && node.depth === 1);
    if (firstH1 >= 0) tree.children.splice(firstH1, 1);
    visit(tree, "heading", (node: Heading) => {
      if (node.depth === 1) node.depth = 2;
    });
    const description = descriptionOf(tree, entry);

    const twinTree = structuredClone(tree);
    rewriteLinks(twinTree, entry.source, resolve, "twin", siteUrl);
    const sourceUrl = `${REPOSITORY}/blob/main/${entry.source}`;
    const markdown = [
      `<!-- ${siteUrl}${docHref(entry.slug)} · source: ${sourceUrl} -->`,
      "",
      `# ${title}`,
      "",
      // remark-stringify escapes the callout marker; the twin keeps the source syntax.
      String(stringify.stringify(twinTree)).trim().replaceAll("\\[!", "[!"),
      "",
    ].join("\n");

    rewriteLinks(tree, entry.source, resolve, "site", siteUrl);
    unlinkLocalhost(tree);
    markCallouts(tree);
    const hast = toHast.runSync(tree) as HastRoot;
    stripPositions(hast);

    return {
      title,
      slug: entry.slug,
      href: docHref(entry.slug),
      section: entry.section,
      group: entry.group,
      source: entry.source,
      description,
      editUrl: `${REPOSITORY}/edit/main/${entry.source}`,
      sourceUrl,
      lastUpdated: lastCommitDate(entry.source),
      toc: tocOf(hast),
      tree: hast,
      markdown,
    };
  });

  const navEntry = (page: DocPage): NavEntry => ({
    title: page.title,
    href: page.href,
    slug: page.slug,
    source: page.source,
    ...(page.section ? { section: page.section } : {}),
  });
  pages.forEach((page, index) => {
    const prev = pages[index - 1];
    const next = pages[index + 1];
    if (prev) page.prev = navEntry(prev);
    if (next) page.next = navEntry(next);
  });

  // Fragments into other pages must name a heading that exists there.
  const anchors = new Map(pages.map((page) => [page.href, new Set(page.toc.map((t) => t.id))]));
  for (const page of pages) {
    visit(page.tree, "element", (node: Element) => {
      if (node.tagName !== "a" || typeof node.properties.href !== "string") return;
      const [path = "", fragment] = node.properties.href.split("#");
      if (!fragment || !path.startsWith("/docs")) return;
      const ids = anchors.get(path);
      if (ids && !ids.has(fragment) && !hastHasId(pages.find((p) => p.href === path)?.tree, fragment)) {
        warnings.push(`${page.source}: link to ${path}#${fragment}: no heading with that anchor`);
      }
    });
  }

  const nav: NavGroup[] = docsManifest.map((group) => ({
    title: group.title,
    entries: pages.filter((page) => page.group === group.title).map(navEntry),
  }));
  const search = pages.flatMap((page) => searchDocumentsOf(page.tree, navEntry(page)));
  return { pages, nav, search, warnings };
};

const hastHasId = (tree: HastRoot | undefined, id: string): boolean => {
  let found = false;
  if (tree) {
    visit(tree, "element", (node: Element) => {
      if (node.properties.id === id) found = true;
    });
  }
  return found;
};

export const docsContent = ({ siteUrl, initial }: { siteUrl: string; initial?: Built }): Plugin => {
  let built: Built | undefined = initial;
  let warned = false;
  const get = () => {
    built ??= buildDocs(siteUrl);
    if (!warned) {
      for (const warning of built.warnings) console.warn(`[docs] warning: ${warning}`);
      warned = true;
    }
    return built;
  };
  const ids = { pages: "virtual:docs/pages", nav: "virtual:docs/nav", search: "virtual:docs/search" };
  const resolved = (id: string) => `\0${id}`;
  return {
    name: "latticegate-site:docs-content",
    resolveId(id) {
      return Object.values(ids).includes(id) ? resolved(id) : undefined;
    },
    load(id) {
      if (!id.startsWith("\0virtual:docs/")) return undefined;
      const { pages, nav, search } = get();
      for (const page of pages) this.addWatchFile(join(ROOT, page.source));
      this.addWatchFile(fileURLToPath(new URL("../docs.manifest.ts", import.meta.url)));
      if (id === resolved(ids.nav)) {
        const pkg = join(ROOT, "packages/latticegate/package.json");
        this.addWatchFile(pkg);
        const { version } = JSON.parse(readFileSync(pkg, "utf8")) as { version: string };
        return `export const nav = ${JSON.stringify(nav)};\nexport const version = ${JSON.stringify(version)};`;
      }
      if (this.environment.name === "client") {
        this.error(
          `${id.slice(1)} is server-only, but the client bundle imports it. Read it through createServerOnlyFn.`,
        );
      }
      if (id === resolved(ids.search)) return `export const search = ${JSON.stringify(search)};`;
      return `export const pages = ${JSON.stringify(pages)};`;
    },
    configureServer(server) {
      server.watcher.on("change", (file) => {
        if (file.endsWith(".md") || file.endsWith("docs.manifest.ts")) {
          built = undefined;
          warned = false;
        }
      });
      server.middlewares.use((request, response, next) => {
        if (request.url?.split("?")[0] !== "/search-index.json") return next();
        response.setHeader("Content-Type", "application/json; charset=utf-8");
        response.end(JSON.stringify(get().search));
      });
    },
    generateBundle() {
      if (this.environment.name !== "client") return;
      this.emitFile({ type: "asset", fileName: "search-index.json", source: JSON.stringify(get().search) });
    },
  };
};
