// Checks the prerendered site in .output/public. Run after `pnpm build`
// (`pnpm test` does both). Exits 1 if any check fails; prints every
// occurrence of a word that AGENTS.md rule 1 restricts, with its sentence,
// so that a person can confirm each one is a negation, a question or a
// quotation of policy.
//
//   SITE_URL   the origin the build used (default https://latticegate.dev)

import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";
import { parseHTML } from "linkedom";
import { docsManifest } from "../docs.manifest.ts";
import { resolveSiteUrl } from "../plugins/site-env.ts";
import { installCommand } from "../plugins/start-pages.ts";
import { shownText, testedBy } from "../plugins/tested-sources.ts";
import { headerPolicy, headerPolicyFor, inlineScripts, pageAllowances, sha256 } from "../src/lib/csp.ts";
import { frameworks, languages, providers } from "../start.manifest.ts";
import { sourceToRegExp } from "./lib/vercel-source.ts";
import { vercelJson } from "./vercel-json.ts";

const SITE = fileURLToPath(new URL("../", import.meta.url));
const ROOT = fileURLToPath(new URL("../../", import.meta.url));
const PUBLIC = join(SITE, ".output/public");
const SITE_URL = resolveSiteUrl(true);
const REPOSITORY = "https://github.com/BetaBots-LLC/latticegate";

const failures: string[] = [];
const notes: string[] = [];
const fail = (message: string) => failures.push(message);
const check = (condition: unknown, message: string) => {
  if (!condition) fail(message);
};

if (!existsSync(PUBLIC)) {
  console.error("No .output/public: run `pnpm build` first.");
  process.exit(1);
}

const walk = (directory: string): string[] =>
  readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    const path = join(directory, entry.name);
    return entry.isDirectory() ? walk(path) : [path];
  });
const files = walk(PUBLIC).map((path) => `/${relative(PUBLIC, path).split("\\").join("/")}`);
const fileSet = new Set(files);
const read = (path: string) => readFileSync(join(PUBLIC, path.slice(1)), "utf8");
const exists = (path: string) => fileSet.has(path);

/** The URL path a file is served at (clean URLs: /x.html is served as /x). */
const urlOf = (file: string) => (file === "/index.html" ? "/" : file.endsWith(".html") ? file.slice(0, -5) : file);
/** The file a URL path is served from, if any. */
const fileFor = (path: string): string | undefined => {
  if (path === "/") return "/index.html";
  if (exists(path)) return path;
  if (exists(`${path}.html`)) return `${path}.html`;
  return undefined;
};

const BLOCKS = new Set([
  "P",
  "LI",
  "TR",
  "H1",
  "H2",
  "H3",
  "H4",
  "H5",
  "H6",
  "DT",
  "DD",
  "FIGCAPTION",
  "SUMMARY",
  "BLOCKQUOTE",
  "PRE",
  "CAPTION",
  "DIV",
  "SECTION",
  "ARTICLE",
  "ASIDE",
  "HEADER",
  "FOOTER",
  "NAV",
  "UL",
  "OL",
  "TABLE",
  "MAIN",
  "BUTTON",
  "A",
]);
/** The page's text, block by block; for claims, only <main>'s prose (no navigation, no code). */
const textUnits = (document: Document, proseOnly = true): string[] => {
  const out: string[] = [];
  let current = "";
  const skipped = proseOnly
    ? ["SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE", "NAV", "PRE", "CODE"]
    : ["SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE"];
  const visit = (node: Node) => {
    if (node.nodeType === 3) current += node.textContent ?? "";
    if (node.nodeType !== 1) return;
    const element = node as Element;
    if (skipped.includes(element.tagName)) return;
    const block = BLOCKS.has(element.tagName) && element.tagName !== "A";
    if (block && current.trim()) {
      out.push(current);
      current = "";
    }
    for (const child of element.childNodes) visit(child);
    if (element.tagName === "TD" || element.tagName === "TH") current += " | ";
    if (block && current.trim()) {
      out.push(current);
      current = "";
    }
  };
  const root = proseOnly ? (document.querySelector("main") ?? document.body) : document.body;
  if (root) visit(root);
  if (current.trim()) out.push(current);
  return out.map((unit) => unit.replace(/\s+/g, " ").trim()).filter(Boolean);
};

const htmlFiles = files.filter((file) => file.endsWith(".html"));
const pages = new Map(htmlFiles.map((file) => [urlOf(file), parseHTML(read(file)).document]));
const docsPaths = docsManifest.flatMap((group) =>
  group.entries.map((entry) => (entry.slug ? `/docs/${entry.slug}` : "/docs")),
);
const sitePages = ["/", "/privacy", "/terms", "/contact"];
const PLAYGROUND = "/playground";
const authored = new Set([...sitePages, PLAYGROUND, "/404"]);

// ------------------------------------------------------- every page ---

const expectedLd = (path: string): string[] => {
  if (path === "/") return ["WebSite", "Organization", "SoftwareSourceCode", "FAQPage"];
  if (docsPaths.includes(path)) return ["TechArticle", "BreadcrumbList"];
  return [];
};

const ids = new Map<string, Set<string>>();
for (const [path, document] of pages) {
  ids.set(path, new Set([...document.querySelectorAll("[id]")].map((element) => element.getAttribute("id") ?? "")));
}

const externalLinks = new Set<string>();
for (const [path, document] of pages) {
  const where = `${path}:`;
  const h1s = document.querySelectorAll("h1");
  check(h1s.length === 1, `${where} has ${h1s.length} <h1> elements, expected exactly one`);
  check(document.documentElement.getAttribute("lang") === "en", `${where} <html> has no lang="en"`);
  const title = document.querySelector("title")?.textContent ?? "";
  check(
    title.length > 0 && title.length < 60,
    `${where} title is ${title.length} characters ("${title}"), expected 1–59`,
  );
  const meta = (selector: string) => document.querySelector(selector)?.getAttribute("content") ?? "";
  const description = meta('meta[name="description"]');
  check(
    description.length > 0 && description.length < 160,
    `${where} description is ${description.length} characters, expected 1–159`,
  );
  check(meta('meta[name="viewport"]').includes("width=device-width"), `${where} has no viewport meta`);
  check(
    document.querySelectorAll('meta[name="theme-color"]').length === 2,
    `${where} needs light and dark theme-color`,
  );
  const noindex = meta('meta[name="robots"]').includes("noindex");
  const canonical = document.querySelector('link[rel="canonical"]')?.getAttribute("href");
  if (path === "/404") {
    check(noindex, "/404: must be noindex");
    check(!canonical, "/404: must not have a canonical URL");
  } else {
    check(!noindex, `${where} is noindex`);
    check(canonical === `${SITE_URL}${path}`, `${where} canonical is ${canonical}, expected ${SITE_URL}${path}`);
  }
  for (const property of ["og:title", "og:description", "og:image", "og:url", "og:type", "og:image:alt"]) {
    check(meta(`meta[property="${property}"]`), `${where} has no ${property}`);
  }
  check(meta('meta[name="twitter:card"]') === "summary_large_image", `${where} has no twitter:card`);
  const ogImage = meta('meta[property="og:image"]');
  check(ogImage.startsWith(`${SITE_URL}/og/`), `${where} og:image ${ogImage} is not on ${SITE_URL}`);
  const ogFile = ogImage.replace(SITE_URL, "");
  if (exists(ogFile)) {
    const png = readFileSync(join(PUBLIC, ogFile.slice(1)));
    check(png.readUInt32BE(16) === 1200 && png.readUInt32BE(20) === 630, `${ogFile} is not 1200×630`);
  } else fail(`${where} og:image ${ogFile} does not exist`);
  check(
    meta('meta[property="og:url"]') === (path === "/404" ? `${SITE_URL}/404` : `${SITE_URL}${path}`),
    `${where} og:url differs from the page`,
  );

  const markdown = document.querySelector('link[rel="alternate"][type="text/markdown"]')?.getAttribute("href");
  if (path !== "/404" && !sitePages.slice(1).includes(path)) {
    check(markdown && exists(markdown), `${where} has no Markdown twin (${markdown})`);
  }
  check(document.querySelector('link[rel="alternate"][href="/llms.txt"]'), `${where} does not link /llms.txt`);

  // JSON-LD
  const types = [...document.querySelectorAll('script[type="application/ld+json"]')].map((script) => {
    try {
      const data = JSON.parse(script.textContent ?? "") as { "@type"?: string; "@context"?: string };
      check(data["@context"] === "https://schema.org", `${where} JSON-LD without @context https://schema.org`);
      return data["@type"] ?? "";
    } catch {
      fail(`${where} has JSON-LD that is not valid JSON`);
      return "";
    }
  });
  check(
    JSON.stringify([...types].sort()) === JSON.stringify([...expectedLd(path)].sort()),
    `${where} JSON-LD types are ${types.join(", ") || "none"}, expected ${expectedLd(path).join(", ") || "none"}`,
  );
  const ldText = [...document.querySelectorAll('script[type="application/ld+json"]')]
    .map((s) => s.textContent ?? "")
    .join("\n");
  check(!/aggregateRating|"offers"|"review"/.test(ldText), `${where} JSON-LD claims ratings, offers or reviews`);

  // Landmarks and the skip link
  check(
    document.querySelector('a[href="#main"]') && document.querySelector("main#main"),
    `${where} needs a skip link to <main id="main">`,
  );
  check(document.querySelectorAll("main").length === 1, `${where} must have exactly one <main>`);
  check(
    document.querySelector("header") && document.querySelector("footer") && document.querySelector("nav"),
    `${where} lacks header, nav or footer`,
  );

  // Heading order: no level skipped, the h1 first.
  const headings = [...document.querySelectorAll("main h1, main h2, main h3, main h4, main h5, main h6")].map((h) =>
    Number(h.tagName[1]),
  );
  check(headings[0] === 1, `${where} the first heading in <main> is h${headings[0]}, expected h1`);
  headings.forEach((level, index) => {
    const previous = headings[index - 1];
    if (previous !== undefined && level > previous + 1) {
      const message = `${where} heading level jumps from h${previous} to h${level}`;
      if (authored.has(path)) fail(message);
      else notes.push(`${message} (from the repository's Markdown)`);
    }
  });

  // Nothing from another origin.
  const foreign = [
    ...[...document.querySelectorAll("script[src]")].map((e) => e.getAttribute("src") ?? ""),
    ...[...document.querySelectorAll("link[href]")]
      .filter((e) => !["canonical", "alternate"].includes(e.getAttribute("rel") ?? ""))
      .map((e) => e.getAttribute("href") ?? ""),
    ...[...document.querySelectorAll("img[src], iframe[src], source[src], video[src], audio[src]")].map(
      (e) => e.getAttribute("src") ?? "",
    ),
  ].filter((url) => /^(https?:)?\/\//.test(url) && !url.startsWith(SITE_URL));
  check(foreign.length === 0, `${where} loads from another origin: ${foreign.join(", ")}`);
  check(
    !document.querySelector('link[rel="preconnect"], link[rel="dns-prefetch"]'),
    `${where} has preconnect or dns-prefetch`,
  );
  for (const img of document.querySelectorAll("img")) {
    check(img.getAttribute("width") && img.getAttribute("height"), `${where} <img> without width and height`);
  }

  // No placeholder text in what a reader sees.
  const visible = textUnits(document as unknown as Document, false).join("\n");
  check(!/\bTODO\b|\blorem\b/i.test(visible), `${where} contains TODO or lorem`);

  // Links
  for (const anchor of document.querySelectorAll("a[href]")) {
    const href = anchor.getAttribute("href") ?? "";
    if (href.startsWith("mailto:")) continue;
    if (/^[a-z][a-z0-9+.-]*:/i.test(href)) {
      check(href.startsWith("https://"), `${where} links to ${href}, which is not https`);
      externalLinks.add(href);
      continue;
    }
    const [target = "", fragment] = href.split("#");
    const targetPath = target === "" ? path : target;
    const file = fileFor(targetPath);
    if (!file) {
      fail(`${where} links to ${href}, which does not exist`);
      continue;
    }
    if (fragment) {
      const targetIds = ids.get(urlOf(file));
      check(
        targetIds?.has(decodeURIComponent(fragment)),
        `${where} links to ${href}: no element with id "${fragment}"`,
      );
    }
  }
}

// Every link to the repository names a path that exists in the checkout.
for (const url of externalLinks) {
  const match = /^https:\/\/github\.com\/BetaBots-LLC\/latticegate\/(blob|tree|edit)\/main\/([^#?]+)/.exec(url);
  if (!match) continue;
  const [, kind, path = ""] = match;
  const absolute = join(ROOT, decodeURIComponent(path));
  if (!existsSync(absolute)) fail(`link ${url}: ${path} is not in the repository`);
  else if (kind === "tree" && !statSync(absolute).isDirectory()) fail(`link ${url}: ${path} is a file, use /blob/`);
  else if (kind === "blob" && statSync(absolute).isDirectory()) fail(`link ${url}: ${path} is a directory, use /tree/`);
}

// ------------------------------------------------- required pages ---

// A render error during prerendering leaves React's markers in the HTML.
for (const file of htmlFiles) {
  const html = read(file);
  check(
    !/\$RX\(|<template data-msg|Switched to client rendering/.test(html),
    `${urlOf(file)}: the page failed to render on the server`,
  );
}
for (const id of [
  "stack",
  "why-now",
  "quickstart",
  "what-you-get",
  "how-it-is-checked",
  "ai-assistants",
  "before-you-adopt",
  "roadmap",
  "contributing",
  "faq",
]) {
  check(ids.get("/")?.has(id), `/: the section #${id} is missing`);
}

for (const path of ["/", "/privacy", "/terms", "/contact", PLAYGROUND, "/404", ...docsPaths]) {
  check(pages.has(path), `${path} was not prerendered`);
}
for (const path of docsPaths) check(exists(`${path}.md`), `${path} has no Markdown twin ${path}.md`);

// ------------------------------------------ code from tested files ---

// Every code block of a quick start, and every tab of framework or provider
// tabs on any page, names its source (data-source) and shows exactly what
// plugins/tested-sources.ts extracts from it, and that file is one a test
// runs. The one exception is a quick start's install command, which must be
// the command of the README section it names (`from`).
const startPaths = docsManifest
  .flatMap((group) => group.entries)
  .filter((entry) => entry.generated)
  .map((entry) => `/docs/${entry.slug}`);
const codeOf = (figure: Element) => (figure.querySelector("pre code")?.textContent ?? "").replace(/\s+$/, "");
const installs = new Map(
  (Object.keys(languages) as (keyof typeof languages)[]).map((language) => {
    const install = installCommand(ROOT, language);
    return [install.from, install.command];
  }),
);
let checkedBlocks = 0;
const checkSource = (where: string, figure: Element, allowCommand: boolean) => {
  const source = figure.getAttribute("data-source") ?? "";
  const kind = figure.getAttribute("data-source-kind") ?? "tested";
  if (source === "") {
    fail(`${where} a code block has no source file (data-source): it must come from a tested file`);
    return;
  }
  checkedBlocks++;
  if (kind === "from") {
    check(allowCommand && installs.has(source), `${where} a command from ${source}, which is not an install section`);
    check(codeOf(figure) === installs.get(source), `${where} the command from ${source} is not the README's`);
    return;
  }
  try {
    testedBy(ROOT, source);
    check(codeOf(figure) === shownText(ROOT, source), `${where} the block from ${source} differs from the file`);
  } catch (error) {
    fail(`${where} ${(error as Error).message}`);
  }
};
for (const path of startPaths) {
  const figures = [...(pages.get(path)?.querySelectorAll("main article figure.code-block") ?? [])];
  check(path === "/docs/start" || figures.length >= 4, `${path}: expected the install, tokens, route and test blocks`);
  for (const figure of figures) checkSource(`${path}:`, figure, true);
}
for (const [path, document] of pages) {
  for (const tabs of document.querySelectorAll(".choice-tabs")) {
    const panels = [...tabs.querySelectorAll(":scope > [data-choice-panel]")];
    const buttons = [...tabs.querySelectorAll(':scope > [role="tablist"] [data-choice-tab]')];
    check(
      panels.map((panel) => panel.getAttribute("data-choice-panel")).join() ===
        buttons.map((button) => button.getAttribute("data-choice-tab")).join(),
      `${path}: a set of tabs whose tabs and panels differ`,
    );
    if (startPaths.includes(path)) continue;
    for (const figure of tabs.querySelectorAll("figure.code-block")) checkSource(`${path} (tabs):`, figure, false);
  }
}
const landingLinks = new Set(
  [...(pages.get("/")?.querySelectorAll("a[href]") ?? [])].map((a) => a.getAttribute("href")),
);
const pickerLinks = (path: string) =>
  new Set([...(pages.get(path)?.querySelectorAll(".stack-picker a[href]") ?? [])].map((a) => a.getAttribute("href")));
for (const framework of frameworks) {
  check(startPaths.includes(`/docs/start/${framework.id}`), `/docs/start/${framework.id} is not a page`);
  check(
    landingLinks.has(`/docs/start/${framework.id}`),
    `/: no link to /docs/start/${framework.id} (each quick start is one click from the landing page)`,
  );
  for (const path of ["/", "/docs", "/docs/start"]) {
    const links = pickerLinks(path);
    for (const provider of providers) {
      const href =
        provider.id === "none" ? `/docs/start/${framework.id}` : `/docs/start/${framework.id}#with-${provider.id}`;
      check(links.has(href), `${path}: the stack picker has no link to ${href}`);
    }
  }
}

// --------------------------------------------- companion files ---

const nonEmpty = (path: string) => exists(path) && statSync(join(PUBLIC, path.slice(1))).size > 0;
for (const path of [
  "/robots.txt",
  "/sitemap.xml",
  "/llms.txt",
  "/llms-full.txt",
  "/index.md",
  "/.well-known/security.txt",
  "/favicon.svg",
  "/favicon.ico",
  "/favicon-32x32.png",
  "/apple-touch-icon.png",
  "/icon-192.png",
  "/icon-512.png",
  "/manifest.webmanifest",
  "/search-index.json",
  "/og/index.png",
]) {
  check(nonEmpty(path), `${path} is missing or empty`);
}

const robots = read("/robots.txt");
check(/^User-agent: \*\nAllow: \//m.test(robots), "robots.txt does not allow everything");
check(robots.includes(`Sitemap: ${SITE_URL}/sitemap.xml`), "robots.txt does not name the sitemap");
for (const agent of ["GPTBot", "ClaudeBot", "PerplexityBot", "Google-Extended", "CCBot"]) {
  check(new RegExp(`User-agent: ${agent}\\nAllow: /`).test(robots), `robots.txt does not welcome ${agent}`);
}

const sitemap = read("/sitemap.xml");
const sitemapUrls = [...sitemap.matchAll(/<loc>([^<]+)<\/loc><lastmod>(\d{4}-\d{2}-\d{2})<\/lastmod>/g)].map(
  (m) => m[1] ?? "",
);
const indexable = [...pages.keys()].filter((path) => path !== "/404").map((path) => `${SITE_URL}${path}`);
check(sitemapUrls.length === (sitemap.match(/<url>/g) ?? []).length, "sitemap.xml has an entry without a lastmod date");
for (const url of indexable) check(sitemapUrls.includes(url), `sitemap.xml lacks ${url}`);
for (const url of sitemapUrls)
  check(indexable.includes(url), `sitemap.xml lists ${url}, which is not an indexable page`);

check(
  read("/llms-full.txt") === readFileSync(join(ROOT, "llms-full.txt"), "utf8"),
  "llms-full.txt differs from the repository's",
);
const repoLlms = readFileSync(join(ROOT, "llms.txt"), "utf8");
const siteLlms = read("/llms.txt");
const sectionsOf = (text: string) => new Map(text.split(/(?=^## )/m).map((s) => [s.split("\n")[0] ?? "", s]));
const repoSections = sectionsOf(repoLlms);
const siteSections = sectionsOf(siteLlms);
for (const [heading, body] of repoSections) {
  if (!heading.startsWith("## ")) continue;
  const linkList = heading === "## Documentation" || heading === "## Optional";
  if (!linkList)
    check(siteSections.get(heading) === body, `llms.txt: "${heading}" differs from the repository's llms.txt`);
  else check(siteSections.has(heading), `llms.txt: "${heading}" is missing`);
}
for (const [, url] of siteLlms.matchAll(/\]\((https?:[^)\s]+)\)/g)) {
  if (url?.startsWith(SITE_URL))
    check(exists(url.slice(SITE_URL.length)), `llms.txt links to ${url}, which does not exist`);
}
for (const path of [...startPaths, "/docs/start/what-changes"]) {
  check(siteLlms.includes(`](${SITE_URL}${path}.md)`), `llms.txt does not list ${path}.md`);
}

const security = read("/.well-known/security.txt");
check(
  security.includes(`Contact: ${REPOSITORY}/security/advisories/new`),
  "security.txt lacks the private reporting URL",
);
check(security.includes("Contact: mailto:ari@shaller.dev"), "security.txt lacks the email contact");
check(security.includes(`Policy: ${REPOSITORY}/blob/main/SECURITY.md`), "security.txt lacks the policy");
check(security.includes(`Canonical: ${SITE_URL}/.well-known/security.txt`), "security.txt lacks its canonical URL");
const expires = Date.parse(/^Expires: (.+)$/m.exec(security)?.[1] ?? "");
check(
  expires > Date.now() && expires - Date.now() <= 366 * 86_400_000,
  "security.txt Expires is not within the next year",
);

const manifest = JSON.parse(read("/manifest.webmanifest")) as { icons?: { src: string }[]; name?: string };
check(manifest.name === "latticegate", "manifest has no name");
for (const icon of manifest.icons ?? []) check(exists(icon.src), `manifest icon ${icon.src} does not exist`);

const searchIndex = JSON.parse(read("/search-index.json")) as unknown[];
check(Array.isArray(searchIndex) && searchIndex.length > 0, "search-index.json is empty");
for (const [path, document] of pages) {
  const preloaded = [...document.querySelectorAll("link[href], script[src]")].map(
    (e) => e.getAttribute("href") ?? e.getAttribute("src") ?? "",
  );
  check(
    !preloaded.some((url) => url.includes("search-index") || url.includes("minisearch")),
    `${path}: the search index or engine is loaded with the page`,
  );
}

// ------------------------------------------------- the FAQ, thrice ---

const landing = pages.get("/");
const htmlFaq = [...(landing?.querySelectorAll("#faq h3") ?? [])].map((h) => (h.textContent ?? "").trim());
const markdownFaq =
  (read("/index.md").split(/^## Questions$/m)[1] ?? "").match(/^### (.+)$/gm)?.map((line) => line.slice(4).trim()) ??
  [];
const ldFaq = [...(landing?.querySelectorAll('script[type="application/ld+json"]') ?? [])]
  .map((s) => JSON.parse(s.textContent ?? "{}") as { "@type"?: string; mainEntity?: { name: string }[] })
  .find((data) => data["@type"] === "FAQPage")
  ?.mainEntity?.map((q) => q.name);
check(htmlFaq.length > 0, "the landing page has no FAQ");
check(
  JSON.stringify(htmlFaq) === JSON.stringify(markdownFaq),
  "the FAQ questions of the HTML page and /index.md differ",
);
check(JSON.stringify(htmlFaq) === JSON.stringify(ldFaq), "the FAQ questions of the HTML page and its JSON-LD differ");

// ---------------------------------------- Content-Security-Policy ---

const parsePolicy = (policy: string) =>
  new Map(
    policy
      .split(";")
      .map((d) => d.trim().split(/\s+/))
      .filter((parts) => parts[0])
      .map(([name = "", ...values]) => [name, values]),
  );
const header = parsePolicy(headerPolicy);
check(header.get("frame-ancestors")?.join(" ") === "'none'", "the CSP header must say frame-ancestors 'none'");
check(
  !header.has("script-src") && !header.has("default-src"),
  "the CSP header must leave script-src to each page's hashes",
);
for (const [path, document] of pages) {
  const html = read(fileFor(path) ?? "");
  const metaPolicy = document.querySelector('meta[http-equiv="Content-Security-Policy"]')?.getAttribute("content");
  if (!metaPolicy) {
    fail(`${path}: no Content-Security-Policy <meta>`);
    continue;
  }
  const policy = parsePolicy(metaPolicy);
  const scriptSources = policy.get("script-src") ?? [];
  check(
    !scriptSources.includes("'unsafe-inline'") && !scriptSources.includes("'unsafe-eval'"),
    `${path}: script-src allows unsafe-inline or unsafe-eval`,
  );
  // Only the pages of src/lib/csp.ts's pageAllowances (the playground) may compile WebAssembly or connect elsewhere.
  const allowed = pageAllowances[path];
  const extraScript = scriptSources.filter((source) => source !== "'self'" && !source.startsWith("'sha256-"));
  check(
    JSON.stringify(extraScript) === JSON.stringify(allowed?.scriptSrc ?? []),
    `${path}: script-src allows ${extraScript.join(" ") || "nothing"} beyond 'self' and hashes, expected ${allowed?.scriptSrc.join(" ") || "nothing"}`,
  );
  check(
    (policy.get("connect-src") ?? []).join(" ") === ["'self'", ...(allowed?.connectSrc ?? [])].join(" "),
    `${path}: connect-src is ${(policy.get("connect-src") ?? []).join(" ")}, expected ${["'self'", ...(allowed?.connectSrc ?? [])].join(" ")}`,
  );
  const head = html.indexOf('http-equiv="Content-Security-Policy"');
  check(head >= 0 && head < html.search(/<script\b/i), `${path}: the policy <meta> comes after a script`);
  for (const script of inlineScripts(html)) {
    const hash = await sha256(script);
    check(
      scriptSources.includes(`'${hash}'`),
      `${path}: an inline script (${script.slice(0, 40)}…) is not in script-src`,
    );
  }
  check(
    !/\son[a-z]+\s*=\s*["']/i.test(html.replace(/<script[\s\S]*?<\/script>/gi, "")),
    `${path}: inline event handler attribute`,
  );
  check(!/href\s*=\s*["']\s*javascript:/i.test(html), `${path}: javascript: URL`);
  for (const [directive, kind] of [
    ["script-src", "script[src]"],
    ["style-src", 'link[rel="stylesheet"]'],
    ["font-src", 'link[as="font"]'],
  ] as const) {
    for (const element of document.querySelectorAll(kind)) {
      const url = element.getAttribute("src") ?? element.getAttribute("href") ?? "";
      const sameOrigin = url.startsWith("/") && !url.startsWith("//");
      check(sameOrigin && (policy.get(directive) ?? []).includes("'self'"), `${path}: ${directive} would block ${url}`);
    }
  }
}
for (const css of files.filter((file) => file.endsWith(".css"))) {
  const text = read(css);
  for (const [, url = ""] of text.matchAll(/url\(\s*["']?([^"')]+)["']?\s*\)/g)) {
    check(
      url.startsWith("/") || url.startsWith("data:") || !/^[a-z]+:|^\/\//i.test(url),
      `${css} loads ${url} from another origin`,
    );
  }
  check(!/@import\s+(url\()?["']?https?:/i.test(text), `${css} imports a stylesheet from another origin`);
}

// ------------------------------------------------------ vercel.json ---

const committed = JSON.parse(readFileSync(join(SITE, "vercel.json"), "utf8"));
check(
  JSON.stringify(committed) === JSON.stringify(vercelJson),
  "vercel.json differs from scripts/vercel-json.ts: run `pnpm vercel-json`",
);
const servedPaths = files.flatMap((file) => (file.endsWith(".html") ? [urlOf(file), file] : [file]));
for (const rule of committed.headers as { source: string }[]) {
  const pattern = sourceToRegExp(rule.source);
  check(
    servedPaths.some((path) => pattern.test(path)),
    `vercel.json header rule ${rule.source} matches no file`,
  );
}
const cspRules = (committed.headers as { source: string; headers: { key: string; value: string }[] }[])
  .map((rule) => ({
    source: rule.source,
    pattern: sourceToRegExp(rule.source),
    value: rule.headers.find((h) => h.key === "Content-Security-Policy")?.value,
  }))
  .filter((rule) => rule.value !== undefined);
for (const rule of cspRules) {
  const expected = rule.source in pageAllowances ? headerPolicyFor(rule.source) : headerPolicy;
  check(rule.value === expected, `vercel.json Content-Security-Policy for ${rule.source} differs from src/lib/csp.ts`);
}
// Every response gets exactly one policy header (two would both be enforced), and only the
// paths of pageAllowances get a wider one.
for (const path of servedPaths) {
  const matching = cspRules.filter((rule) => rule.pattern.test(path));
  check(
    matching.length === 1,
    `vercel.json gives ${path} ${matching.length} Content-Security-Policy headers, expected 1`,
  );
  const expected = path in pageAllowances ? headerPolicyFor(path) : headerPolicy;
  if (matching.length === 1) check(matching[0]?.value === expected, `vercel.json gives ${path} the wrong policy`);
}

// ------------------------------------------------------ playground ---

// The WebAssembly module, and the npm package's code that loads it, belong to
// /playground alone: no other page may reference the .wasm file from its
// HTML or from any script it loads at start (its scripts, its modulepreloads
// and everything they import statically).
const wasmFiles = files.filter((file) => file.endsWith(".wasm"));
check(wasmFiles.length === 1, `expected one WebAssembly file, found ${wasmFiles.length}: ${wasmFiles.join(", ")}`);
const wasmNames = wasmFiles.map((file) => file.split("/").at(-1) ?? file);
const referencesWasm = (path: string) => wasmNames.some((name) => read(path).includes(name));
const staticImports = new Map<string, string[]>();
const importsOf = (script: string): string[] => {
  let found = staticImports.get(script);
  if (!found) {
    const directory = script.slice(0, script.lastIndexOf("/") + 1);
    found = [...read(script).matchAll(/\b(?:import|export)\s*(?:[^"'`;()]*?\bfrom\s*)?["'`](\.\/[^"'`]+\.js)["'`]/g)]
      .map((match) => `${directory}${(match[1] ?? "").slice(2)}`)
      .filter(exists);
    staticImports.set(script, found);
  }
  return found;
};
const scriptsAtStart = (document: Document): Set<string> => {
  const start = [...document.querySelectorAll('script[src], link[rel="modulepreload"]')]
    .map((element) => element.getAttribute("src") ?? element.getAttribute("href") ?? "")
    .filter((url) => url.startsWith("/") && exists(url));
  const seen = new Set<string>();
  const visit = (script: string) => {
    if (seen.has(script)) return;
    seen.add(script);
    for (const next of importsOf(script)) visit(next);
  };
  for (const script of start) visit(script);
  return seen;
};
for (const [path, document] of pages) {
  const html = read(fileFor(path) ?? "");
  const loaded = [...scriptsAtStart(document as unknown as Document)];
  const withWasm = loaded.filter(referencesWasm);
  if (path === PLAYGROUND) {
    check(withWasm.length > 0, `${PLAYGROUND}: none of its scripts loads the WebAssembly module`);
  } else {
    check(
      withWasm.length === 0 && !wasmNames.some((name) => html.includes(name)),
      `${path}: references the WebAssembly module (${[...withWasm, ...wasmNames.filter((name) => html.includes(name))].join(", ")}), which only ${PLAYGROUND} may load`,
    );
  }
}
const playground = pages.get(PLAYGROUND);
if (playground) {
  check(
    playground.querySelector(".playground-no-js") && playground.querySelectorAll(".playground-needs-js").length > 0,
    `${PLAYGROUND}: the page must say that its tools need JavaScript, and hide them without it`,
  );
  const links = new Set([...playground.querySelectorAll("main a[href]")].map((a) => a.getAttribute("href")));
  for (const href of ["/docs/start", "/docs/start/what-changes"]) {
    check(links.has(href), `${PLAYGROUND}: no link to ${href}`);
  }
  check(siteLlms.includes(`${PLAYGROUND}.md)`), `llms.txt does not list ${PLAYGROUND}.md`);
}
// Every quick start and every error code of the error reference leads to the playground.
for (const path of startPaths) {
  check(pages.get(path)?.querySelector(`main a[href="${PLAYGROUND}"]`), `${path}: no link to ${PLAYGROUND}`);
}
const errorsPage = pages.get("/docs/reference/errors");
const codeHeadings = [...(errorsPage?.querySelectorAll("main h3[id^='err_']") ?? [])];
check(codeHeadings.length > 0, "/docs/reference/errors: no ERR_* sections");
for (const heading of codeHeadings) {
  let node = heading.nextElementSibling;
  let linked = false;
  while (node && !/^H[1-3]$/.test(node.tagName)) {
    if (node.querySelector(`a[href="${PLAYGROUND}"]`)) linked = true;
    node = node.nextElementSibling;
  }
  check(linked, `/docs/reference/errors#${heading.getAttribute("id")}: no link to ${PLAYGROUND}`);
}

// ------------------------------------------------ restricted words ---

// AGENTS.md rule 1 and the site brief: audited, FIPS validated / compliant /
// certified, CNSA 2.0 compliant, NSA or NIST approved, guaranteed, reviewed,
// quantum-proof.
const RESTRICTED =
  /\b(audited|FIPS[\s-]+(?:140-3\s+)?(?:validated|compliant|certified)|CNSA\s*2\.0\s+compliant|(?:NSA|NIST)(?:\s+or\s+(?:NSA|NIST))?[\s-]+approved|approved\s+by\s+(?:the\s+)?(?:NSA|NIST)|guaranteed|reviewed|quantum-proof)\b/gi;
const NEGATION = /\b(no|not|never|nor|neither|without|none|nothing|cannot)\b|n['’]t\b/i;

type Occurrence = {
  page: string;
  word: string;
  sentence: string;
  verdict: "negated" | "question" | "quoted" | "UNNEGATED";
};
const occurrences: Occurrence[] = [];

const classify = (sentence: string, index: number, word: string): Occurrence["verdict"] => {
  if (NEGATION.test(sentence)) return "negated";
  if (sentence.trim().endsWith("?")) return "question";
  const before = sentence.slice(0, index);
  const after = sentence.slice(index + word.length);
  const quoted = (open: string, close: string) =>
    before.lastIndexOf(open) > before.lastIndexOf(close) && after.includes(close);
  if (quoted("“", "”") || quoted("`", "`") || (before.split('"').length % 2 === 0 && after.includes('"')))
    return "quoted";
  return "UNNEGATED";
};

const scan = (page: string, units: string[]) => {
  for (const unit of units) {
    for (const sentence of unit.split(/(?<=[.!?])\s+(?=[A-Z0-9“"`(])/)) {
      for (const match of sentence.matchAll(RESTRICTED)) {
        occurrences.push({
          page,
          word: match[0],
          sentence: sentence.trim(),
          verdict: classify(sentence, match.index ?? 0, match[0]),
        });
      }
    }
  }
};

for (const [path, document] of pages) {
  scan(path, textUnits(document as unknown as Document));
  const metas = [...document.querySelectorAll("meta[content]")].map((m) => m.getAttribute("content") ?? "");
  scan(
    `${path} (meta)`,
    metas.filter((m) => !m.includes("'self'")),
  );
  for (const script of document.querySelectorAll('script[type="application/ld+json"]')) {
    const strings: string[] = [];
    JSON.stringify(JSON.parse(script.textContent ?? "{}"), (_key, value) => {
      if (typeof value === "string") strings.push(value);
      return value;
    });
    scan(`${path} (JSON-LD)`, strings);
  }
}
for (const file of files.filter((f) => f.endsWith(".md"))) {
  const units = read(file)
    .replace(/```[\s\S]*?```/g, "")
    .split(/\n\s*\n|\n(?=\s*[-*] |\s*\d+\. |\|)/)
    .map((unit) => unit.replace(/\s+/g, " ").trim());
  scan(file, units);
}

const isAuthored = (page: string) => authored.has(page.replace(/ \((meta|JSON-LD)\)$/, "")) || page === "/index.md";
const unnegatedAuthored = occurrences.filter((o) => o.verdict === "UNNEGATED" && isAuthored(o.page));
for (const o of unnegatedAuthored) fail(`${o.page}: "${o.word}" outside a negation: ${o.sentence}`);

// ---------------------------------------------------------- output ---

const kb = (bytes: number) => `${(bytes / 1024).toFixed(1)} KB`;
const sizeOf = (path: string) => statSync(join(PUBLIC, path.slice(1))).size;
const gz = (path: string) => gzipSync(readFileSync(join(PUBLIC, path.slice(1)))).length;
const sample = (path: string) => {
  const file = fileFor(path) ?? "";
  const document = pages.get(path);
  const scripts = [...(document?.querySelectorAll('script[src], link[rel="modulepreload"]') ?? [])]
    .map((e) => e.getAttribute("src") ?? e.getAttribute("href") ?? "")
    .filter((url, index, all) => url && all.indexOf(url) === index && exists(url));
  const css = [...(document?.querySelectorAll('link[rel="stylesheet"]') ?? [])]
    .map((e) => e.getAttribute("href") ?? "")
    .filter(exists);
  const jsGz = scripts.reduce((sum, url) => sum + gz(url), 0);
  return `${path.padEnd(32)} HTML ${kb(sizeOf(file))} (gzip ${kb(gz(file))}); CSS gzip ${kb(css.reduce((s, u) => s + gz(u), 0))}; JS loaded at start ${scripts.length} files, gzip ${kb(jsGz)}`;
};

console.log("\nRestricted words (AGENTS.md rule 1), every occurrence:");
const byVerdict = (verdict: Occurrence["verdict"]) => occurrences.filter((o) => o.verdict === verdict);
for (const o of occurrences)
  console.log(
    `  [${o.verdict}] ${o.page}: "${o.word}": ${o.sentence.length > 220 ? `${o.sentence.slice(0, 220)}…` : o.sentence}`,
  );
console.log(
  `  ${occurrences.length} occurrences: ${byVerdict("negated").length} negated, ${byVerdict("question").length} questions, ${byVerdict("quoted").length} quoted, ${byVerdict("UNNEGATED").length} for a person to confirm (pages built from the repository's own documents).`,
);

console.log("\nSizes:");
for (const path of [
  "/",
  "/docs",
  "/docs/recipes",
  "/docs/recipes/protect-an-api",
  "/docs/start/hono",
  "/docs/guides/javascript",
  "/contact",
  "/privacy",
  PLAYGROUND,
]) {
  if (pages.has(path)) console.log(`  ${sample(path)}`);
}
for (const wasm of wasmFiles) {
  console.log(`  ${wasm} ${kb(sizeOf(wasm))} (gzip ${kb(gz(wasm))}), loaded by ${PLAYGROUND} only`);
}
const searchJs = files.filter((f) => f.includes("minisearch") || f.includes("/es-"));
console.log(
  `  search index ${kb(sizeOf("/search-index.json"))} (gzip ${kb(gz("/search-index.json"))}), loaded on first search`,
);
console.log(
  `  total output ${kb(files.reduce((sum, f) => sum + sizeOf(f), 0))} in ${files.length} files; ${pages.size} HTML pages; ${searchJs.length ? "" : ""}`,
);

for (const note of notes) console.log(`note: ${note}`);
if (failures.length > 0) {
  console.error(`\n${failures.length} check(s) failed:`);
  for (const failure of failures) console.error(`  ✗ ${failure}`);
  process.exit(1);
}
console.log(
  `\nAll checks passed: ${pages.size} pages, ${files.length} files, origin ${SITE_URL}; ${checkedBlocks} quick-start and tab code blocks match their tested files.`,
);
