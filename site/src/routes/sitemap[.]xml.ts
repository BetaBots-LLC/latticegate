import { createFileRoute } from "@tanstack/react-router";
import { listDocs } from "~/content/docs-server";
import { contactPage, playgroundPage, privacyPage, termsPage } from "~/meta/pages";
import { BUILD_DATE, siteUrl } from "~/site";

const escapeXml = (text: string) => text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

const sitemap = () => {
  const docs = listDocs();
  // The landing page restates the documentation: it changes when they do.
  const newestDoc =
    docs
      .map((doc) => doc.lastUpdated ?? "")
      .sort()
      .at(-1) || BUILD_DATE;
  const urls = [
    { loc: siteUrl("/"), lastmod: newestDoc },
    ...docs.map((doc) => ({ loc: siteUrl(doc.href), lastmod: doc.lastUpdated ?? BUILD_DATE })),
    ...[playgroundPage, contactPage, privacyPage, termsPage].map((page) => ({
      loc: siteUrl(page.path),
      lastmod: BUILD_DATE,
    })),
  ];
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ...urls.map((url) => `  <url><loc>${escapeXml(url.loc)}</loc><lastmod>${url.lastmod}</lastmod></url>`),
    "</urlset>",
    "",
  ].join("\n");
};

export const Route = createFileRoute("/sitemap.xml")({
  server: {
    handlers: {
      GET: () => new Response(sitemap(), { headers: { "Content-Type": "application/xml; charset=utf-8" } }),
    },
  },
});
