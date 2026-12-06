// The head tags of every page: title, description, canonical, Open Graph,
// Twitter, the Markdown twin, and JSON-LD. One function so that no page can
// forget a tag; scripts/check-build.ts verifies the output.

import { ogImagePath } from "~/meta/pages";
import { ORGANISATION, REPOSITORY, SITE_NAME, SITE_URL, siteUrl } from "~/site";

export type JsonLd = Record<string, unknown>;

type PageHeadInput = {
  title: string;
  description: string;
  path: string;
  /** The path of the page's Markdown twin, advertised as an alternate. */
  markdown?: string;
  type?: "website" | "article";
  jsonLd?: JsonLd[];
  noindex?: boolean;
  imageAlt?: string;
};

export const pageHead = ({
  title,
  description,
  path,
  markdown,
  type = "website",
  jsonLd = [],
  noindex,
  imageAlt,
}: PageHeadInput) => {
  const url = siteUrl(path === "/" ? "/" : path);
  const image = siteUrl(ogImagePath(path));
  // Most titles already end in the site's name; do not say it twice.
  const alt = imageAlt ?? (title.toLowerCase().includes(SITE_NAME.toLowerCase()) ? title : `${title}, ${SITE_NAME}`);
  return {
    meta: [
      { title },
      { name: "description", content: description },
      ...(noindex ? [{ name: "robots", content: "noindex" }] : []),
      { property: "og:type", content: type },
      { property: "og:site_name", content: SITE_NAME },
      { property: "og:locale", content: "en_US" },
      { property: "og:title", content: title },
      { property: "og:description", content: description },
      { property: "og:url", content: url },
      { property: "og:image", content: image },
      { property: "og:image:type", content: "image/png" },
      { property: "og:image:width", content: "1200" },
      { property: "og:image:height", content: "630" },
      { property: "og:image:alt", content: alt },
      { name: "twitter:card", content: "summary_large_image" },
      { name: "twitter:title", content: title },
      { name: "twitter:description", content: description },
      { name: "twitter:image", content: image },
      { name: "twitter:image:alt", content: alt },
    ],
    // JSON-LD as data blocks; "<" is escaped so no string can close the element.
    scripts: jsonLd.map((data) => ({
      type: "application/ld+json",
      children: JSON.stringify(data).replace(/</g, "\\u003c"),
    })),
    links: [
      ...(noindex ? [] : [{ rel: "canonical", href: url }]),
      ...(markdown
        ? [{ rel: "alternate", type: "text/markdown", href: markdown, title: "This page as Markdown" }]
        : []),
    ],
  };
};

export const organisationLd = (): JsonLd => ({
  "@context": "https://schema.org",
  "@type": "Organization",
  "@id": `${SITE_URL}/#organization`,
  name: ORGANISATION.name,
  url: ORGANISATION.url,
  sameAs: [ORGANISATION.url],
});

export const websiteLd = (description: string): JsonLd => ({
  "@context": "https://schema.org",
  "@type": "WebSite",
  "@id": `${SITE_URL}/#website`,
  name: SITE_NAME,
  url: `${SITE_URL}/`,
  description,
  inLanguage: "en",
  publisher: { "@id": `${SITE_URL}/#organization` },
});

export const softwareLd = ({
  description,
  version,
  datePublished,
  runtimes,
}: {
  description: string;
  version: string;
  datePublished: string;
  runtimes: string[];
}): JsonLd => ({
  "@context": "https://schema.org",
  "@type": "SoftwareSourceCode",
  "@id": `${SITE_URL}/#software`,
  name: SITE_NAME,
  description,
  url: `${SITE_URL}/`,
  codeRepository: REPOSITORY,
  programmingLanguage: ["Rust", "TypeScript"],
  runtimePlatform: runtimes,
  license: ["https://spdx.org/licenses/Apache-2.0.html", "https://spdx.org/licenses/MIT.html"],
  version,
  datePublished,
  publisher: { "@id": `${SITE_URL}/#organization` },
});

export const faqLd = (items: { question: string; answer: string }[]): JsonLd => ({
  "@context": "https://schema.org",
  "@type": "FAQPage",
  mainEntity: items.map((item) => ({
    "@type": "Question",
    name: item.question,
    acceptedAnswer: { "@type": "Answer", text: item.answer },
  })),
});

export const techArticleLd = ({
  title,
  description,
  path,
  dateModified,
  section,
}: {
  title: string;
  description: string;
  path: string;
  dateModified?: string;
  section: string;
}): JsonLd => ({
  "@context": "https://schema.org",
  "@type": "TechArticle",
  headline: title,
  description,
  url: siteUrl(path),
  mainEntityOfPage: siteUrl(path),
  articleSection: section,
  inLanguage: "en",
  image: siteUrl(ogImagePath(path)),
  ...(dateModified ? { dateModified } : {}),
  isPartOf: { "@type": "WebSite", name: SITE_NAME, url: `${SITE_URL}/` },
  publisher: { "@type": "Organization", name: ORGANISATION.name, url: ORGANISATION.url },
});

export const breadcrumbLd = (items: { name: string; path: string }[]): JsonLd => ({
  "@context": "https://schema.org",
  "@type": "BreadcrumbList",
  itemListElement: items.map((item, index) => ({
    "@type": "ListItem",
    position: index + 1,
    name: item.name,
    item: siteUrl(item.path),
  })),
});
