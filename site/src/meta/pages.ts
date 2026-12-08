// Titles and descriptions of the pages that are not documentation. Read by
// the routes (head tags) and by vite.config.ts (Open Graph images, the
// prerender list), so that the two cannot disagree.

export type StaticPage = { path: string; title: string; description: string; ogTitle: string };

export const landingPage: StaticPage = {
  path: "/",
  title: "latticegate: post-quantum authentication toolkit",
  description:
    "Post-quantum authentication you can adopt in an afternoon: ML-DSA tokens (RFC 9964), API middleware and policy profiles. Experimental and unaudited.",
  ogTitle: "Post-quantum authentication you can adopt in an afternoon.",
};

export const privacyPage: StaticPage = {
  path: "/privacy",
  title: "Privacy notice · latticegate",
  description:
    "What latticegate.dev collects: no cookies, no analytics, no accounts. What the hosting provider processes to serve pages, and how email is used.",
  ogTitle: "Privacy notice",
};

export const termsPage: StaticPage = {
  path: "/terms",
  title: "Terms of use · latticegate",
  description:
    "Terms for latticegate.dev and the latticegate software: informational website, open source under Apache-2.0 OR MIT, provided as is, experimental and unaudited.",
  ogTitle: "Terms of use",
};

export const contactPage: StaticPage = {
  path: "/contact",
  title: "Contact · latticegate",
  description:
    "How to reach the latticegate maintainers: email, private security reports, questions in Discussions and bugs in Issues.",
  ogTitle: "Contact",
};

export const playgroundPage: StaticPage = {
  path: "/playground",
  title: "Token playground · latticegate",
  description:
    "Read, verify and size a post-quantum token in your browser, with the WebAssembly build of the npm package. Nothing you paste leaves the page.",
  ogTitle: "Read, verify and size a token in your browser.",
};

export const notFoundPage: StaticPage = {
  path: "/404",
  title: "Page not found · latticegate",
  description: "There is no page at this address on latticegate.dev.",
  ogTitle: "Page not found",
};

export const staticPages = [landingPage, privacyPage, termsPage, contactPage, playgroundPage, notFoundPage];

/** Where a page's generated Open Graph image is served. */
export const ogImagePath = (path: string) => `/og${path === "/" ? "/index" : path}.png`;
