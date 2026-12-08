// The playground's text: the prerendered explanation on /playground and its
// Markdown twin, /playground.md, from one source. Server only: the route's
// loader (which runs during prerendering) hands the page its HTML, and the
// browser never receives this module (the tools' own labels are in
// src/components/playground/).

import { marked } from "marked";
import { SITE_URL } from "~/site";
import { inlineHtml } from "./markdown";

export type Section = { id: string; title: string; markdown: string };

export const playgroundText = () => {
  // The package as installed for this site (plugins/playground-facts.ts, at build time).
  const { version, wasmGzipBytes } = __LATTICEGATE_PACKAGE__;
  const wasmKb = Math.round(wasmGzipBytes / 1000);
  return {
    heading: "Token playground",
    lede: `Paste a JSON Web Token to read it, verify it, and see whether it fits in a cookie and in the headers your servers accept. This page runs the npm package \`latticegate\` ${version}, compiled to WebAssembly, in your browser.`,
    privacy: `**Nothing you paste leaves your browser.** The page loads its code and the WebAssembly module (about ${wasmKb} KB compressed) from latticegate.dev with the page, and then works without the network. What you paste is not put in the address, stored, logged or sent anywhere. The one exception is a JWK Set address you choose to fetch in step 2: pressing **Fetch** sends one request to that address, and to no one else.`,
    /** Said once, under the token field (src/components/playground/playground-tool.tsx), and in the twin. */
    bearerNote: "A token works like a password while it is valid: paste one that has expired, or one you can revoke.",
    noScript:
      "The tools on this page need JavaScript: they run the package in your browser. The explanation below reads without it.",
    steps: [
      {
        id: "read",
        title: "1. Read a token",
        markdown:
          "Paste a token. The page decodes its header and claims itself; none of it is verified until step 2 says so.",
      },
      {
        id: "verify",
        title: "2. Verify it",
        markdown:
          "`jwt.verify` from the package checks the signature, the issuer, the audience and the times against a public key you give. It verifies post-quantum tokens only: ML-DSA-44, ML-DSA-65 and ML-DSA-87.",
      },
      {
        id: "make",
        title: "3. Make a throwaway token",
        markdown:
          "No post-quantum token at hand? Make a key and a token in this page to see their sizes, then read and verify the token above.",
      },
    ] satisfies Section[],
    sections: [
      {
        id: "how-it-works",
        title: "How it works",
        markdown: [
          "### Reading is not verifying",
          "",
          "A JSON Web Token is three base64url parts separated by dots: a header, the claims and a signature. The page decodes the first two with base64url and `JSON.parse`, in a few lines of its own. The package has no call that reads a token without verifying it, on purpose: code that reads claims before checking them tends to end up trusting them.",
          "",
          "### Which algorithms are which",
          "",
          "| `alg` | What it is |",
          "| --- | --- |",
          "| `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | Post-quantum signatures (FIPS 204, RFC 9964). What latticegate signs and verifies. |",
          "| `RS256` to `RS512`, `PS256` to `PS512`, `ES256` to `ES512`, `EdDSA` | Classical signatures, quantum-vulnerable: a large quantum computer could forge them. latticegate accepts them only to verify existing tokens during a migration, and not on this page. |",
          "| `HS256`, `HS384`, `HS512` | Not signatures: a code made with a shared secret (HMAC). Every service that can check such a token can also make one. |",
          "| `none` | Not signed at all. A verifier must refuse it. |",
          "",
          "### Issuer and audience",
          "",
          "Step 2 fills in the issuer and the audience from the token so that you can try it. A real verifier never does: it takes them, and the algorithms it accepts, from its own configuration, and refuses a token that names anything else.",
          "",
          "### Sizes",
          "",
          "The size checks come from the package's own table of documented limits, through `policy.tokenBudget`: the RFC 6265 cookie floor, nginx, Apache httpd, Node.js, HAProxy, Envoy, AWS, CloudFront, Cloudflare and HTTP/2. Each row links to the documentation it was checked against. The cookie is measured with the name `session` and the attributes `Path`, `Secure`, `HttpOnly` and `SameSite`.",
          "",
          "### What the page keeps",
          "",
          "Nothing. The fields live in this page's memory and are gone when you leave it. A key you make here comes from your browser's random source, is shown only when you ask, and is never stored. It is a throwaway key: never use it for anything real.",
        ].join("\n"),
      },
      {
        id: "in-your-code",
        title: "In your own code",
        markdown: [
          "- [Quick start for your framework](/docs/start): protect an API so that it accepts only post-quantum tokens, in a few steps that a test runs.",
          "- [What changes for you](/docs/start/what-changes): bigger tokens and keys, and nothing else in your code.",
          "- [Check whether tokens fit](/docs/recipes/token-size): `policy.tokenBudget` and `latticegate doctor` against your own limits.",
          "- [Error reference](/docs/reference/errors): every `ERR_*` code, what it means and what to change.",
        ].join("\n"),
      },
    ] satisfies Section[],
  };
};

const absolute = (markdown: string) =>
  markdown.replace(/\]\((\/[^)\s]*)\)/g, (_match, path: string) => `](${SITE_URL}${path})`);

/** /playground.md: the page as Markdown, from the same text. */
export const buildPlaygroundMarkdown = () => {
  const text = playgroundText();
  return absolute(
    [
      `# ${text.heading}`,
      "",
      `<!-- ${SITE_URL}/playground · Markdown version of the playground page of latticegate -->`,
      "",
      text.lede,
      "",
      text.privacy,
      "",
      `The tools need a browser with JavaScript: [open the playground](/playground).`,
      "",
      ...text.steps.flatMap((step) => [
        `## ${step.title}`,
        "",
        step.markdown,
        "",
        ...(step.id === "read" ? [text.bearerNote, ""] : []),
      ]),
      ...text.sections.flatMap((section) => [`## ${section.title}`, "", section.markdown, ""]),
    ].join("\n"),
  );
};

/** The page's text as HTML, for the route's loader. */
export const buildPlaygroundView = () => {
  const text = playgroundText();
  const block = (markdown: string) => {
    const html = marked.parse(markdown, { async: false, gfm: true });
    if (typeof html !== "string") throw new Error("marked returned a Promise for synchronous Markdown");
    return html;
  };
  return {
    heading: text.heading,
    lede: inlineHtml(text.lede),
    privacy: inlineHtml(text.privacy),
    noScript: text.noScript,
    steps: text.steps.map((step) => ({ id: step.id, title: step.title, html: inlineHtml(step.markdown) })),
    sections: text.sections.map((section) => ({ id: section.id, title: section.title, html: block(section.markdown) })),
  };
};

export type PlaygroundView = ReturnType<typeof buildPlaygroundView>;
