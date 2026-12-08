// The one transformation between a tested example of the latticegate repository and the file the
// starter writes into a project. The examples (packages/latticegate/examples/kit/*.ts) are what the
// quick starts at latticegate.dev/docs/start show, and a test of the repository runs each one. The
// starter writes the same text with exactly these changes, and no others:
//
//   1. a header of three comment lines that names the example it comes from;
//   2. the example issuer, https://id.example.com, becomes the app's own URL (the JWK Set URL,
//      https://id.example.com/.well-known/jwks.json, follows, being made from it);
//   3. the example audience, "orders-api", becomes the project's audience;
//   4. the comment on the issuer's key, which points to step 1 of the README, says where the key is.
//
// scripts/build-templates.mjs checks at build time that every example still contains what these
// rules replace (a rule that no longer matches fails the build, so an example cannot change shape
// unnoticed), and the tests run the result: test/transform.test.mjs here, and test/e2e.mjs, which
// creates an app for each framework and runs its test and its server.

export const EXAMPLE_ISSUER = "https://id.example.com";
export const EXAMPLE_AUDIENCE = "orders-api";
export const KEY_COMMENT = "// the JSON from step 1, from your secret manager";
export const KEY_COMMENT_IN_PROJECT =
  "// in development from .latticegate/issuer.env; in production from your secret manager";

const REPOSITORY = "https://github.com/BetaBots-LLC/latticegate";

/** What a kind of example must contain for the rules to apply: [text, why] pairs. */
export const expectations = {
  issuer: [
    [`"${EXAMPLE_ISSUER}"`, "rule 2: the issuer URL"],
    [`"${EXAMPLE_AUDIENCE}"`, "rule 3: the audience"],
    [KEY_COMMENT, "rule 4: the comment on the key"],
    ["process.env.ISSUER_PRIVATE_JWK", "the key comes from the environment variable that .latticegate/issuer.env sets"],
    ["export const issuer", "token.ts and the minimal apps import issuer"],
    ["export const tokenFor", "token.ts imports tokenFor"],
    ["export const jwksRoute", "the minimal apps serve jwksRoute() at /.well-known/jwks.json"],
  ],
  protect: [
    [`"${EXAMPLE_ISSUER}"`, "rule 2: the issuer URL"],
    [`"${EXAMPLE_ISSUER}/.well-known/jwks.json"`, "rule 2: the JWK Set URL"],
    [`"${EXAMPLE_AUDIENCE}"`, "rule 3: the audience"],
    ['scopes: ["orders:read"]', "token.ts signs tokens with the orders:read scope of the issuer example"],
  ],
  test: [
    ['from "latticegate/testing"', "the test uses latticegate/testing"],
    [`audience: "${EXAMPLE_AUDIENCE}"`, "rule 3: the audience"],
  ],
};

/** Checks the rules against an example; returns what is missing, as sentences. */
export function missing(kind, text) {
  return expectations[kind]
    .filter(([needle]) => !text.includes(needle))
    .map(([needle, why]) => `it no longer contains ${needle} (${why})`);
}

/**
 * The file the starter writes for an example.
 * @param {string} text the example's region between `// readme:start` and `// readme:end`
 * @param {{ source: string, url: string, audience: string }} options the example's path in the
 *   repository, the app's origin (no trailing slash) and the audience
 */
export function adapt(text, { source, url, audience }) {
  const header = [
    `// From ${source} in`,
    `// ${REPOSITORY}, where a test runs it. Written by create-latticegate`,
    "// with this app's issuer URL and audience; yours to change (the starter never overwrites it).",
  ].join("\n");
  const body = text
    .replaceAll(EXAMPLE_ISSUER, url)
    .replaceAll(`"${EXAMPLE_AUDIENCE}"`, JSON.stringify(audience))
    .replaceAll(KEY_COMMENT, KEY_COMMENT_IN_PROJECT);
  return `${header}\n${body}\n`;
}

/**
 * The origin the app runs at, from --url: `http(s)://host[:port]`, no path. Plain http only for
 * this machine, because latticegate fetches a JWK Set over http from nowhere else.
 * Returns { url } or { error }.
 */
export function parseOrigin(value) {
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    return { error: `--url ${value} is not a URL; give the origin your app runs at, such as https://api.example.com` };
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return { error: `--url ${value}: use an https:// URL (or http://localhost while you develop)` };
  }
  if ((parsed.pathname !== "/" && parsed.pathname !== "") || parsed.search || parsed.hash || parsed.username) {
    return { error: `--url ${value}: give only the origin, such as ${parsed.origin}; the JWK Set URL is made from it` };
  }
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(parsed.hostname);
  if (parsed.protocol === "http:" && !local) {
    return {
      error: `--url ${value}: plain http is accepted only for localhost, 127.0.0.1 and [::1] (latticegate fetches keys over http from nowhere else); use https://${parsed.host}`,
    };
  }
  return { url: parsed.origin };
}

/** An audience from a package or folder name: lower case, letters, digits, `.`, `_` and `-`. */
export function audienceFrom(...names) {
  for (const name of names) {
    const value = String(name ?? "")
      .replace(/^@[^/]*\//, "")
      .toLowerCase()
      .replace(/[^a-z0-9._-]+/g, "-")
      .replace(/^[-._]+|[-._]+$/g, "");
    if (value !== "") return value;
  }
  return "api";
}
