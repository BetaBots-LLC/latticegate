// The quick starts: one page per framework at /docs/start/<id>, and the
// identity providers of the stack picker. plugins/start-pages.ts writes each
// page at build time from the entries below and the repository's tested
// files: no code is written here, only which file shows what, and the
// sentences around it.
//
// To add a framework: one entry in `frameworks`, whose `protect` and `test`
// name files that a test runs (plugins/tested-sources.ts says which files
// count; for the npm package, a file under packages/latticegate/examples/kit/
// with a `// readme:start` ... `// readme:end` region, imported by a test
// under packages/latticegate/test/). Its page, its place in the sidebar, the
// picker, the tabs of every code block that shows the same example, the
// Markdown twin and the site's llms.txt follow. The build fails if a
// framework adapter that the npm package exports has no entry here
// (src/content/stack.ts), or if a file named here is not run by a test.
//
// Text is Markdown; links are relative to docs/start/ (the pages' place in
// the repository, though no file is written there).

export type Language = "ts" | "rust";

export type Framework = {
  /** The page is /docs/start/<id>. For an npm adapter, also its subpath: `latticegate/<id>`. */
  id: string;
  name: string;
  language: Language;
  /** What the reader installs and imports it from: `latticegate/<id>`, or the crate. */
  package: string;
  /** The few lines that protect a route: a tested file, and what to know before reading it. */
  protect: { file: string; text: string };
  /** The test of that route: a tested file, and how to run it. */
  test: { file: string; text: string };
};

export type Provider = {
  /** `#with-<id>` on a quick start shows this provider's step. */
  id: string;
  /** The picker's label. */
  name: string;
  /** The heading of its step on a quick start. */
  title: string;
  /** Where its tokens come from: a tested file. */
  file: string;
  /** Before the code. */
  text: string;
  /** After the code: how step 3 names the issuer, and where to read more. */
  after: string;
};

/** What every page of one language shows: where its install command and its refusal table come from. */
export const languages: Record<
  Language,
  {
    label: string;
    /** A Markdown file and the heading of the section whose first install command is shown. */
    install: { file: string; heading: string; pattern: RegExp };
    /** The paragraphs and table that say what a refused request gets: from the block starting `from`, `blocks` blocks. */
    refusal: { file: string; heading: string; from: string; blocks: number };
    /** Where to read on. */
    next: string[];
  }
> = {
  ts: {
    label: "TypeScript",
    install: { file: "packages/latticegate/README.md", heading: "Install", pattern: /^(npm install latticegate)\b/m },
    refusal: {
      file: "packages/latticegate/README.md",
      heading: "Protect an API in five minutes",
      from: "A request reaches your handler only with",
      blocks: 3,
    },
    next: [
      "[JavaScript and TypeScript](../../packages/latticegate/README.md#protect-an-api-in-five-minutes): every option of `requireAuth`, typed claims, key rotation and sessions.",
      "[Recipes](../recipes/README.md): tested code for one task each.",
      "[Error codes](../errors.md): what each `ERR_*` code in `onError` means, and what to change.",
    ],
  },
  rust: {
    label: "Rust",
    install: {
      file: "crates/tower/README.md",
      heading: "Five-minute start",
      pattern: /`(cargo add latticegate-tower[^`]*)`/,
    },
    refusal: {
      file: "crates/tower/README.md",
      heading: "What the client sees",
      from: "The layer answers by itself",
      blocks: 2,
    },
    next: [
      "[Rust: Tower and axum](../../crates/tower/README.md): every option of the layer, typed claims, key rotation.",
      "[Protect an axum API](../recipes/protect-an-axum-api.md): the recipe, with the scopes and the log line of each refusal.",
      "[Rust: tokens and keys](../../crates/jose/README.md): issuing tokens in Rust with `AccessTokenIssuer`.",
    ],
  },
};

const kit = (name: string) => `packages/latticegate/examples/kit/${name}.ts`;

const vitest =
  "`createTestIssuer` from `latticegate/testing` signs real ML-DSA tokens with a key that exists only in the test process, and gives the middleware under test its options: no identity provider, no network. Build the app from its auth options, as here, and run the file with [Vitest](https://vitest.dev).";

export const frameworks: Framework[] = [
  {
    id: "hono",
    name: "Hono",
    language: "ts",
    package: "latticegate/hono",
    protect: {
      file: kit("hono"),
      text: '`requireAuth` from `latticegate/hono` is middleware: put it in front of the routes it protects. The handler reads the verified token with `c.get("auth")`.',
    },
    test: { file: kit("testing-hono"), text: vitest },
  },
  {
    id: "express",
    name: "Express",
    language: "ts",
    package: "latticegate/express",
    protect: {
      file: kit("express"),
      text: "`requireAuth` from `latticegate/express` is middleware for Express 5 or 4: mount it on the path it protects. The handler reads the verified token from `req.auth`.",
    },
    test: { file: kit("testing-express"), text: vitest },
  },
  {
    id: "fastify",
    name: "Fastify",
    language: "ts",
    package: "latticegate/fastify",
    protect: {
      file: kit("fastify"),
      text: "`requireAuth` from `latticegate/fastify` is an `onRequest` hook for Fastify 5: give it to each route it protects, or register `authPlugin` for a whole scope. It runs before Fastify parses the body, so a request without a token gets 401 whatever it sends. The handler reads the verified token from `request.auth`.",
    },
    test: { file: kit("testing-fastify"), text: vitest },
  },
  {
    id: "tanstack-start",
    name: "TanStack Start",
    language: "ts",
    package: "latticegate/tanstack-start",
    protect: {
      file: kit("tanstack-start"),
      text: "`requireAuth` from `latticegate/tanstack-start` is the server part of a request middleware. Put it in front of a server function, as here, or in a server route's `server.middleware`; the handler reads the verified token from `context.auth`, typed.",
    },
    test: {
      file: kit("testing-tanstack-start"),
      text: `${vitest} \`runRequestMiddleware\` runs the middleware against a \`Request\` the way Start runs it, without a running app.`,
    },
  },
  {
    id: "koa",
    name: "Koa",
    language: "ts",
    package: "latticegate/koa",
    protect: {
      file: kit("koa"),
      text: "`requireAuth` from `latticegate/koa` is middleware for Koa 3 or 2: the middleware after it runs only for a verified request, and finds the token in `ctx.state.auth`.",
    },
    test: { file: kit("testing-koa"), text: vitest },
  },
  {
    id: "elysia",
    name: "Elysia",
    language: "ts",
    package: "latticegate/elysia",
    protect: {
      file: kit("elysia"),
      text: "`requireAuth` from `latticegate/elysia` returns the function you give to `.derive()`: the handlers registered after it get `auth`, typed. Routes registered before it stay public.",
    },
    test: { file: kit("testing-elysia"), text: vitest },
  },
  {
    id: "nestjs",
    name: "NestJS",
    language: "ts",
    package: "latticegate/nestjs",
    protect: {
      file: kit("nestjs"),
      text: "`requireAuth` from `latticegate/nestjs` is a guard, on the Express or the Fastify platform: `@UseGuards(auth)` on a controller or a handler, or `app.useGlobalGuards(auth)` for every route. `auth.from(req)` returns the verified token.",
    },
    test: { file: kit("testing-nestjs"), text: vitest },
  },
  {
    id: "axum",
    name: "axum",
    language: "rust",
    package: "latticegate-tower",
    protect: {
      file: "crates/tower/examples/axum_api.rs",
      text: "`AuthLayer` from `latticegate-tower` is a Tower layer: put it in front of your routes with `.layer(auth)`. The `Auth` extractor hands each handler the verified token. This program takes its tokens from the [TanStack Start example](../../examples/tanstack-start-auth/README.md) on port 3030; yours names your issuer.",
    },
    test: {
      file: "crates/tower/tests/example_testing.rs",
      text: "`TestIssuer` signs real ML-DSA tokens with a key that exists only in the test process. It needs the crate's `testing` feature: enable it in `[dev-dependencies]`, never in `[dependencies]` ([details](../../crates/tower/README.md#test-your-routes-feature-testing)). Run the file with `cargo test`.",
    },
  },
];

const exchangeAfter = (recipe: string) =>
  `The exchange is the issuer of your API's tokens: in step 3, \`issuer\` is \`https://edge.example.com\` and \`jwksUri\` is \`https://edge.example.com/.well-known/jwks.json\`. The provider's sign-in and its own tokens stay classical (RS256 or ES256); every hop behind the exchange is ML-DSA. ${recipe}`;

export const providers: Provider[] = [
  {
    id: "none",
    name: "None",
    title: "Your own sign-in",
    file: kit("issuer"),
    text: "After a user signs in, your auth server signs a five-minute ML-DSA access token with `createIssuer` and the key of step 1, and publishes the public keys your API fetches.",
    after:
      "Serve `jwksRoute()` at `https://id.example.com/.well-known/jwks.json`: step 3 names that URL. [Issue and verify a token](../recipes/issue-and-verify.md) has the details.",
  },
  {
    id: "clerk",
    name: "Clerk",
    title: "Clerk",
    file: kit("exchange-clerk"),
    text: "Keep Clerk. Your edge verifies Clerk's session token once and exchanges it for a five-minute ML-DSA token for your API (an OAuth 2.0 token exchange, RFC 8693).",
    after: exchangeAfter("[Exchange a Clerk session token](../recipes/exchange-clerk-token.md) has the details."),
  },
  {
    id: "auth0",
    name: "Auth0",
    title: "Auth0",
    file: kit("exchange-auth0"),
    text: "Keep Auth0. Your edge verifies the Auth0 access token for your API once and exchanges it for a five-minute ML-DSA token for your API (an OAuth 2.0 token exchange, RFC 8693).",
    after: exchangeAfter("[Exchange an Auth0 access token](../recipes/exchange-auth0-token.md) has the details."),
  },
  {
    id: "supabase",
    name: "Supabase",
    title: "Supabase",
    file: kit("exchange-supabase"),
    text: "Keep Supabase Auth, with asymmetric JWT signing keys (projects on the shared HS256 secret are refused). Your edge verifies the user's access token once and exchanges it for a five-minute ML-DSA token for your API (an OAuth 2.0 token exchange, RFC 8693).",
    after: exchangeAfter("[Exchange a Supabase access token](../recipes/exchange-supabase-token.md) has the details."),
  },
  {
    id: "better-auth",
    name: "Better Auth",
    title: "Better Auth",
    file: kit("better-auth"),
    text: "Better Auth signs users in on your server. The `postQuantumTokens` plugin gives each signed-in user a five-minute ML-DSA token for your API, on the server only: the browser never receives it.",
    after:
      "In step 3, `issuer` is `https://app.example.com` and `jwksUri` is `https://app.example.com/api/auth/latticegate/jwks`. [Post-quantum tokens for Better Auth](../recipes/better-auth.md) has the details.",
  },
  {
    id: "oidc",
    name: "Any OpenID Connect provider",
    title: "Any OpenID Connect provider",
    file: kit("exchange-oidc"),
    text: "Okta, Microsoft Entra, Keycloak and other providers whose access tokens are JWTs. Your edge verifies the provider's access token for your API once and exchanges it for a five-minute ML-DSA token (an OAuth 2.0 token exchange, RFC 8693). Providers whose access tokens are untyped (Entra, Keycloak) need `allowUntypedTokens: true`; Google cannot be used, because its access tokens are not JWTs.",
    after: exchangeAfter(
      "The `oidc` preset is in the [JavaScript guide](../../packages/latticegate/README.md#latticegateexchange-exchange-provider-tokens-for-post-quantum-tokens).",
    ),
  },
];

/** The sidebar entries of the quick starts (docs.manifest.ts). No file exists at `source`: the page is generated. */
export const startEntries = [
  { source: "docs/start/README.md", slug: "start", title: "Choose your stack", generated: true },
  { source: "docs/what-changes.md", slug: "start/what-changes", title: "What changes for you" },
  ...frameworks.map((framework) => ({
    source: `docs/start/${framework.id}.md`,
    slug: `start/${framework.id}`,
    title: framework.name,
    pageTitle: `${framework.name} quick start`,
    section: "By framework",
    generated: true,
  })),
];

/** Where the quick starts' text and code choices live: the pages' "Edit" and "Source" links. */
export const START_MANIFEST = "site/start.manifest.ts";
