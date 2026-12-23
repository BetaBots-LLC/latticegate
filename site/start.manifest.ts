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
// The starter, `npm create latticegate`, writes the same files into a
// project (packages/create-latticegate, ADR 0009): an npm framework also names
// its `dependency`, and after a change to an entry or to a file it names,
// `node packages/create-latticegate/scripts/build-templates.mjs` updates the
// starter's templates (CI fails until it is run).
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
  /**
   * npm frameworks: the dependency in a project's package.json that says the project uses this
   * framework. `npm create latticegate` (packages/create-latticegate) detects the framework by it.
   */
  dependency?: string;
  /** The few lines that protect a route: a tested file, and what to know before reading it. */
  protect: { file: string; text: string };
  /** The test of that route: a tested file, and how to run it. */
  test: { file: string; text: string };
  /** Where the page's code runs as a whole app: a sentence, with links to its folder under examples/. */
  example?: string;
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

const REPOSITORY = "https://github.com/BetaBots-LLC/latticegate";

/**
 * An npm example: examples/<id>, what `npm create latticegate` writes into an empty folder
 * (packages/create-latticegate/scripts/build-examples.mjs), outside the pnpm workspace, so that it
 * also opens in StackBlitz. The link follows StackBlitz's documented form for a folder of a
 * GitHub repository: https://stackblitz.com/github/<owner>/<repo>/tree/<branch>/<path>.
 */
const runnable = (id: string) =>
  `This page as a whole app, with your own sign-in as the issuer, its test and a README: [examples/${id}](${REPOSITORY}/tree/main/examples/${id}) on GitHub, or [open it in StackBlitz](https://stackblitz.com/github/BetaBots-LLC/latticegate/tree/main/examples/${id}), an editor in the browser, where \`npm create latticegate\` in the terminal makes the signing key that \`npm run dev\` needs.`;

const vitest =
  "`createTestIssuer` from `latticegate/testing` signs real ML-DSA tokens with a key that exists only in the test process, and gives the middleware under test its options: no identity provider, no network. Build the app from its auth options, as here, and run the file with [Vitest](https://vitest.dev).";

export const frameworks: Framework[] = [
  {
    id: "hono",
    name: "Hono",
    language: "ts",
    package: "latticegate/hono",
    dependency: "hono",
    protect: {
      file: kit("hono"),
      text: '`requireAuth` from `latticegate/hono` is middleware: put it in front of the routes it protects. The handler reads the verified token with `c.get("auth")`.',
    },
    test: { file: kit("testing-hono"), text: vitest },
    example: runnable("hono"),
  },
  {
    id: "express",
    name: "Express",
    language: "ts",
    package: "latticegate/express",
    dependency: "express",
    protect: {
      file: kit("express"),
      text: "`requireAuth` from `latticegate/express` is middleware for Express 5 or 4: mount it on the path it protects. The handler reads the verified token from `req.auth`.",
    },
    test: { file: kit("testing-express"), text: vitest },
    example: runnable("express"),
  },
  {
    id: "fastify",
    name: "Fastify",
    language: "ts",
    package: "latticegate/fastify",
    dependency: "fastify",
    protect: {
      file: kit("fastify"),
      text: "`requireAuth` from `latticegate/fastify` is an `onRequest` hook for Fastify 5: give it to each route it protects, or register `authPlugin` for a whole scope. It runs before Fastify parses the body, so a request without a token gets 401 whatever it sends. The handler reads the verified token from `request.auth`.",
    },
    test: { file: kit("testing-fastify"), text: vitest },
    example: runnable("fastify"),
  },
  {
    id: "tanstack-start",
    name: "TanStack Start",
    language: "ts",
    package: "latticegate/tanstack-start",
    dependency: "@tanstack/react-start",
    protect: {
      file: kit("tanstack-start"),
      text: "`requireAuth` from `latticegate/tanstack-start` is the server part of a request middleware. Put it in front of a server function, as here, or in a server route's `server.middleware`; the handler reads the verified token from `context.auth`, typed.",
    },
    test: {
      file: kit("testing-tanstack-start"),
      text: `${vitest} \`runRequestMiddleware\` runs the middleware against a \`Request\` the way Start runs it, without a running app.`,
    },
    example:
      "A complete sign-in flow around this middleware, with sessions and tests: [examples/tanstack-start-auth](../../examples/tanstack-start-auth/README.md), which runs inside the repository.",
  },
  {
    id: "koa",
    name: "Koa",
    language: "ts",
    package: "latticegate/koa",
    dependency: "koa",
    protect: {
      file: kit("koa"),
      text: "`requireAuth` from `latticegate/koa` is middleware for Koa 3 or 2: the middleware after it runs only for a verified request, and finds the token in `ctx.state.auth`.",
    },
    test: { file: kit("testing-koa"), text: vitest },
    example: runnable("koa"),
  },
  {
    id: "elysia",
    name: "Elysia",
    language: "ts",
    package: "latticegate/elysia",
    dependency: "elysia",
    protect: {
      file: kit("elysia"),
      text: "`requireAuth` from `latticegate/elysia` returns the function you give to `.derive()`: the handlers registered after it get `auth`, typed. Its `onRequest`, given to `.onRequest()`, refuses a request without a valid token before Elysia parses its body, and `derive` takes the token it verified. Elysia runs `onRequest` for every request of the app, routes registered before it included: serve what must stay public (the JWK Set) outside the app, as the example app below does, or call the hook only for the paths you protect. `.derive(requireAuth(options))` alone refuses only after Elysia parsed the body of a route that reads it.",
    },
    test: { file: kit("testing-elysia"), text: vitest },
    example: runnable("elysia"),
  },
  {
    id: "nestjs",
    name: "NestJS",
    language: "ts",
    package: "latticegate/nestjs",
    dependency: "@nestjs/core",
    protect: {
      file: kit("nestjs"),
      text: '`requireAuth` from `latticegate/nestjs` is a guard, on the Express or the Fastify platform: `@UseGuards(auth)` on a controller or a handler, or `app.useGlobalGuards(auth)` for every route. `auth.from(req)` returns the verified token. Nest runs guards after it has parsed the body, so also register `auth.middleware` in `main.ts`, before `app.listen()`: `app.use("/api", auth.middleware)` refuses a request without a valid token before Nest parses its body, and the guard takes the token it verified.',
    },
    test: { file: kit("testing-nestjs"), text: vitest },
    example: runnable("nestjs"),
  },
  {
    id: "sveltekit",
    name: "SvelteKit",
    language: "ts",
    package: "latticegate/sveltekit",
    dependency: "@sveltejs/kit",
    protect: {
      file: kit("sveltekit"),
      text: "`requireAuth` from `latticegate/sveltekit` is a `handle` hook for SvelteKit 3: export it from `src/hooks.server.ts`, or put it in SvelteKit's `sequence(...)`. A `+server.ts` handler, `load` function or form action reads the verified token from `event.locals.auth`. Exported as it is, the hook asks every request for a token; `requireAuth(options).under(\"/api\")` asks only for `/api` and the routes below it, by the route SvelteKit matched: do not compare `event.url.pathname` yourself (`/%61pi/orders` is `/api/orders` to SvelteKit). It does not cover a route with a required parameter in front of the prefix (`[lang]/api/orders`: put the fixed part first, `api/[lang]/orders`) or a prerendered page, and with remote functions on it asks every remote function call a client makes for a token. **Not in 0.2.0:** `under` comes in 0.2.1; with 0.2.0, export the hook for every request, or read the token in each protected route with `auth.from(event)`, which throws for a request the hook did not check. SvelteKit's own CSRF check answers a `POST` without a `Content-Type` from another origin before any hook: send `Content-Type: application/json` from API clients.",
    },
    test: {
      file: kit("testing-sveltekit"),
      text: "`createTestIssuer` from `latticegate/testing` signs real ML-DSA tokens with a key that exists only in the test process, and gives the hook under test its options: no identity provider, no network. The test calls the hook as SvelteKit does, with the request, its `locals` and `resolve`; run the file with [Vitest](https://vitest.dev).",
    },
    example: `${runnable("sveltekit")} **Not in 0.2.0:** the example needs latticegate 0.2.1, which is not released yet; until then it runs in the repository's CI.`,
  },
  {
    id: "h3",
    name: "H3",
    language: "ts",
    package: "latticegate/h3",
    dependency: "h3",
    protect: {
      file: kit("h3"),
      text: "`requireAuth` from `latticegate/h3` is middleware for H3 2 and H3 1: `app.use(auth)` for every route after it, or, in a Nitro or Nuxt server route, `export default defineEventHandler(auth.protect((event, token) => ...))`, where the handler receives the verified token. `auth.from(event)` gives it in a handler behind the middleware.",
    },
    test: { file: kit("testing-h3"), text: vitest },
    example: runnable("h3"),
  },
  {
    id: "astro",
    name: "Astro",
    language: "ts",
    package: "latticegate/astro",
    dependency: "astro",
    protect: {
      file: kit("astro"),
      text: '`requireAuth` from `latticegate/astro` is an `onRequest` middleware for Astro 7: export it from `src/middleware.ts`, or put it in Astro\'s `sequence(...)`. Endpoints and pages rendered on demand (`export const prerender = false`) read the verified token from `context.locals.auth`; a prerendered page is a file that no middleware protects. Exported as it is, the middleware asks every request for a token; `requireAuth(options).under("/api")` asks only for `/api` and the routes below it, by the route Astro matched as well as by the path: do not compare `context.url.pathname` yourself. Actions and server islands have paths of their own (add `"/_actions"` or `"/_server-islands"` to cover them), and a route with a required parameter in front of the prefix (`[lang]/api/orders`) is not below it. Where Astro\'s route cache is on, the middleware turns it off for a request that is asked for a token and takes the fields it stores by off the answer; do not ask for the cache on a route behind a token. **Not in 0.2.0:** `under` comes in 0.2.1; with 0.2.0, export the middleware for every request, or read the token in each protected endpoint with `auth.from(context)`, which throws for a request the middleware did not check.',
    },
    test: {
      file: kit("testing-astro"),
      text: "`createTestIssuer` from `latticegate/testing` signs real ML-DSA tokens with a key that exists only in the test process, and gives the middleware under test its options: no identity provider, no network. The test calls the middleware as Astro does, with the request, its `locals` and `next`; run the file with [Vitest](https://vitest.dev).",
    },
    example: `${runnable("astro")} **Not in 0.2.0:** the example needs latticegate 0.2.1, which is not released yet; until then it runs in the repository's CI.`,
  },
  {
    id: "react-router",
    name: "React Router",
    language: "ts",
    package: "latticegate/react-router",
    dependency: "@react-router/dev",
    protect: {
      file: kit("react-router"),
      text: "`requireAuth` from `latticegate/react-router` wraps the loaders and actions of React Router 8 in framework mode: `auth.protect((args, token) => ...)` runs your function only with a verified token, its second argument. For a route and its children, `export const middleware = [auth.middleware]`, and `auth.from(context)` in their loaders and actions.",
    },
    test: {
      file: kit("testing-react-router"),
      text: "`createTestIssuer` from `latticegate/testing` signs real ML-DSA tokens with a key that exists only in the test process, and gives the loader under test its options: no identity provider, no network. The test calls the loader as React Router does, with the request; a refused request makes it throw the answer. Run the file with [Vitest](https://vitest.dev).",
    },
    example: runnable("react-router"),
  },
  {
    id: "axum",
    name: "axum",
    language: "rust",
    package: "latticegate-tower",
    protect: {
      file: "examples/axum/src/main.rs",
      text: "`AuthLayer` from `latticegate-tower` is a Tower layer: put it in front of your routes with `.layer(auth)`, and every request it refuses is answered before your handler runs. The `Auth` extractor hands each handler the verified token. This program is also its own issuer, so that it runs alone: `AccessTokenIssuer` signs tokens with the key that `cargo run -- keygen` makes, and `ServeJwks` publishes its public key, where the layer fetches it. In production the issuer is your sign-in (step 2), and the layer names its URL.",
    },
    test: {
      file: "examples/axum/tests/orders.rs",
      text: "`TestIssuer` signs real ML-DSA tokens with a key that exists only in the test process, and gives the routes a layer that trusts that key alone. It needs the crate's `testing` feature: enable it in `[dev-dependencies]`, never in `[dependencies]` ([details](../../crates/tower/README.md#test-your-routes-feature-testing)). The test includes the program's routes from `src/main.rs`; in a crate with a library, import them instead. Run it with `cargo test`.",
    },
    example: `This page as a program, with its own issuer, its test and a README: [examples/axum](${REPOSITORY}/tree/main/examples/axum) on GitHub (a member of the repository's Cargo workspace: \`cargo test -p latticegate-example-axum\`). A browser-based editor that runs Node.js cannot build it; clone the repository, or copy the folder.`,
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
    id: "workos",
    name: "WorkOS",
    title: "WorkOS",
    file: kit("exchange-workos"),
    text: "Keep WorkOS AuthKit. Your edge verifies the session's access token once and exchanges it for a five-minute ML-DSA token for your API (an OAuth 2.0 token exchange, RFC 8693). WorkOS documents several issuer modes and not the signing algorithm, so copy both from your environment.",
    after: exchangeAfter("[Exchange a WorkOS access token](../recipes/exchange-workos-token.md) has the details."),
  },
  {
    id: "firebase",
    name: "Firebase",
    title: "Firebase Authentication",
    file: kit("exchange-firebase"),
    text: "Keep Firebase Authentication. Your edge verifies the user's Firebase ID token, the token Firebase tells servers to verify, once and exchanges it for a five-minute ML-DSA token for your API (an OAuth 2.0 token exchange, RFC 8693).",
    after: exchangeAfter("[Exchange a Firebase ID token](../recipes/exchange-firebase-token.md) has the details."),
  },
  {
    id: "cognito",
    name: "Amazon Cognito",
    title: "Amazon Cognito",
    file: kit("exchange-cognito"),
    text: "Keep your Amazon Cognito user pool. Your edge verifies the user's access token (not the ID token) once and exchanges it for a five-minute ML-DSA token for your API (an OAuth 2.0 token exchange, RFC 8693).",
    after: exchangeAfter(
      "[Exchange an Amazon Cognito access token](../recipes/exchange-cognito-token.md) has the details.",
    ),
  },
  {
    id: "entra",
    name: "Microsoft Entra ID",
    title: "Microsoft Entra ID",
    file: kit("exchange-entra"),
    text: "Keep Microsoft Entra ID. Your edge verifies the v2.0 access token for your API once and exchanges it for a five-minute ML-DSA token for your API (an OAuth 2.0 token exchange, RFC 8693). Set `requestedAccessTokenVersion` to 2 in your API's app manifest if it still issues v1.0 tokens.",
    after: exchangeAfter(
      "[Exchange a Microsoft Entra ID access token](../recipes/exchange-entra-token.md) has the details.",
    ),
  },
  {
    id: "okta",
    name: "Okta",
    title: "Okta",
    file: kit("exchange-okta"),
    text: "Keep Okta, with a custom authorization server for your API (the org authorization server's tokens are for Okta alone). Your edge verifies its access token once and exchanges it for a five-minute ML-DSA token for your API (an OAuth 2.0 token exchange, RFC 8693).",
    after: exchangeAfter("[Exchange an Okta access token](../recipes/exchange-okta-token.md) has the details."),
  },
  {
    id: "keycloak",
    name: "Keycloak",
    title: "Keycloak",
    file: kit("exchange-keycloak"),
    text: "Keep Keycloak. Your edge verifies the realm's access token, with your service in `aud` through an Audience mapper, once and exchanges it for a five-minute ML-DSA token for your API (an OAuth 2.0 token exchange, RFC 8693).",
    after: exchangeAfter("[Exchange a Keycloak access token](../recipes/exchange-keycloak-token.md) has the details."),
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
    text: "Other providers whose access tokens are JWTs. Your edge verifies the provider's access token for your API once and exchanges it for a five-minute ML-DSA token (an OAuth 2.0 token exchange, RFC 8693). Providers whose access tokens are untyped need `allowUntypedTokens: true`; Google sign-in cannot be used, because its access tokens are not JWTs.",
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
