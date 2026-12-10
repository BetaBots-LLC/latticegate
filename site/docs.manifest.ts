// Which of the repository's Markdown files are published under /docs, at
// which path, with which sidebar title, in which group and order. Contents
// are never copied here: the build reads each source file and fails if one
// is missing, or if a Markdown file under docs/ appears in no group and is
// not one of the ones deliberately left unpublished below: a new document
// is either published or left out on purpose, never forgotten.
//
// `slug` is the path under /docs ("" is /docs itself). `title` is the
// sidebar label and the page's heading; without it the document's own title
// (front matter `title`, else its first heading) is used. `section` groups
// consecutive entries under a sub-heading inside their group. `pageTitle`
// is the page's heading when it differs from the sidebar label. A
// `generated` entry has no file: plugins/start-pages.ts writes it at build
// time (the quick starts, start.manifest.ts), and `source` only says where
// it would be.

import { startEntries } from "./start.manifest.ts";

export type DocsEntry = {
  source: string;
  slug: string;
  title?: string;
  section?: string;
  pageTitle?: string;
  generated?: boolean;
};
export type DocsGroup = { title: string; entries: DocsEntry[] };

const recipe = (name: string): DocsEntry => ({ source: `docs/recipes/${name}.md`, slug: `recipes/${name}` });
const decision = (file: string): DocsEntry => ({
  source: `docs/decisions/${file}.md`,
  slug: `project/decisions/${file}`,
  section: "Decisions",
});

export const docsManifest: DocsGroup[] = [
  {
    title: "Start here",
    entries: [
      { source: "README.md", slug: "", title: "Introduction" },
      { source: "docs/ai-assistants.md", slug: "ai-assistants", title: "With an AI assistant" },
      {
        source: "examples/tanstack-start-auth/README.md",
        slug: "example-sign-in",
        title: "Example: a complete sign-in",
      },
    ],
  },
  { title: "Quick start", entries: startEntries },
  {
    title: "Guides",
    entries: [
      { source: "packages/latticegate/README.md", slug: "guides/javascript", title: "JavaScript and TypeScript" },
      { source: "crates/tower/README.md", slug: "guides/axum", title: "Rust: Tower and axum" },
      { source: "crates/actix/README.md", slug: "guides/actix-web", title: "Rust: actix-web" },
      { source: "crates/jose/README.md", slug: "guides/rust-tokens", title: "Rust: tokens and keys" },
      { source: "crates/latticegate/README.md", slug: "guides/rust-core", title: "Rust: algorithms and hybrids" },
      { source: "crates/policy/README.md", slug: "guides/rust-policy", title: "Rust: policy engine" },
      { source: "go/README.md", slug: "guides/go", title: "Go" },
      { source: "bindings/python/README.md", slug: "guides/python", title: "Python" },
      { source: "docs/scan.md", slug: "guides/scan", title: "Scan for classical cryptography" },
      { source: "packages/aws-kms/README.md", slug: "guides/aws-kms", title: "AWS KMS signer" },
      { source: "signers/aws-kms/README.md", slug: "guides/aws-kms-rust", title: "Rust: AWS KMS signer" },
      { source: "packages/mcp/README.md", slug: "guides/mcp", title: "MCP server" },
    ],
  },
  {
    title: "Recipes",
    entries: [
      { source: "docs/recipes/README.md", slug: "recipes", title: "All recipes" },
      recipe("protect-an-api"),
      recipe("any-framework"),
      recipe("write-an-adapter"),
      { ...recipe("typed-claims"), title: "Typed, validated claims" },
      recipe("test-protected-routes"),
      recipe("protect-an-axum-api"),
      recipe("protect-an-actix-web-api"),
      recipe("protect-a-grpc-service"),
      recipe("issue-and-verify"),
      recipe("service-to-service"),
      recipe("call-an-api"),
      recipe("exchange-clerk-token"),
      recipe("exchange-auth0-token"),
      recipe("exchange-supabase-token"),
      recipe("exchange-workos-token"),
      recipe("exchange-firebase-token"),
      recipe("exchange-cognito-token"),
      recipe("exchange-entra-token"),
      recipe("exchange-okta-token"),
      recipe("exchange-keycloak-token"),
      recipe("better-auth"),
      recipe("server-side-session"),
      recipe("publish-jwks"),
      recipe("rotate-signing-key"),
      recipe("sign-with-aws-kms"),
      recipe("handle-errors"),
      recipe("single-token"),
      recipe("migration-verify"),
      recipe("watch-a-migration"),
      recipe("policy-profiles"),
      recipe("token-size"),
      recipe("sign-bytes"),
      recipe("shared-secret"),
      { ...recipe("migrate-from-jsonwebtoken"), section: "Coming from another library" },
      { ...recipe("migrate-from-jose"), section: "Coming from another library" },
      { ...recipe("migrate-from-jsonwebtoken-rust"), section: "Coming from another library" },
    ],
  },
  {
    title: "Reference",
    entries: [
      { source: "docs/errors.md", slug: "reference/errors", title: "Error codes" },
      { source: "docs/telemetry.md", slug: "reference/telemetry", title: "Telemetry" },
      { source: "docs/profiles.md", slug: "reference/profiles", title: "Policy profiles" },
      { source: "crates/cli/README.md", slug: "reference/cli", title: "Command-line tool" },
    ],
  },
  {
    title: "Concepts",
    entries: [
      { source: "docs/architecture.md", slug: "concepts/architecture", title: "Architecture" },
      { source: "docs/threat-model.md", slug: "concepts/threat-model", title: "Threat model" },
      { source: "docs/compliance.md", slug: "concepts/compliance", title: "Compliance and claims" },
      { source: "docs/parity.md", slug: "concepts/parity", title: "Rust and TypeScript parity" },
      { source: "docs/versioning.md", slug: "concepts/versioning", title: "Versioning and stability" },
    ],
  },
  {
    title: "Project",
    entries: [
      { source: "docs/roadmap.md", slug: "project/roadmap", title: "Roadmap" },
      { source: "CHANGELOG.md", slug: "project/changelog", title: "Changelog" },
      { source: "CONTRIBUTING.md", slug: "project/contributing", title: "Contributing" },
      { source: "GOVERNANCE.md", slug: "project/governance", title: "Governance" },
      { source: "SECURITY.md", slug: "project/security", title: "Security policy" },
      { source: "docs/releasing.md", slug: "project/releasing", title: "Releasing" },
      { source: "docs/fuzzing.md", slug: "project/fuzzing", title: "Fuzzing" },
      { source: "docs/ai-assistance.md", slug: "project/ai-assistance", title: "How AI is used here" },
      decision("0001-rust-as-the-implementation-language"),
      decision("0002-first-party-primitives-with-a-backend-seam"),
      decision("0003-constant-time-strategy"),
      decision("0004-seed-only-private-keys"),
      decision("0005-http-middleware-and-its-dependencies"),
      decision("0006-token-exchange-accepts-classical-signatures"),
      decision("0007-data-independent-timing-on-aarch64"),
      decision("0008-command-line-tool-on-npm-and-binstall"),
      decision("0009-starter-create-latticegate"),
      decision("0010-a-client-fetch-in-the-npm-package"),
      decision("0011-telemetry"),
      decision("0012-slh-dsa"),
      decision("0013-actix-web-and-tonic"),
      decision("0014-runtime-cryptography-in-javascript"),
      decision("0015-go-module"),
      decision("0016-a-second-backend-aws-lc"),
      decision("0017-python-package"),
      decision("0018-pre-hash-strength-is-checked-by-default"),
      decision("0019-remote-signers"),
      decision("0020-scan"),
      decision("0021-expanded-ml-kem-key-import-check"),
    ],
  },
];

/** Markdown under docs/ that is deliberately not published (research notes and specifications). */
export const unpublished = ["docs/research/", "docs/specs/"];
