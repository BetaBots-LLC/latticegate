---
title: Releasing
status: living document
date: 2026-12-05
---

# Releasing

How a version of latticegate gets from `main` to the registries, and the
one-time setup behind it. All crates and both npm packages share one version
number.

> [!warning] Publishing is permanent
> A version published to crates.io or npm can be yanked or deprecated but
> never replaced, and a package name, once taken, stays taken. Run the dry
> runs first.

## Where things are published

| What | Where | Name |
| --- | --- | --- |
| Rust crates (12) | [crates.io](https://crates.io) | `latticegate`, `latticegate-jose`, `latticegate-tower`, `latticegate-policy`, `latticegate-cli`, `latticegate-mlkem`, `latticegate-mldsa`, `latticegate-keccak`, `latticegate-ct`, `latticegate-ct-grind`, `latticegate-dit`, `latticegate-rng` |
| API documentation for the crates | [docs.rs](https://docs.rs) | built automatically after each crates.io release |
| JavaScript package | [npm](https://www.npmjs.com) | `latticegate` |
| MCP server | npm, then the [MCP Registry](https://registry.modelcontextprotocol.io) | `latticegate-mcp` / `io.github.BetaBots-LLC/latticegate` |
| Command-line binaries (Linux x86-64 and arm64, macOS arm64 and x86-64, Windows x86-64) | GitHub Releases | `latticegate-<version>-<target>.tar.gz` / `.zip`, with `SHA256SUMS` and build attestations |

Not published anywhere: `bindings/wasm` (it is inside the npm package),
`interop/`, the examples and the test harnesses.

## One-time setup

### Accounts

1. **npm.** Create or sign in to an account at npmjs.com and turn on
   two-factor authentication (a security key or passkey). Then, on your
   machine: `npm login`.
   Optional but recommended: create the free npm organization `latticegate`,
   which reserves the `@latticegate/` scope so that nobody else can publish
   look-alike packages under it.
2. **crates.io.** Sign in at crates.io with GitHub and verify your e-mail
   address (crates.io refuses to publish without one). Create an API token
   under Account Settings → API Tokens with the scopes `publish-new` and
   `publish-update` and an expiry of a few days: it is only needed for the
   first release. Then: `cargo login` and paste the token.

### The first release of a package is done by hand

Both registries require a package to exist before they let a GitHub workflow
publish it, so the first version of each package is published from a
maintainer's machine:

```sh
git switch main && git pull            # the commit to release, with CI green
python3 scripts/check-release-version.py v0.1.0

scripts/publish-crates.sh --dry-run    # packages and builds all 12 crates, uploads nothing
scripts/publish-npm.sh --dry-run       # builds, packs and lists both tarballs, uploads nothing

scripts/publish-crates.sh --execute    # about ten minutes: each crate waits for the previous one
scripts/publish-npm.sh --execute       # npm asks for your second factor, once per package
```

Both scripts skip what is already published, so they can be re-run after an
interruption. Packages published this way have no provenance statement;
every later version, published by the workflow, has one.

Then tag the commit and push the tag (`git tag v0.1.0 && git push origin
v0.1.0`). The release workflow sees that nothing is left to publish, so it
asks neither registry for anything; it builds the command-line binaries and
creates the GitHub release.

### Trusted publishing (no stored tokens)

After the first release, tell each registry to accept releases from this
repository's `release.yml` workflow. Nothing secret is stored in GitHub: the
registries check the workflow's signed identity.

- **crates.io**, for each of the 12 crates: the crate's page → Settings →
  Trusted Publishing → Add. Repository owner `BetaBots-LLC`, repository
  `latticegate`, workflow `release.yml`, environment `release`.
- **npm**, for `latticegate` and `latticegate-mcp`: the package's page →
  Settings → Trusted Publisher → GitHub Actions. Organization or user
  `BetaBots-LLC`, repository `latticegate`, workflow filename `release.yml`,
  environment `release`. Then, under Publishing access, choose "Require
  two-factor authentication and disallow tokens".
- Delete the crates.io API token from the first release.

The `release` environment in this repository's settings requires a
maintainer's approval before a publishing job runs and accepts only version
tags.

## Every later release

1. On a branch: set the new version in `Cargo.toml` (`[workspace.package]`
   and the `latticegate-*` entries under `[workspace.dependencies]`),
   `bindings/wasm/Cargo.toml`, `packages/latticegate/package.json`,
   `packages/mcp/package.json`, `packages/mcp/server.json` and
   `CITATION.cff`; run `cargo update --workspace` and `pnpm install`; move the
   "Unreleased" entries of `CHANGELOG.md` into a section `## [x.y.z] - date`.
   `python3 scripts/check-release-version.py vx.y.z` checks all of it.
   Then take out what marked the release's contents as unreleased: the
   "Not in …" notes in the READMEs and recipes (`grep -rn "Not in 0\." --include="*.md" .`),
   and the names in `unreleasedAdapters` in `site/src/content/facts.ts`, so
   that the home page lists the new adapters.
2. Run `scripts/deep-vectors.sh` (hours) on that commit and record the result
   in `crates/mldsa/CONFORMANCE.md`.
3. Merge the branch. When CI is green on `main`, rehearse: Actions → release →
   Run workflow. A run started by hand publishes nothing.
4. Tag and push: `git tag vx.y.z && git push origin vx.y.z`.
5. Approve the two publishing jobs when GitHub asks. The workflow publishes
   the crates and the npm packages, builds the binaries on five targets,
   attaches a signed build attestation to each archive and creates the GitHub
   release with the changelog section as its notes.
6. Check: `cargo install latticegate-cli --locked` and `npm view latticegate`
   show the new version; docs.rs has built the crates.

If a job fails, fix the cause and re-run the failed jobs: nothing is
published twice.

## The MCP Registry

After `latticegate-mcp` is on npm (the registry holds metadata only and checks
the `mcpName` field of the published package against
`packages/mcp/server.json`):

```sh
brew install mcp-publisher
cd packages/mcp
mcp-publisher validate
mcp-publisher login github      # as a member of the BetaBots-LLC organization
mcp-publisher publish
```

The registry is in preview; its rules may change.

## If a release is bad

- **crates.io:** `cargo yank --version x.y.z <crate>` stops new projects from
  selecting it; existing lockfiles keep working. Publish a fixed patch
  version.
- **npm:** `npm deprecate latticegate@x.y.z "reason; use x.y.z+1"`. Do not
  unpublish: it breaks everyone who installed it.
- A vulnerability goes through [SECURITY.md](../SECURITY.md) first.

## What a release may claim

Nothing beyond [compliance.md](compliance.md). Until the evidence there
changes, every release is described as experimental and unaudited, in the
changelog, the release notes and the package descriptions.
