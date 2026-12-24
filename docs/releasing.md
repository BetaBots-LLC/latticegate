---
title: Releasing
status: living document
date: 2026-12-12
---

# Releasing

How a version of latticegate gets from `main` to the registries, and the
one-time setup behind it. All crates and all npm packages share one version
number.

> [!warning] Publishing is permanent
> A version published to crates.io or npm can be yanked or deprecated but
> never replaced, and a package name, once taken, stays taken. Run the dry
> runs first.

## Where things are published

| What | Where | Name |
| --- | --- | --- |
| Rust crates (13) | [crates.io](https://crates.io) | `latticegate`, `latticegate-jose`, `latticegate-tower`, `latticegate-policy`, `latticegate-cli`, `latticegate-mlkem`, `latticegate-mldsa`, `latticegate-slhdsa` (new in 0.2.0; [first release by hand](#the-first-release-of-latticegate-actix)), `latticegate-keccak`, `latticegate-ct`, `latticegate-ct-grind`, `latticegate-dit`, `latticegate-rng` |
| Rust crate for actix-web (new in 0.2.0; [first release by hand](#the-first-release-of-latticegate-actix)) | [crates.io](https://crates.io) | `latticegate-actix` |
| Rust crate for signing in AWS KMS, outside the Cargo workspace (new in 0.2.0; [first release by hand](#the-first-release-of-latticegate-aws-kms)) | [crates.io](https://crates.io) | `latticegate-aws-kms` |
| API documentation for the crates | [docs.rs](https://docs.rs) | built automatically after each crates.io release |
| JavaScript package | [npm](https://www.npmjs.com) | `latticegate` |
| MCP server | npm, then the [MCP Registry](https://registry.modelcontextprotocol.io) | `latticegate-mcp` / `io.github.BetaBots-LLC/latticegate` |
| The signer for AWS KMS (new in 0.2.0; [first release by hand](#the-first-release-of-latticegate-aws-kms)) | npm | `latticegate-aws-kms` |
| The starter that `npm create latticegate` runs (new in 0.2.0; [first release by hand](#the-first-release-of-create-latticegate)) | npm | `create-latticegate` |
| Command-line binaries (Linux x86-64 and arm64, static musl; macOS arm64 and x86-64; Windows x86-64) | GitHub Releases | `latticegate-<version>-<target>.tar.gz` / `.zip`, with `SHA256SUMS` and build attestations |
| The same binaries for JavaScript projects (new in 0.2.0; [first release by hand](#the-first-release-of-the-command-line-tools-npm-packages)) | npm | `latticegate-cli` (the launcher, command `latticegate`) and `latticegate-cli-linux-x64`, `-linux-arm64`, `-darwin-arm64`, `-darwin-x64`, `-win32-x64` (one binary each) |
| Homebrew formula (new in 0.2.0) | GitHub Releases | `latticegate.rb`, copied by hand into a tap ([below](#homebrew-tap)) |
| Go module (new in 0.2.0) | a git tag of this repository, served by the Go module proxy | `github.com/BetaBots-LLC/latticegate/go`, tag `go/vx.y.z` ([below](#the-go-module)) |
| Python package (new in 0.2.0; a [pending publisher](#the-python-package) before the tag): seven abi3 wheels (manylinux_2_28 and musllinux_1_2 x86-64 and ARM64, macOS ARM64 and x86-64, Windows x86-64) and the sdist, with PEP 740 attestations | [PyPI](https://pypi.org) | `latticegate` ([below](#the-python-package)) |

`cargo binstall latticegate-cli` needs nothing published: it reads
`[package.metadata.binstall]` from the crate on crates.io and downloads the
archive from the GitHub release. Why the command-line tool is published
this way: [ADR 0008](decisions/0008-command-line-tool-on-npm-and-binstall.md);
the starter: [ADR 0009](decisions/0009-starter-create-latticegate.md).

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
   `publish-update` and an expiry of a few days: it is only needed for a
   release that contains a crate never published before (the first
   release, and 0.2.0). Then: `cargo login` and paste the token.

### The first release of a package is done by hand

Both registries require a package to exist before they let a GitHub workflow
publish it, so the first version of each package is published from a
maintainer's machine:

```sh
git switch main && git pull            # the commit to release, with CI green
python3 scripts/check-release-version.py v0.1.0

scripts/publish-crates.sh --dry-run    # packages and builds the workspace's 14 crates, packages latticegate-aws-kms, uploads nothing
scripts/publish-npm.sh --dry-run       # builds, packs and lists the tarballs, uploads nothing

scripts/publish-crates.sh --execute    # about ten minutes: each crate waits for the previous one
scripts/publish-npm.sh --execute       # npm asks for your second factor, once per package
```

Both scripts skip what is already published, so they can be re-run after an
interruption. Packages published this way have no provenance statement;
every later version, published by the workflow, has one.

The same holds for a crate added after the first release. The release
workflow cannot publish a crate that has never been on crates.io (it has no
trusted publisher yet) and would stop at it, so the release that first
contains a new crate is published by hand, as above:
`scripts/publish-crates.sh --execute` from the release commit, before the
tag is pushed, publishes every crate of the new version in order, and the
workflow then finds nothing left to publish. Afterwards, register the
workflow as the new crate's trusted publisher on crates.io (below), so that
later versions get provenance. `latticegate-slhdsa`, `latticegate-actix`
and `latticegate-aws-kms` are such crates: they are new in 0.2.0.

Then tag the commit and push the tag (`git tag v0.1.0 && git push origin
v0.1.0`). The release workflow sees that nothing is left to publish, so it
asks neither registry for anything; it builds the command-line binaries and
creates the GitHub release.

### The first release of the command-line tool's npm packages

The six packages of the command-line tool (`latticegate-cli` and the five
`latticegate-cli-<platform>` packages) hold the binaries that the release
workflow builds after the tag, so their first version is published by hand
*after* the GitHub release exists, from its archives (0.2.0 in the commands
below). The workflow's
`npm-cli` job leaves packages that have never been on npm alone, and says
so in its log.

```sh
git switch --detach v0.2.0                 # the tagged commit: the scripts and packages/cli as released
mkdir ../archives && cd ../archives        # an empty directory
gh release download v0.2.0 --repo BetaBots-LLC/latticegate --pattern 'latticegate-0.2.0-*'
for f in latticegate-0.2.0-*; do gh attestation verify "$f" --repo BetaBots-LLC/latticegate; done   # every one must succeed
shasum -a 256 latticegate-0.2.0-*          # compare with SHA256SUMS on the release page
cd -

python3 scripts/assemble-npm-cli.py ../archives ../npm-cli   # six tarballs; checks each binary's target and that Linux ones are static
scripts/test-npm-cli.sh ../npm-cli         # installs them in clean node:24 containers and runs npx latticegate; needs Docker
scripts/publish-npm-cli.sh ../npm-cli --dry-run
scripts/publish-npm-cli.sh ../npm-cli --execute   # platform packages first, then latticegate-cli; npm asks for your second factor
```

`scripts/test-npm-cli.sh` tests the Linux package of the machine's own
architecture; on a Mac also run `npx latticegate --version` from a project
that installed `../npm-cli/latticegate-cli-*.tgz` and the `darwin` tarball
for your Mac. Packages published by hand have no provenance statement;
from the next release on the workflow publishes them with one. Then set up
their trusted publishers (below).

### The first release of create-latticegate

`create-latticegate`, the starter, is new in 0.2.0, after the other npm
packages had their first release. The release workflow publishes only
packages that are already on npm (`scripts/publish-npm.sh --execute
--skip-new`), so it leaves this one alone and says so in its log. Once the
workflow has published `latticegate` and `latticegate-mcp` 0.2.0, publish it
by hand from the tagged commit:

```sh
git switch --detach v0.2.0
scripts/publish-npm.sh --dry-run       # checks that templates.json is what the tested examples make
scripts/publish-npm.sh --execute       # latticegate and latticegate-mcp are skipped (already on npm); npm asks for your second factor
```

The same run publishes the npm package `latticegate-aws-kms`, also new in
0.2.0 ([below](#the-first-release-of-latticegate-aws-kms)), before
`create-latticegate`.

Then, in an empty folder, `npm create latticegate@0.2.0 -- --framework hono
--dry-run` prints what it would write; without `--dry-run` it makes the app,
installs `latticegate@^0.2.0` from npm, and `npm test` passes. Set up its
trusted publisher (below). The version published by hand has no provenance
statement; from the next release on the workflow publishes it with one.

### The first release of latticegate-actix

`latticegate-actix` is new in 0.2.0, after the other crates had their first
release. crates.io lets a workflow publish only a crate that already exists,
and the release workflow's `scripts/publish-crates.sh --execute` publishes
the crates in dependency order: it would publish the crates before the
first new one, then stop at it (in 0.2.0 that is `latticegate-slhdsa`, the
eighth; `latticegate-actix` comes right after `latticegate-tower`, and
`latticegate-aws-kms` last). So publish every crate's 0.2.0 by hand, from
the commit to release, before tagging, as for the first release:

```sh
git switch main && git pull               # the commit to release, with CI green and the rehearsal (step 3 below) passed
python3 scripts/check-release-version.py v0.2.0
scripts/publish-crates.sh --pending       # every crate: 0.2.0 is on crates.io for none of them
scripts/publish-crates.sh --dry-run
cargo login                               # a token with the scopes publish-new and publish-update, expiring in a few days
scripts/publish-crates.sh --execute       # all of them, latticegate-actix included
```

Then tag and push as usual: the workflow's crates job finds nothing pending
and asks crates.io for nothing. Add `latticegate-actix`'s trusted publisher
(below) and delete the token. Any other crate new in the same release is
published by the same commands. `latticegate-actix` needs Rust 1.89 (ADR
0013); the release workflow's compiler is newer.

### The first release of latticegate-aws-kms

`latticegate-aws-kms` ([ADR 0019](decisions/0019-remote-signers.md)) is
first published **with 0.2.0**, as a crate and as an npm package: the core
of 0.1.x has no `Signer`, so both publish scripts refuse it at a lower
version (`FIRST_WITH_SIGNER` in `scripts/publish-crates.sh` and
`scripts/publish-npm.sh`; their dry runs still build and pack it, and say
so). `scripts/check-release-version.py` covers its versions: the crate's,
the `latticegate-*` versions it depends on (`signers/aws-kms/Cargo.toml`),
and the npm package's; its peer dependency on `latticegate` is written
`workspace:^`, which `pnpm pack` turns into `^<version>`. Neither registry
lets the workflow publish a package that has never been on it.

- **The crate** is outside the Cargo workspace (`signers/aws-kms`, its own
  lockfile), so `cargo publish --workspace` does not see it:
  `scripts/publish-crates.sh --execute` publishes it last, after
  `latticegate` and `latticegate-jose`, with `cargo publish --locked
  --manifest-path signers/aws-kms/Cargo.toml`. Its lockfile names the
  `latticegate-*` crates as path packages; packaging turns them into the
  crates.io versions published moments before (cargo waits until each is in
  the index), and keeps the lockfile's other versions. What that build will
  see is rehearsed by the dry run: after `cargo publish --workspace
  --dry-run`, it unpacks the workspace's packaged crates, patches them in
  for crates.io (`[patch.crates-io]`), and builds the crate as `cargo
  package` makes it, starting from its lockfile (it packages the crate
  with `--exclude-lockfile`: writing the package's own lockfile would look
  for the new `latticegate-*` versions on crates.io, where they are not yet
  before the release). So a crate that would not
  build against the release fails before anything is uploaded, not after
  fourteen crates are on crates.io. (`scripts/publish-crates.sh
  --check-outside DIR` runs that step alone, against `.crate` files from
  `cargo package --workspace`.) Before the release, after setting the
  version: `cargo update --workspace --manifest-path signers/aws-kms/Cargo.toml`,
  which moves only the path packages. Publish 0.2.0 by hand with the other
  crates, as for [latticegate-actix](#the-first-release-of-latticegate-actix):
  `scripts/publish-crates.sh --execute` from the commit to release, before
  the tag (the crate needs Rust 1.94.1 or later).
- **The npm package** is published after `latticegate`, by hand from the
  tagged commit once the workflow has published `latticegate` 0.2.0, as for
  [create-latticegate](#the-first-release-of-create-latticegate):
  `scripts/publish-npm.sh --dry-run`, then `--execute`.

Then add both to trusted publishing (below).

**The crate's lockfile waits as the npm side does.** pnpm refuses packages
younger than its minimum release age; `signers/aws-kms/Cargo.lock` holds the
same line by hand: no crates.io package younger than 14 days. `aws-sdk-kms`
is pinned at 1.134.0 (2026-11-25) above the floor of 1.76.0 (2025-06-12, the
first release with ML-DSA). `python3 scripts/check-lock-age.py
signers/aws-kms/Cargo.lock` lists any younger package and the `cargo update
-p NAME --precise VERSION` that replaces it; run it after every update of
that lockfile, Dependabot's included. Its `ALLOWED` list names the
exceptions and why: `serde_json` 1.0.157 (the workspace's floor, a security
fix), `serde`, `serde_core` and `serde_derive` 1.0.230 (1.0.229 is yanked,
and that floor needs it or later), `pin-project-lite` 0.2.19 (every earlier
0.2.x from 0.2.7 is yanked).

### Trusted publishing (no stored tokens)

After the first release, tell each registry to accept releases from this
repository's `release.yml` workflow. Nothing secret is stored in GitHub: the
registries check the workflow's signed identity.

- **crates.io**, for each of the 15 crates (`latticegate-aws-kms` included): the crate's page → Settings →
  Trusted Publishing → Add. Repository owner `BetaBots-LLC`, repository
  `latticegate`, workflow `release.yml`, environment `release`.
- **npm**, for `latticegate`, `latticegate-mcp`, `latticegate-aws-kms`, `create-latticegate`, `latticegate-cli`,
  `latticegate-cli-linux-x64`, `latticegate-cli-linux-arm64`,
  `latticegate-cli-darwin-arm64`, `latticegate-cli-darwin-x64` and
  `latticegate-cli-win32-x64`: the package's page → Settings → Trusted
  Publisher → GitHub Actions. Organization or user `BetaBots-LLC`,
  repository `latticegate`, workflow filename `release.yml`, environment
  `release`. Under "Allowed actions" choose "Allow npm publish" (the
  workflow runs `npm publish`; without it the publisher may only stage) and
  leave "Allow npm dist-tag" off (the workflow never runs `npm dist-tag`;
  publishing sets `latest` itself). Then, under Publishing access, choose
  "Require two-factor authentication and disallow tokens". The six
  command-line packages are published by the `npm-cli` job; npm checks the
  workflow, not the job. Until a package has its trusted publisher, the
  workflow's upload of it ends with `404 Not Found - PUT
  https://registry.npmjs.org/<package>`: add the publisher, then "Re-run
  failed jobs" (`gh run rerun <run> --failed`) and approve the job again.
- **PyPI**, for `latticegate`: a pending publisher before its first release
  ([below](#the-python-package)); nothing after it.
- Delete the crates.io API token from the first release.

The `release` environment in this repository's settings requires a
maintainer's approval before a publishing job runs and accepts only version
tags.

### OpenSSF Scorecard and OSS-Fuzz

`.github/workflows/scorecard.yml` publishes the repository's
[OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/BetaBots-LLC/latticegate)
from `main`, weekly and on every push; README.md links to it. Some of what
Scorecard checks only repository settings or practice can change; the list,
and the steps that submit the fuzz targets to OSS-Fuzz, are in
[fuzzing.md](fuzzing.md#for-the-maintainer).

## Every later release

1. On a branch: set the new version in `Cargo.toml` (`[workspace.package]`
   and the `latticegate-*` entries under `[workspace.dependencies]`), the
   `latticegate-*` versions in the crates' own manifests
   (`crates/*/Cargo.toml`), `bindings/wasm/Cargo.toml`,
   `bindings/python/Cargo.toml` (the Python package's version, and the
   crates it binds), `signers/aws-kms/Cargo.toml` (its version
   and those of the `latticegate-*` crates it depends on) and
   `signers/aws-kms/recorded/Cargo.toml`,
   `packages/latticegate/package.json`, `packages/latticegate/src/info.ts`
   (`version`, which a test compares with the manifest),
   `packages/aws-kms/package.json`,
   `packages/mcp/package.json`, `packages/mcp/server.json`,
   `packages/create-latticegate/package.json`,
   `packages/cli/package.json` (its `version` and the five versions under
   `optionalDependencies`) and `CITATION.cff` (`version` and
   `date-released`); run `cargo update --workspace`, and
   `cargo update --workspace --manifest-path <dir>/Cargo.toml` for every
   other lockfile that names the workspace's crates (`signers/aws-kms`,
   `bindings/wasm`, `bindings/python`, `interop`, `fuzz`, `tools/*` and the
   tools under `crates/*/`): each moves only those path packages. Then
   `pnpm install` (pnpm 10, as CI); move the
   "Unreleased" entries of `CHANGELOG.md` into a section `## [x.y.z] - date`
   under an empty "Unreleased", and give the section its link definition at
   the end of the file (`[Unreleased]` then compares with the new tag).
   `python3 scripts/check-release-version.py vx.y.z` checks all of it.
   A minor release (`0.1` → `0.2`) also changes the version in the
   `Cargo.toml` snippets of the documentation (`latticegate-jose = "0.2"`)
   and in [versioning.md](versioning.md), since `"0.1"` never selects 0.2.
   Then take out what marked the release's contents as unreleased: the
   "Not in …" notes in the READMEs, recipes and quick starts
   (`grep -rni "not in 0\." --include="*.md" --include="start.manifest.ts" .`,
   in any case: some sit inside a sentence, and "comes in x.y.z" is another
   wording to look for;
   the quick starts' note on the examples is in `runnable` in
   `site/start.manifest.ts`, and the READMEs of `examples/<framework>/`
   are generated, so take the note out of their template,
   `packages/create-latticegate/apps/_common/README.md`, not out of them),
   and the names in `unreleasedAdapters` in `site/src/content/facts.ts`, so
   that the home page lists the new adapters. Then write the starter's
   templates and the examples again, which also gives the examples the new
   version of `latticegate`
   (`node packages/create-latticegate/scripts/build-templates.mjs && node packages/create-latticegate/scripts/build-examples.mjs`;
   `check-release-version.py` fails until they name it), and set the new
   version of `latticegate-tower` in `examples/axum/Cargo.toml`. The home page's install list
   is the code block under "Install" in `README.md`: a command that the
   release makes work moves from the "Not in …" note below it into the
   block. `npm create latticegate` goes first, so that the home page and the
   README lead with it (and the README's "Five minutes" loses its note).
2. Run `scripts/deep-vectors.sh` (hours) on that commit and record the result
   in `crates/mldsa/CONFORMANCE.md`. Run every fuzz target on it for at least
   five minutes (`fuzz/run.sh --seconds 300`) and record what it printed in
   [fuzzing.md](fuzzing.md#recorded-runs).
3. Merge the branch. When CI is green on `main`, rehearse: Actions → release →
   Run workflow (`gh workflow run release.yml --ref main`). A run started by
   hand publishes nothing. Every job must be green, on the very commit that
   gets the tag, before anything is published: a fault in a release script
   cannot be mended once the tag exists. The rehearsals for 0.2.0 found
   three such faults (relative paths that the scripts had only ever been
   given as absolute ones), and each mend moved the release commit.
4. Tag and push: `git tag vx.y.z && git push origin vx.y.z`.
   A release that contains a package never published before (0.2.0:
   `latticegate-slhdsa`, `latticegate-actix` and `latticegate-aws-kms` on
   crates.io; `create-latticegate`, `latticegate-aws-kms` and the six
   packages of the command-line tool on npm; `latticegate` on PyPI) also
   needs the steps of [One-time setup](#one-time-setup) for each, in this
   order: the PyPI pending publisher, then every crate by hand, both before
   the tag (the workflow would stop at a crate that crates.io does not know);
   the new npm packages by hand after step 5 (the workflow leaves them alone
   and says so in its log).
5. Approve the publishing jobs when GitHub asks. The workflow publishes
   the crates and the npm packages, builds the binaries on five targets
   (static musl on Linux), attaches a signed build attestation to each
   archive, assembles the six npm packages of the command-line tool from
   those archives and tries them in clean `node:24-bookworm-slim` and
   `node:24-alpine` containers, publishes them, and creates the GitHub
   release with the changelog section as its notes, the archives,
   `SHA256SUMS` and the Homebrew formula `latticegate.rb`. It also builds,
   tests and publishes the Python package to PyPI ([below](#the-python-package)).
6. Check: `cargo install latticegate-cli --locked`, `npm view latticegate`
   and `npm view latticegate-cli` show the new version; `npx
   latticegate-cli@x.y.z --version` and `cargo binstall latticegate-cli`
   print it; `npm create latticegate@x.y.z -- --dry-run` in an empty folder
   names the new version; docs.rs has built the crates. Update the Homebrew tap
   ([below](#homebrew-tap)), tag the Go module
   ([below](#the-go-module)), and put the MCP server's new version into the
   MCP Registry ([below](#the-mcp-registry)). If the release fixes a vulnerability, publish
   its GitHub security advisory now, once every fixed package is on its
   registry ([SECURITY.md](../SECURITY.md)).
7. The website's playground runs the npm package from the registry (the
   site's build cannot compile the WebAssembly): set `latticegate` in
   `site/package.json` to the new version, run `pnpm install`, and merge
   that, so that the playground runs the version the site names. Newer pnpm
   refuses a version published less than a day ago unless
   `minimumReleaseAgeExclude` in `pnpm-workspace.yaml` names it; replace the
   entry of the release before.

If a job fails, fix the cause and re-run the failed jobs: nothing is
published twice.

Two things that the procedure above does not show by itself, both seen in
the release of 0.2.0:

- **npm holds an upload as staged.** After `npm publish` has printed
  `+ <package>@x.y.z`, from the workflow or by hand, the registry may still
  answer 404 for that version and show only the placeholder `0.0.0-stage`
  for a new package: the version waits for a maintainer to approve it on
  npmjs.com (the package's page, signed in, with the second factor). Only
  then do `npm view` and `npx` see it. A script that checks the registry
  right after the upload reports the version as missing until then; that is
  not a failed upload, and uploading again is refused.
- **The `release` environment asks more than once.** The publishing jobs
  reach it at different times (`crates` and `npm` at the start, `npm-cli`
  and `pypi` when the jobs they need have finished), and a re-run job asks
  again. Look at the run until it has ended.

## The Python package

The Python package in `bindings/python/` ([ADR 0017](decisions/0017-python-package.md))
is published by the release workflow, the first release included: its job
`pypi` uploads the wheels and the sdist with `pypa/gh-action-pypi-publish`,
through PyPI's trusted publishing, with a PEP 740 attestation for every
file. No token exists.

**Once, before the first release that contains it** (0.2.0), a maintainer
signs in to PyPI (with two-factor authentication) and adds a *pending
publisher*, which creates the project `latticegate` at the workflow's first
upload: <https://pypi.org/manage/account/publishing/> → "Add a new pending
publisher" → GitHub, with exactly:

| Field | Value |
| --- | --- |
| PyPI Project Name | `latticegate` |
| Owner | `BetaBots-LLC` |
| Repository name | `latticegate` |
| Workflow name | `release.yml` |
| Environment name | `release` |

A pending publisher does not reserve the name: if someone registers
`latticegate` on PyPI first, it stops working, so add it well before the
release (the name was free on 2026-12-09). After the first upload it is an
ordinary trusted publisher of the project, and nothing else is to be done
for later releases. Its version is the workspace version
(`bindings/python/Cargo.toml`, set with the others in step 1 below; run
`cargo update --workspace --manifest-path bindings/python/Cargo.toml`).

What a release does for it: `python-wheels` builds the seven wheels with
`PyO3/maturin-action` and `python-sdist` the source distribution, in jobs
without credentials, each uploaded as an artifact of a fixed name.
`python-checksums`, before any test runs, checks that these are exactly the
eight expected files (names and version) and records their SHA-256 sums.
`python-test` checks that PyPI will render their metadata (`twine check`),
installs each wheel where it runs (the Linux ones in clean
`python:3.11-slim`, `python:3.15-slim` and `python:3.15-alpine` containers
without Rust, on x86-64 and ARM64; macOS on arm64 and, for the x86-64
wheel, under Rosetta with an x86-64 Python; Windows), builds the sdist into a
wheel in one container and tests it in another, and runs the package's
tests, the 57 adapter cases among them, against the installed wheel, with
the test requirements pinned by hash (`bindings/python/requirements-dev.txt`)
and no framework test skipped. Then `pypi`, in the `release` environment,
waits for approval, downloads the eight artifacts by name, refuses any file
the recorded sums do not list or that does not match them, and publishes
exactly those. A rehearsal builds and tests everything and stops before
`pypi`. A re-run after a partial upload publishes only what is missing.
Before a release, refresh the pinned test requirements with the command at
the top of `[dependency-groups]` in `bindings/python/pyproject.toml`.

Check after the release: `pip install latticegate==x.y.z` in a clean
environment, `python -c "import latticegate; print(latticegate.info())"`,
and the attestations on the project's page ("Provenance" for each file).

## The Go module

The Go module in `go/` ([ADR 0015](decisions/0015-go-module.md)) is
released by a tag, not by a workflow: Go reads modules from git tags, and a
module in a sub-directory is tagged with that directory as a prefix. After
the release's other tags, on the same commit:

```sh
git tag go/vx.y.z && git push origin go/vx.y.z
GOPROXY=proxy.golang.org go list -m github.com/BetaBots-LLC/latticegate/go@vx.y.z   # asks the proxy to fetch it
```

The version is the release's version; nothing in Go source states it, so
`scripts/check-release-version.py` has nothing to check there. A tag, once
the proxy has fetched it, can never be changed: a mistake is fixed with the
next version and a `retract` directive in `go/go.mod`. `go/examples` and
`interop/go-tokens` are not published and are never tagged. pkg.go.dev shows
the documentation once the proxy has the version.

## Homebrew tap

Each GitHub release carries `latticegate.rb`, a formula that installs the
release's archive for macOS (arm64, x86-64) or Linux (arm64, x86-64) and
checks its SHA-256. Homebrew installs formulae from a tap, a repository
named `homebrew-<name>`. Pushing the formula there from the release
workflow would need a credential with write access to another repository,
stored in this one; the workflow does not do that. The step is done by hand.

Once:

1. Create the public repository `BetaBots-LLC/homebrew-tap` with a
   `Formula/` directory and a README that says what it is.
2. Users then run `brew install BetaBots-LLC/tap/latticegate`.

For each release, in a clone of the tap:

```sh
gh release download vx.y.z --repo BetaBots-LLC/latticegate --pattern latticegate.rb --dir Formula --clobber
git add Formula/latticegate.rb && git commit -s -m "latticegate x.y.z" && git push
brew update && brew upgrade BetaBots-LLC/tap/latticegate    # brew install, the first time
brew test BetaBots-LLC/tap/latticegate
brew audit --strict BetaBots-LLC/tap/latticegate
```

If Homebrew refuses to load a formula from an untrusted tap, run `brew trust
BetaBots-LLC/tap` once. The formula was checked this way (style, strict
audit, install, test) in a local tap, with archives built locally from
0.1.1.

## The MCP Registry

After `latticegate-mcp` is on npm (the registry holds metadata only and checks
the `mcpName` field of the published package against
`packages/mcp/server.json`), start the workflow `mcp-registry` from `main`
with the version's tag:

```sh
gh workflow run mcp-registry.yml -f tag=vx.y.z
gh run list --workflow mcp-registry.yml --limit 3     # a few seconds later: the new run is the first line
gh run watch <its id> --exit-status
```

Take the run's id from the list, and look at its time: asked too early, the
list still begins with an older run. The version is in the registry when this
prints 200:

```sh
curl -s -o /dev/null -w '%{http_code}\n' 'https://registry.modelcontextprotocol.io/v0/servers/io.github.BetaBots-LLC%2Flatticegate/versions/x.y.z'
```

What the workflow does, in two jobs. The first has no identity: it refuses a
start from anywhere but `main`, checks that the tag's commit is on `main`,
and runs the tag's own `scripts/check-release-version.py`. The second has
the workflow's short-lived identity and runs nothing from the repository: it
checks that `packages/mcp/server.json` at that commit describes one npm
package at the tag's version, and that npm serves that version of
`latticegate-mcp` with the same `mcpName`; it publishes that file, unless
the registry already has the version; and it reads the entry back and
compares it with the file. A second run for the same version publishes
nothing.

Why a workflow, and not `mcp-publisher` on your machine:

- The registry gives the names `io.github.BetaBots-LLC/*` only to an identity
  that proves it belongs to the organization. `mcp-publisher login github`
  cannot prove it: the registry then allows `io.github.<your-user>/*` only,
  and `mcp-publisher publish` ends with `403 … You do not have permission to
  publish this server`. That is what happened for 0.2.0, with a private
  membership of the organization and again with a public one. The registry's
  [documentation](https://modelcontextprotocol.io/registry/authentication)
  says that this login cannot publish for an organization, whatever your
  role in it and whether or not your membership is public
  ([registry issue 1468](https://github.com/modelcontextprotocol/registry/issues/1468)).
- `mcp-publisher login github --token <token>`, with a personal access token
  that can read the organization's members, is the registry's other way for
  an owner of the organization (its documentation says so; it was not tried
  here). It is a secret to make and to delete afterwards; the workflow needs
  none.

This workflow does not wait in the `release` environment: that environment
accepts version tags only, and the workflow is started from `main`, with the
tag as its input, so that it can also publish a version whose tag is older
than the workflow (0.2.0 was). An approval here would not be a boundary
either. The registry gives the organization's names to the identity of any
workflow in any repository of the organization (it reads the owner of the
repository and nothing else, as of December 2026). So whoever can make a
workflow of the organization that has `id-token: write` run their code can
publish under these names: everyone who may write to one of its
repositories, and anyone whose input such a workflow runs. Keep that
permission out of workflows that run code from pull requests or comments.

`mcp-publisher` is pinned in the workflow by its version and by the SHA-256
of its archive; the comment there says how to move it.

The registry is in preview; its rules may change.

## If a release is bad

- **crates.io:** `cargo yank --version x.y.z <crate>` stops new projects from
  selecting it; existing lockfiles keep working. Publish a fixed patch
  version.
- **npm:** `npm deprecate latticegate@x.y.z "reason; use x.y.z+1"`, and
  likewise for `latticegate-mcp`, `latticegate-aws-kms`, `create-latticegate`, `latticegate-cli` and the five
  `latticegate-cli-<platform>` packages. Do not unpublish: it breaks
  everyone who installed it.
- **Homebrew:** put the previous release's `latticegate.rb` back in the tap.
- A vulnerability goes through [SECURITY.md](../SECURITY.md) first.

## What a release may claim

Nothing beyond [compliance.md](compliance.md). Until the evidence there
changes, every release is described as experimental and unaudited, in the
changelog, the release notes and the package descriptions.
