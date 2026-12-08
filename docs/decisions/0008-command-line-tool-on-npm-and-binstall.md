---
title: "ADR 0008: The command-line tool on npm, cargo-binstall and Homebrew — prebuilt, static on Linux, nothing run at install"
status: proposed
date: 2026-12-07
---

# ADR 0008: The command-line tool on npm, cargo-binstall and Homebrew

## Context

The command-line tool (`latticegate keygen`, `jwt sign`, `jwt verify`,
`doctor`, `policy check`) is installed with `cargo install latticegate-cli`,
which compiles it, or by downloading an archive from GitHub Releases. A
JavaScript developer has neither habit, and `doctor` is most useful exactly
in the JavaScript projects that issue tokens. The release workflow already
builds the binary for five targets and attaches a build attestation to each
archive (issue 24).

Three questions had to be settled first:

1. **Names.** The unscoped npm package `latticegate` is the library, and it
   goes into every server that verifies tokens.
2. **Provenance.** How a user can tell that the binary on their machine is
   the one this repository's workflow built.
3. **A platform without a binary**, and an install that leaves optional
   dependencies out.

A fourth came up while answering them: the Linux binaries of 0.1.x are
built on `ubuntu-24.04` against glibc. `readelf -V` on the 0.1.0 binaries
shows symbol versions up to `GLIBC_2.34`, and each names the glibc dynamic
loader as its interpreter. They do not start on Alpine (`node:24-alpine`,
musl, no glibc loader) or on distributions with an older glibc, such as
Debian 11 and Ubuntu 20.04 (2.31) or RHEL 8 (2.28). A package that npm
installs into any Linux container must not depend on the container's C
library.

How others ship a native binary through npm: esbuild, Biome and Turborepo
publish one package per platform, list them all as optional
dependencies of the main package with `os` and `cpu` set, and run the
binary from a small JavaScript launcher. Older tools downloaded the binary
in a `postinstall` script, which fails offline and behind proxies, is
skipped by `--ignore-scripts`, and runs code at install time.

## Decision

### 1. Package names: the library stays a library

| Package | What it holds |
| --- | --- |
| `latticegate` | The JavaScript library: no native binary, no install script; one `bin` that only points to `latticegate-cli` (below). |
| `latticegate-cli` | The command-line tool: `bin: { "latticegate": … }`, a launcher script and nothing else. The same name as the crate. |
| `latticegate-cli-linux-x64`, `latticegate-cli-linux-arm64`, `latticegate-cli-darwin-arm64`, `latticegate-cli-darwin-x64`, `latticegate-cli-win32-x64` | One binary each, with `os` and `cpu` set, listed in `optionalDependencies` of `latticegate-cli` at exactly its version. |

`npx latticegate-cli doctor` runs the tool once; `npm install --save-dev
latticegate-cli` gives a project the command `latticegate`. The platform
packages are unscoped, so no npm organisation is needed.

A library that goes into every server must not pull an executable into its
`node_modules`. What the library does get is one `bin` entry,
`latticegate-cli-hint`: a 592-byte script without dependencies that says
on standard error that this package is the library, not the command-line
tool, suggests `npx latticegate-cli` with the same arguments, and exits
with status 2. `npx` runs a package's only
`bin` whatever its name, so a person who types `npx latticegate doctor`
gets a pointer instead of npm's "could not determine executable to run". It
is deliberately not named `latticegate`: in a project that has both
packages, two packages would claim `node_modules/.bin/latticegate`. With a
different name, `npx latticegate` in such a project runs the real tool
(tried with npm 11). It is not named `latticegate-cli` either: `npx
latticegate-cli` would then run the pointer in a project that has only the
library.

### 2. Nothing runs at install time; nothing is downloaded at run time

No package has a `preinstall`, `install`, `postinstall` or `prepare`
script. npm installs the one platform package whose `os` and `cpu` match the
machine. The launcher (`packages/cli/bin/latticegate.js`, no dependencies)
resolves that package, checks that its version equals its own, and runs
`bin/latticegate` (`latticegate.exe` on Windows) with the same arguments,
standard streams and exit status. A binary ended by a signal ends the
launcher with the same signal; a signal sent to the launcher is passed on to
the binary. Integrity and provenance are what the registries and GitHub
already provide:

- npm records each package's integrity hash in the lockfile and checks it
  on every install.
- The packages are published from `release.yml` with trusted publishing,
  so npm attaches a provenance statement; `npm audit signatures` checks it.
- The binary in each platform package is the same file as in the GitHub
  release archive for that target (the assembly script copies it out of
  the archive byte for byte), and each archive carries a build attestation:
  `gh attestation verify <archive> --repo BetaBots-LLC/latticegate`.

These say where and how the binary was built. They do not say that the
binary is safe.

### 3. A platform without a binary

The launcher exits with status 5, as the tool does when the operating
system fails it, and says on standard error what happened and what to do
next (with `--json`, one JSON object on standard output, as the tool
promises, with `command: null`):

| Error code | When | What it tells the user |
| --- | --- | --- |
| `unsupported-platform` | no package for this operating system and processor | names the platform and the ones that have binaries; `cargo install latticegate-cli --locked`, or an archive from GitHub Releases |
| `binary-not-installed` | the platform package is missing (`--omit=optional`, `--no-optional`, an `omit` setting) | reinstall without leaving optional dependencies out, or `cargo install` |
| `binary-version-mismatch` | the platform package has another version | `npm install latticegate-cli@<version>` |
| `binary-not-started` | the operating system refused to start the binary | the file and the reason; reinstall |

### 4. Linux binaries are static (musl), on npm and on GitHub Releases

The release workflow builds `x86_64-unknown-linux-musl` and
`aarch64-unknown-linux-musl` on the native runners (`ubuntu-24.04`,
`ubuntu-24.04-arm`) with `rustup target add` and the runner's own compiler
as the linker: the tool's dependency tree, with `hybrid` and `classical`,
contains no C code, and Rust's musl targets bring their own C library and
start-up files. No other toolchain (`musl-tools`, `cross`, `cargo-zigbuild`)
is needed. The binary is statically linked; the workflow fails if it names
a program interpreter, and so does the assembly script. These are the only
Linux builds: the GitHub release's Linux archives become
`latticegate-<version>-x86_64-unknown-linux-musl.tar.gz` and
`latticegate-<version>-aarch64-unknown-linux-musl.tar.gz`.

Built that way (Rust 1.96.0, in `rust:1.96-slim` containers: Debian 13
with gcc and nothing else), the binaries ran unchanged in `node:24-alpine`
and `node:24-bookworm-slim`, on arm64 and on x86-64 (emulated).

### 5. One version, assembled from the archives, published like the rest

The six packages carry the workspace version;
`scripts/check-release-version.py` checks `packages/cli/package.json` and
the version of each optional dependency. `scripts/assemble-npm-cli.py`
builds the five platform packages from the release archives (checking that
each binary is an executable for its target, and static on Linux) and packs
all six; `scripts/test-npm-cli.sh` installs them into clean Node.js
containers; `scripts/publish-npm-cli.sh` publishes the platform packages
before `latticegate-cli` and skips what is already on npm. The release
workflow runs all three; a rehearsal assembles and tests every package and
publishes nothing.

npm requires the first version of a package to be published by a person.
For these packages the binaries exist only after the tag, so their first
release is made by hand from the GitHub release's archives, after `gh
attestation verify`, with the same scripts ([releasing.md](../releasing.md)).
The workflow leaves a package that has never been on npm to that step.

### 6. cargo-binstall and Homebrew use the same archives

- `[package.metadata.binstall]` in `crates/cli/Cargo.toml` points
  `cargo binstall latticegate-cli` at the release archive for the target,
  maps the GNU Linux targets to the static musl archives, and disables
  binstall's third-party fallback (cargo-quickinstall); a target without an
  archive falls back to `cargo install`. binstall downloads over HTTPS and
  does not check the attestation.
- `scripts/homebrew-formula.py` writes `latticegate.rb` from the same
  archives and their SHA-256; the release workflow attaches it to the
  GitHub release. Publishing it in a tap needs a repository and a
  credential that do not exist yet; that step is done by hand.

## Alternatives considered

| Option | Why not |
| --- | --- |
| Put the binary in `latticegate` (optional dependencies of the library) | Every server that verifies tokens would install a native executable it never runs. |
| A `postinstall` script that downloads the binary | Code at install time, breaks offline, behind proxies and with `--ignore-scripts`, and the download would need its own integrity check. |
| A scoped name (`@latticegate/cli`, `@latticegate/cli-linux-x64`) | Needs an npm organisation; `latticegate-cli` is the crate's name, and one name for one tool is easier to find. |
| glibc binaries built on an older distribution (manylinux style) | Still fail on Alpine and need a container per build; a static binary has neither problem. |
| A `libc` field and separate musl and glibc packages | Twice the packages for no gain: the static binary runs on both. |
| `cross` or `cargo-zigbuild` for the musl targets | Not needed while no dependency of the tool is written in C; each adds a toolchain to trust. To be revisited if one is added. |
| The WebAssembly build of the library as the command-line tool | The tool reads and writes files with owner-only permissions, uses the operating system's random source directly and is the same binary as `cargo install`; a second implementation of the command line in JavaScript would drift. |

## Consequences

- Six more npm packages to set up once (first publication by hand, trusted
  publisher, two-factor policy) and to keep at one version.
- The Linux archive names change from `-unknown-linux-gnu` to
  `-unknown-linux-musl` with the next release; links to a specific 0.1.x
  archive keep working.
- The library gains a `bin` entry (`latticegate-cli-hint`), which appears in
  `node_modules/.bin` of projects that install it; it only prints a pointer.
- A C dependency added to the tool would break the musl build in the
  rehearsal, not in a user's install.
