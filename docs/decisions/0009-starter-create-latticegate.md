---
title: "ADR 0009: The starter, npm create latticegate — a package of its own that writes the tested examples"
status: proposed
date: 2026-12-08
---

# ADR 0009: The starter, `npm create latticegate`

## Context

To protect an API today, a newcomer reads a quick start and writes four
things by hand: a signing key, an issuer, the route that publishes the
issuer's JWK Set, and `requireAuth` on a route, then a test. Each is a few
lines, and each is a place to stop. The goal of 0.2 is that someone who has
never heard of ML-DSA has a protected route and a passing test in under a
minute, without making a security decision (issue 25).

Four questions had to be settled first:

1. **Where the command lives.** A package of its own that `npm create`
   runs, or `npx latticegate init` in the library, or a subcommand of the
   native command-line tool, whose npm packaging ADR 0008 settled.
2. **Where the files come from.** Every code block of the quick starts at
   latticegate.dev/docs/start comes from an example file that a test runs
   (`site/start.manifest.ts`). A starter with its own copy of those files
   would drift from them.
3. **What it may touch** in a project that already exists, and where the
   private key goes.
4. **What it runs**: a starter is code that a person runs once, often
   without reading it, in a folder full of their own work.

## Decision

### 1. A package of its own: `create-latticegate`

`npm create latticegate`, `pnpm create latticegate`, `yarn create
latticegate` and `bun create latticegate` all run the package
`create-latticegate`, so that is its name. It is not a command of the
library or of the native tool:

- The library goes into every server that verifies tokens. ADR 0008 gave it
  exactly one `bin`, `latticegate-cli-hint`, which only points to the
  command-line tool, so that `npx latticegate` in a project with only the
  library says where the tool is; an `init` there would have to take that
  name, or add a second `bin` to every server.
- The native tool is a Rust binary. To set up a JavaScript project it would
  have to carry the JavaScript templates and know package managers, and a
  newcomer would have to install it first.

Like the packages of ADR 0008, `create-latticegate` has **no dependencies
and no install script**, carries the workspace version (checked by
`scripts/check-release-version.py`), and is published by the existing npm
path, `scripts/publish-npm.sh`, with trusted publishing; its first version
is published by hand ([releasing.md](../releasing.md)). Unlike
`packages/cli`, it is inside the pnpm workspace: `packages/cli` is outside
because its optional dependencies are per-platform binaries the workspace
must not install, and `create-latticegate` has no dependencies at all, so
the workspace installs nothing for it and `pnpm pack` packs it as it packs
the other two packages.

### 2. The files it writes are the tested ones

`packages/create-latticegate/templates.json` holds everything the starter
writes. `scripts/build-templates.mjs` makes it from:

- `site/start.manifest.ts`, the entries the quick starts are made from: for
  each npm framework, its protected route and its test, and (one field added
  for the starter) `dependency`, the package in a project's `package.json`
  that says the project uses it; the issuer is the file of the quick starts'
  "Your own sign-in" step. The text taken is each file's region between
  `// readme:start` and `// readme:end`, verbatim: what the quick start shows.
  A file that no test runs fails here, as it fails the site's build;
- `packages/create-latticegate/apps/`, the minimal app of each framework for
  an empty folder (below), and the versions of its dependencies: the ones
  the repository tests with (`packages/latticegate`,
  `examples/tanstack-start-auth`), with `^`; `apps/versions.json` for the
  two that no package here uses; or an app's own, where its framework needs
  another (SvelteKit 3 accepts TypeScript 6 or 7.1, not the 7.0 the
  repository uses).

`node scripts/build-templates.mjs --check` fails when `templates.json` is
not what the files make, as `scripts/build-llms.py --check` does; CI runs
it. A change to an example therefore reaches the starter in the same pull
request, or CI fails.

The starter changes an example in exactly four ways, written down and
tested in `src/transform.js`: a three-line header that names the example; the
example issuer `https://id.example.com` becomes the app's URL (and with it
the JWK Set URL); the audience `"orders-api"` becomes the project's; and the
comment on the key, which points to step 1 of the README, says where the key
is. At build time the script checks that every example still contains what
these rules replace, so an example cannot change shape unnoticed; a unit test
undoes the four changes on every template and gets the example back byte for
byte.

What is not from an example is the minimal app (`apps/<framework>/`): the
server entry, or the framework's config and route files, which mount the
issuer's JWK Set route and the protected route on one port, a `token` script
to try the route, `package.json` and `tsconfig.json`, and a `README.md`
(from `apps/_common/README.md`, with the commands for the project's package
manager and the two `curl` commands with what they print). These files
contain no authentication logic of their own: they import `jwksRoute`,
`tokenFor` and `requireAuth` from the files above. They are tested by
running them, the README's commands included (below).

### 3. It never overwrites a file

The starter only creates files, with the `wx` flag, so a file that appears
between the check and the write is not replaced either. It never edits a
file it did not create, with two exceptions that it prints before doing
them: the line `.latticegate/` at the end of `.gitignore` (or a new
`.gitignore`), and in `package.json` the dependencies its files need
(`latticegate`, `vitest`) and a `test` script, each only when absent; the
rest of `package.json` and its indentation are kept. A file that is already
there is reported as left alone. `--dry-run` prints exactly what it would
write and run, and changes nothing. A second run finds every file, every
line and the key in place, changes nothing, and says so.

### 4. The key never lands in tracked files

The private key is written to `.latticegate/issuer.env` (the directory mode
0700 and the file 0600 on Unix), which the `.gitignore` line covers, as
`ISSUER_PRIVATE_JWK=<the JWK>`, the format `node --env-file` reads. The
generated issuer reads `process.env.ISSUER_PRIVATE_JWK`, as the tested
example does; nothing reads the file except the development scripts of the
minimal app (`node --env-file`, `tsx --env-file`). The JSON is not quoted: a
`.env` value ends at a `#`, and a JWK never contains one (the starter checks).
The starter says where the key is, and that production keeps it in a secret
manager.

The key is made by `jwk.generate()` of the `latticegate` that the project
installed, imported into the starter's process from the project's
`node_modules`. The starter has no cryptography of its own and starts no
second program for this. Without an installed `latticegate` (`--no-install`,
Yarn Plug'n'Play) it makes no key and says to run it again after the
install: the second run makes the key and changes nothing else.

### 5. It starts one program, and sends nothing

The only program it starts is the project's package manager, to install
what `package.json` now lists: the one whose lockfile is in the folder or
above it (up to the repository's root), else the one that ran it
(`npm_config_user_agent`), else npm. It prints the command first;
`--no-install` prints it instead of running it. The starter itself opens no
connection.

### 6. Which framework

Every npm framework of the manifest, read from `templates.json`, so a new
adapter is supported by its manifest entry (with its `dependency`) without
changing the starter. The framework whose `dependency` is in `package.json`
is used. When it cannot tell (several are listed, or there is no
`package.json`, so none is), the starter asks with a numbered prompt on a
terminal, takes `--framework <name>`, and without a terminal and the flag
stops with a message that lists the choices. A `package.json` that lists
none of them is refused with the list, not prompted for: the starter adds to
the project's framework, it does not add a framework to a project.

In a folder without `package.json` it makes a minimal app of the chosen
framework, TanStack Start being the suggestion (the first choice, taken on
Enter): the files above, the app's files, `package.json`, `tsconfig.json`
and `.gitignore`. The folder must be empty, or hold only what a new
repository starts with (`.git`, a README, a licence, `.gitignore`, editor
settings); a folder with other files and no `package.json` is refused,
since it is a project of another kind or the wrong folder. A framework
without a minimal app under `apps/` can still be added to an existing
project; in an empty folder the starter says to make the app with the
framework's own tool first.

The issuer URL is `http://localhost` and the framework's development port
(3000; 5173 for SvelteKit and React Router; 4321 for Astro, as their own
tools have it, and as a new app is set up), or `--url <origin>`, which must
be https except on this machine, because the middleware fetches a JWK Set
over plain http from nowhere else.
The audience is the package's name. `latticegate` is added as
`^<the starter's version>`; `--latticegate <spec>` installs another (a
tarball, to try a build), which is how CI tests the repository's own build.

The files are TypeScript. JavaScript is not offered yet: stripping the
types of the examples mechanically would not work for NestJS, whose example
needs decorators that type stripping does not transform, and each JavaScript
result would need a test of its own.

### 7. What it prints

What it wrote (and where each file comes from), what it left alone, the
additions, the install command, where the key is, three next steps (run the
test; start the app and call the route with and without a token, or, in an
existing project, where to mount the two routes; what changes before
production), and the link to the framework's quick start. Plain text: no
colour, no emoji, no spinner. A refusal says what to do next.

### 8. How it is tested

- `test/starter.test.mjs` and `test/transform.test.mjs` (`node --test`, no
  network): `--dry-run` writes nothing, a file that is there is never
  replaced, the two additions are exact, the refusals and the prompt, the
  package manager, and the key with the repository's built package linked
  in: mode 0600, readable by `node --env-file`, never printed, and a second
  run that changes nothing.
- `test/e2e.mjs`: for each framework, `npm create latticegate` from the
  packed starter, through `npm exec` as `npm create` runs it, makes an app
  in an empty temporary folder with the packed `latticegate` of this
  repository. The app's test passes, the app type-checks, `git check-ignore`
  ignores the key, which has mode 0600, the app's dev server answers 401
  without a token and 200 with one from `npm run token`, and a second run
  changes no file. The README's commands are the ones it runs, and its two
  `curl` commands, run as written, print what the README says. Once more in
  an existing Hono project. CI runs it in the `js / starter` job.

### 9. Its output is the repository's examples

`examples/<framework>/` (issue 26) is, for each npm framework with a
minimal app, exactly what the starter writes into an empty folder named
after it with `--no-install`: no key, nothing git ignores. People read an
example on GitHub, copy it, or open it in a browser-based editor; the
repository gets no third copy of the quick starts' code.
`scripts/build-examples.mjs` writes them, and `--check`, in CI, fails when
one differs. They are outside the pnpm workspace and name `latticegate`
`^<the workspace version>`, as a project of a user would, so a copied folder
works; `scripts/check-release-version.py` checks the version, and a release
writes them again. The end-to-end test compares each with the packed
starter's output, gives a copy of it the node_modules of the app it just
made (the packed `latticegate`), and runs the README's starter line (which
makes the key) and its own test. TanStack Start has none: its example is
`examples/tanstack-start-auth`, the complete sign-in flow.

## Alternatives considered

| Option | Why not |
| --- | --- |
| `npx latticegate init` in the library | A second `bin` in a package that every server installs, or the name that ADR 0008 gave to the pointer to the command-line tool. |
| `latticegate init` in the native tool | The binary would carry JavaScript templates and know package managers; a newcomer would install a binary first. `npm create` is where JavaScript developers look. |
| Templates written for the starter | They drift from the quick starts and the tests; the issue asks for the files the recipes test. |
| Templates downloaded from GitHub at run time | Network at run time, a second integrity question, and a starter whose output depends on the day it runs. |
| Mounting the routes in the project's own server file | Editing a file it did not create, in layouts the starter cannot know; the next steps say where the two routes go instead. |
| The key in `.env` | Many projects keep other secrets in `.env`, and some commit an `.env` with defaults; a directory of its own, ignored as a whole, is unambiguous. |
| The key made by the starter with `node:crypto` | A second implementation of ML-DSA key generation; the library already has one. |

## Consequences

- One more npm package to set up once (first publication by hand, trusted
  publisher, two-factor policy) and to keep at the workspace version.
- A change to a quick start's example changes what the starter writes:
  `templates.json` is regenerated in the same change, or CI fails. A change
  that removes what a rule of the transformation replaces fails the build
  with a message that names the rule.
- A new adapter needs `dependency` in its manifest entry; for an empty
  folder, also a minimal app under `packages/create-latticegate/apps/`, which
  the end-to-end job then runs.
- The end-to-end job installs each framework from the npm registry, so it
  needs the network, and a broken release of a framework shows up there
  first.
- The minimal apps' development scripts need Node.js 20.6 or later
  (`--env-file`); Astro's needs what Astro needs (22.23 or later).
