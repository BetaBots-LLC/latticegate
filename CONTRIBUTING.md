# Contributing

Thank you for looking. latticegate is cryptographic software used for
authentication, so the bar for changes is evidence. The rules are short on
purpose.

## Where to start

- **Issues labelled [`good first issue`](https://github.com/BetaBots-LLC/latticegate/labels/good%20first%20issue)**
  are small, self-contained and have a clear definition of done.
  [`help wanted`](https://github.com/BetaBots-LLC/latticegate/labels/help%20wanted)
  marks larger ones.
- **Questions and ideas** go to
  [Discussions](https://github.com/BetaBots-LLC/latticegate/discussions).
  For anything bigger than a bug fix, open an issue or a discussion before
  writing code, so that nobody builds something that cannot be merged.
- **Suspected vulnerabilities** go through [SECURITY.md](SECURITY.md), never
  through issues or pull requests.
- Read [docs/architecture.md](docs/architecture.md) and the decision records
  in [docs/decisions/](docs/decisions/). They explain why the code looks the
  way it does.

Most contributions fall into one of these, from the easiest to review to the
hardest:

| You want to | Look at | What a reviewer will ask for |
| --- | --- | --- |
| Fix or add documentation, a recipe | `docs/`, `docs/recipes/` | Recipe code runs (`node scripts/check-recipes.mjs --rust`) |
| Add a framework adapter (JavaScript) | `packages/latticegate/src/hono.ts` as the model | A few lines over `createAuthenticator`, tested against the real framework, added to the shared adapter test cases |
| Add or change a policy profile | `crates/policy/profiles/` | A citation to the primary source for every rule |
| Change the token, key or middleware code | `crates/jose`, `crates/tower`, `packages/latticegate` | The same behaviour in Rust and TypeScript, a test that fails before the change, no option that is silently ignored |
| Change a primitive | `crates/mlkem`, `crates/mldsa`, `crates/keccak`, `crates/ct` | Everything under "Rules for the primitives" below |

## Building and testing

```sh
cargo test --workspace --all-features          # unit, vector and property tests
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --all -- --check

pnpm install
pnpm --filter latticegate build                # needs the wasm32-unknown-unknown Rust target
pnpm --filter latticegate test
pnpm --filter tanstack-start-auth test

python3 scripts/check-links.py                 # documentation links
scripts/fetch-vectors.sh                       # vendored vectors match upstream pins
scripts/ct-valgrind.sh                         # constant-time checks (needs Docker)
scripts/check-no-division.sh                   # no division instructions in the primitives
scripts/interop.sh                             # agreement with other implementations
```

Longer runs, named one by one (a blanket `-- --ignored` also starts
measurement tests and the 60-million-iteration runs below):

```sh
cargo test -p latticegate-keccak --release --test acvp -- --ignored         # gibibytes of SHA-3 input, minutes
cargo test -p latticegate-mlkem --release --test accumulated -- --ignored   # a million cases per parameter set, minutes
scripts/deep-vectors.sh                        # ML-DSA, 60 million cases per parameter set: hours, before a release
```

The minimum supported Rust version is 1.85; the optional `classical` feature
of `latticegate-jose` and the CLI needs 1.87. Node.js 20 or later and pnpm 10.

## Pull requests

1. Fork, branch from `main`, and keep a pull request to one topic.
2. Sign off every commit (see below) and use a
   [Conventional Commits](https://www.conventionalcommits.org) subject:
   `feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`.
3. Fill in the pull-request template: what changed, how you checked it.
4. CI runs the job groups your pull request touches (documentation only:
   under a minute; JavaScript: a few minutes; a primitive: everything,
   including the constant-time checks on two architectures): see
   [What CI runs](#what-ci-runs). The single required check is `ci`.
5. A maintainer reviews. Expect questions about evidence rather than style:
   formatting and lints are automatic.

User-visible changes add a line to [CHANGELOG.md](CHANGELOG.md) under
"Unreleased". What counts as a breaking change is in
[docs/versioning.md](docs/versioning.md).

### What CI runs

`scripts/ci-areas.py` maps the files a pull request changes, from its base
to its head, to groups of jobs: `rust`, `primitives`, `ct` (the
constant-time checks under Valgrind), `long` (the slow known-answer runs),
`js`, `site`, `go`, `py`, and the fuzz targets whose code changed. Every
push runs the groups of the whole pull request again; nothing is carried
over from an earlier run. `docs` and the sign-off check always run.

| When | What runs |
| --- | --- |
| A pull request is opened or pushed to | The groups of its whole diff |
| The pull request has the label `ci:full` | Everything. The label is read when the run starts, so after adding it, re-run the jobs (or push) |
| A push to `main`, the weekly run, a run started by hand | Everything |

A change to `.github/workflows/ci.yml`, `.github/actions/` or
`scripts/ci-areas.py` runs every group. The two long groups, `ct` and
`long`, are left out only when the change provably leaves their jobs alone:
`ci.yml` changed only inside the blocks of other jobs (not the settings at
the top, not the selection job `changes`, not the gate `ci`, no job added,
removed or renamed), nothing under `.github/actions/` changed, and none of
the scripts those jobs run (`LONG_JOB_FILES` in `scripts/ci-areas.py`). A
change to the primitives runs them in any case.

To see what a run checks, open the `changes` job's summary (the run's page,
under "Summary"): one row per group, whether it runs, and why, for example
"its files changed", "the CI definition changed", or "left out: ci.yml
changed in the blocks of other jobs". A group that does not run shows as
skipped in the list of checks; `ci` passes only if every job of every group
that runs passes, and none failed or was cancelled.

What is still slow: a fix pushed to a large pull request runs every group
the pull request touches, however small the fix, and the Rust tests on
Windows set the pace (about a quarter of an hour). Splitting the long jobs
made a full run shorter; it does not make a small push cheaper. A merge
queue would: pull requests could run less and the merge would be checked
once. That is a repository setting, for the maintainers to decide.

### Sign-off (Developer Certificate of Origin)

Every commit carries a line

```
Signed-off-by: Your Name <you@example.com>
```

with the name and address you commit with. `git commit -s` adds it. By adding
it you certify the [Developer Certificate of Origin](https://developercertificate.org/):
in short, that you wrote the change or have the right to submit it under the
project's licence. This is the practice of the reference post-quantum
implementations this project is measured against, and it matters more, not
less, when part of a change was drafted by a tool. CI checks it; if it fails:

```sh
git commit --amend --signoff --no-edit     # the last commit
git rebase --signoff main                  # every commit on your branch
```

There is no contributor licence agreement.

### AI assistance

Contributions drafted with an AI system are welcome and disclosed: say so in
the pull request, and add an `Assisted-by:` or `Co-Authored-By:` trailer
naming the tool to the commits it helped write. You remain responsible for
every line and you still sign off. Assistants working in this repository
follow [AGENTS.md](AGENTS.md); see also
[docs/ai-assistance.md](docs/ai-assistance.md).

## Rules for the primitives

These apply to `crates/keccak`, `crates/ct`, `crates/mlkem` and
`crates/mldsa`.

1. **Write from the standard.** Name the algorithm a function implements, keep
   the standard's variable names, and do not copy or transliterate code from
   other implementations.
2. **No `unsafe`, no new dependencies, no allocation, no floating point.**
3. **Secret data never decides anything** except through
   `latticegate-ct`: no branch, loop bound, index, division or remainder on a
   value derived from a secret. Every deliberate disclosure is a
   `declassify` call with a `DECLASSIFY:` comment citing why the value is
   public.
4. **A test vector that fails is a bug in the code** until proven otherwise
   from the standard. Tests are never weakened to pass, and every vector test
   asserts how many cases it ran.
5. **Claims need evidence.** A change that affects timing behaviour comes with
   the output of the constant-time checks; a change to arithmetic comes with
   the argument for its value ranges and a test that covers the whole domain
   where that is feasible.
6. A human reviewer who has read the relevant part of the standard approves
   every change to arithmetic, sampling, encoding, comparison or selection
   code.

## Rules for everything above the primitives

1. **Fail closed.** An option the code does not implement is an error, never
   ignored. Algorithms, issuer and audience come from configuration, never
   from the token.
2. **Every error message says what to do next**, and error codes are stable
   API.
3. **No regular expression runs on input a client controls**, and parsing
   untrusted input takes time linear in its length.
4. **A secret never appears** in an error message, a log line, a debug
   representation or a URL.
5. **Same behaviour in Rust and TypeScript** for the pieces that exist in both
   ([ADR 0005](docs/decisions/0005-http-middleware-and-its-dependencies.md)).

## Documentation

Say what is true and no more: "implements", "tested against" and "designed
to" are fine; "validated", "certified", "audited" and "guaranteed" need a
certificate number or a published report behind them. See
[docs/compliance.md](docs/compliance.md).

## Licence

Contributions are accepted under the project's licence, `Apache-2.0 OR MIT`.
