# AGENTS.md

Instructions for AI coding agents (and a fast orientation for people) working
**in this repository**. If you are writing code that *uses* latticegate in
another project, read [llms.txt](llms.txt) instead.

## What this project is

Post-quantum authentication: ML-DSA signed tokens (FIPS 204, RFC 9964),
ML-KEM (FIPS 203) and migration policy profiles, in Rust, with a CLI and a
WebAssembly npm package. Product direction: auth protection, post-quantum
only, safe defaults with nothing to configure, and one obvious way to do each
task with the same API shape in Rust, the CLI and TypeScript.

## Rules that are never broken

1. **Claims.** Never write that anything here is audited, FIPS validated, FIPS
   compliant, CNSA 2.0 compliant, NSA or NIST approved, or guaranteed
   constant-time. The allowed wording is in [docs/compliance.md](docs/compliance.md).
   This applies to code comments, documentation, error messages, commit
   messages and pull-request text.
2. **Primitives** (`crates/keccak`, `crates/ct`, `crates/mlkem`, `crates/mldsa`):
   no `unsafe`; no branch, table index, division, early exit or variable-time
   instruction that depends on a secret; every intentional disclosure of a
   secret-derived value carries a `DECLASSIFY:` comment that says why it is
   safe. Do not add dependencies to these crates (the optional
   `latticegate-dit` behind the `dit` feature is the one decided exception,
   ADR 0007).
3. **Test vectors are never removed, skipped or loosened** to make a change
   pass. A failing vector means the code is wrong.
4. **Secrets**: types that hold them zeroize on drop and implement neither
   `Clone`, `PartialEq` nor a `Debug` that prints contents. Private keys are
   seeds; expanded keys enter only through a validating import.
5. **Verifiers fail closed.** An option the verifier does not implement is an
   error, never ignored. Algorithms, issuer and audience come from
   configuration, never from the token.
6. **Classical algorithms** (RS256, ES256, EdDSA) are for verifying existing
   tokens during a migration only, off by default, and always labelled
   quantum-vulnerable. Nothing here signs with them.
7. **Every error message says what to do next.** Error codes are stable API;
   messages may improve.
8. **Do not commit, push, publish or open pull requests** unless the person
   you are working for asked you to.

## Layout

| Path | What it is |
| --- | --- |
| `crates/keccak`, `crates/ct`, `crates/rng` | SHA-3/SHAKE, constant-time helpers, random-source trait |
| `crates/ct-grind` | Valgrind client requests; `unsafe` (inline assembly), test-only |
| `crates/dit` | Guard that sets the AArch64 `DIT` bit around operations on secret data; the only other crate with `unsafe`, linked only with the `dit` feature (ADR 0007) |
| `crates/mlkem`, `crates/mldsa` | The primitives (FIPS 203, FIPS 204), `no_std` |
| `crates/latticegate` | Run-time algorithm choice, PKIX keys, hybrids behind `hybrid` |
| `crates/jose` | RFC 9964 JWS/JWT/JWK and the migration verifier |
| `crates/tower` | Tower and axum bearer-token layer, remote JWK Set cache; the only crate with an async runtime, HTTP and TLS (ADR 0005) |
| `crates/policy` | Profiles as data (`profiles/*.toml`), decision engine, size budgets |
| `crates/cli` | The `latticegate` binary |
| `bindings/wasm`, `packages/latticegate` | WebAssembly bindings and the npm package |
| `packages/create-latticegate` | The starter that `npm create latticegate` runs: no dependencies; what it writes, `templates.json`, is made by `scripts/build-templates.mjs` from `site/start.manifest.ts`, the tested examples it names and `apps/` (ADR 0009) |
| `packages/cli` | The npm package `latticegate-cli`: a launcher without dependencies for the prebuilt binaries, which `scripts/assemble-npm-cli.py` packs into one package per platform (ADR 0008); outside the pnpm workspace |
| `examples/tanstack-start-auth` | A complete sign-in flow (port 3030) |
| `site/` | The website, latticegate.dev (TanStack Start, prerendered; port 3050). Its documentation pages are built from the repository's Markdown; `site/docs.manifest.ts` says which file is published where |
| `interop/` | Differential tests against other implementations; `mutants.sh` |
| `vectors/` | Pinned NIST ACVP, Wycheproof and CCTV vectors; never edit by hand |
| `tools/ct-valgrind`, `scripts/` | Constant-time harness and check scripts |
| `docs/decisions/` | Decision records; read before changing architecture |
| `docs/research/` | Cited research behind the decisions |

## Commands

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
python3 scripts/check-links.py            # relative links in every Markdown file
scripts/fetch-vectors.sh                  # vendored vectors match the pinned upstream commits
scripts/ct-valgrind.sh                    # Valgrind taint checks; needs Docker
scripts/check-no-division.sh              # no division instructions in the primitives
scripts/interop.sh                        # agreement with other implementations; needs Go and Node.js 26
scripts/publish-crates.sh --dry-run       # packaging rehearsal; never run --execute unless asked to release
scripts/publish-npm.sh --dry-run
node --test packages/cli/test/launcher.test.mjs   # the launcher of latticegate-cli; Node.js 20 or later

pnpm install
pnpm --filter latticegate build           # needs the wasm32-unknown-unknown Rust target
pnpm --filter latticegate test
pnpm --filter tanstack-start-auth test
pnpm --filter latticegate-site test       # builds the website and checks every page, link and companion file
node packages/create-latticegate/scripts/build-templates.mjs   # after changing a quick start's example, site/start.manifest.ts or apps/
pnpm --filter create-latticegate test     # the starter: dry run, refusals, additions, the key; no network
pnpm --filter create-latticegate test:e2e # an app per framework from the packed starter, run end to end; needs the build and the network
```

Run the first four for any Rust change, the `pnpm` lines for any change under
`bindings/`, `packages/` or `examples/`, the website line for any change under
`site/` or to a Markdown file (a new file under `docs/` must be added to
`site/docs.manifest.ts`, or to its `unpublished` list), and the constant-time
scripts for any change to a primitive. Use a separate `CARGO_TARGET_DIR` if you run alongside
another build.

Toolchain: Rust 1.96 for development; the minimum supported version is 1.85
(1.87 with the `classical` feature). pnpm 10; Node.js 20 or later for the npm
package, 24 for the example, 26 for `scripts/interop.sh`.

## Conventions

- Rust edition 2024. Lints are set in the workspace `Cargo.toml`
  (`unsafe_code = "forbid"`, `missing_docs = "deny"`, no floating point).
  Every public item has documentation.
- A requirement of a standard is cited where it is implemented (`FIPS 204,
  Algorithm 7, line 12`), and README examples are compiled or run by tests.
- TypeScript: strict, no classes beyond `LatticegateError`, Biome for
  formatting and lint. Every exported function that signs, verifies,
  generates or fetches returns a Promise; factories that only check
  configuration are synchronous, so that a mistake fails at start-up.
- New web examples use TanStack Start.
- Commit messages follow Conventional Commits (`feat:`, `fix:`, `docs:`,
  `chore:`, `refactor:`, `test:`). Commits are signed off by the person who
  makes them (`git commit -s`, the Developer Certificate of Origin); a tool
  never signs off, it is named in an `Assisted-by:` or `Co-Authored-By:`
  trailer.
- CI runs only the job groups a change touches (`scripts/ci-areas.py`); the
  one required check is `ci`. What counts as a breaking change:
  [docs/versioning.md](docs/versioning.md).
- A change of architecture, defaults, dependencies of a primitive, or an added
  algorithm needs a decision record in `docs/decisions/` ([GOVERNANCE.md](GOVERNANCE.md)).
- A change to a policy profile cites the primary source for the rule.
- AI-drafted contributions are welcome and disclosed in the pull request
  ([docs/ai-assistance.md](docs/ai-assistance.md)).

## When you finish a change

State what you ran and what it printed. If a check was skipped or failed, say
so. Update [CHANGELOG.md](CHANGELOG.md) under "Unreleased" for anything a user
of the library would notice.
