# AGENTS.md

Instructions for AI coding agents (and a fast orientation for people) working
**in this repository**. If you are writing code that *uses* latticegate in
another project, read [llms.txt](llms.txt) instead.

## What this project is

Post-quantum authentication: ML-DSA signed tokens (FIPS 204, RFC 9964),
ML-KEM (FIPS 203) and migration policy profiles, in Rust, with a CLI and a
WebAssembly npm package, and a Go module on Go's standard library for the
token layer. Product direction: auth protection, post-quantum
only, safe defaults with nothing to configure, and one obvious way to do each
task with the same API shape in Rust, the CLI and TypeScript.

## Rules that are never broken

1. **Claims.** Never write that anything here is audited, FIPS validated, FIPS
   compliant, CNSA 2.0 compliant, NSA or NIST approved, or guaranteed
   constant-time. The allowed wording is in [docs/compliance.md](docs/compliance.md).
   This applies to code comments, documentation, error messages, commit
   messages and pull-request text.
2. **Primitives** (`crates/keccak`, `crates/ct`, `crates/mlkem`, `crates/mldsa`, `crates/slhdsa`):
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
| `crates/mlkem`, `crates/mldsa`, `crates/slhdsa` | The primitives (FIPS 203, FIPS 204, FIPS 205 with the SHAKE parameter sets), `no_std` |
| `crates/latticegate` | Run-time algorithm choice, PKIX keys, hybrids behind `hybrid` |
| `crates/latticegate/src/aws_lc.rs` | The AWS-LC backend behind the `aws-lc` feature (ADR 0016): ML-DSA and ML-KEM through `aws-lc-rs`, a dependency of `crates/latticegate` only, never of a primitive; what AWS-LC cannot do is refused, never done by the primitives |
| `crates/jose` | RFC 9964 JWS/JWT/JWK and the migration verifier |
| `crates/tower` | Tower and axum bearer-token layer, its gRPC forms (feature `tonic`), and the core every adapter uses (`AuthLayer::authenticate_values`, `Rejection`); remote JWK Set cache; with `crates/actix`, the only crates with an async runtime, HTTP and TLS (ADR 0005, ADR 0013) |
| `crates/actix` | `latticegate-actix`: actix-web middleware and extractor over `crates/tower`'s core; actix-web's HTTP stack stays here; needs Rust 1.89 (ADR 0013). Every Rust adapter runs the adapter kit's cases (`vectors/adapter-cases/`) through `crates/tower/tests/adapter_cases/` |
| `crates/policy` | Profiles as data (`profiles/*.toml`), decision engine, size budgets |
| `signers/aws-kms` | `latticegate-aws-kms`: a `latticegate-jose` `Signer` for AWS KMS (ADR 0019); outside the workspace with its own lockfile and `deny.toml`, so that the AWS SDK enters neither the workspace's lockfile nor its MSRV (it needs Rust 1.94.1, the MSRV of `aws-sdk-kms`) |
| `packages/aws-kms` | The npm package `latticegate-aws-kms`: `createAwsKmsSigner` for `createIssuer({ signer })`; `@aws-sdk/client-kms` and `latticegate` are peer dependencies |
| `tools/kms-stand-in` | A local stand-in for AWS KMS (Node.js, the KMS JSON protocol, first-party ML-DSA through the npm package's WebAssembly), told to misbehave by alias; the tests of both AWS signers and the AWS recipe run the real SDK clients against it; needs the npm build |
| `crates/cli` | The `latticegate` binary |
| `bindings/wasm`, `packages/latticegate` | WebAssembly bindings and the npm package |
| `packages/create-latticegate` | The starter that `npm create latticegate` runs: no dependencies; what it writes, `templates.json`, is made by `scripts/build-templates.mjs` from `site/start.manifest.ts`, the tested examples it names and `apps/` (ADR 0009) |
| `packages/cli` | The npm package `latticegate-cli`: a launcher without dependencies for the prebuilt binaries, which `scripts/assemble-npm-cli.py` packs into one package per platform (ADR 0008); outside the pnpm workspace |
| `examples/tanstack-start-auth` | A complete sign-in flow (port 3030) |
| `examples/<framework>` | What `npm create latticegate` writes into an empty folder, one per npm framework but TanStack Start; generated by `packages/create-latticegate/scripts/build-examples.mjs`, never edited by hand; outside the pnpm workspace |
| `examples/axum` | The axum quick start as a program, with its own issuer; a Cargo workspace member with `publish = false` |
| `site/` | The website, latticegate.dev (TanStack Start, prerendered; port 3050). Its documentation pages are built from the repository's Markdown; `site/docs.manifest.ts` says which file is published where |
| `interop/` | Differential tests against other implementations; `mutants.sh` |
| `tools/backend-unification` | A package outside the workspace that enables `latticegate/aws-lc` and uses jose and tower with default features: their tokens must run on the backend `latticegate` reports (ADR 0016) |
| `tools/serde-json-unification` | A package outside the workspace in which a crate enables `serde_json/arbitrary_precision`: jose and tower, which Cargo then builds with it too, must read tokens and keys as without it |
| `tools/seed-wiping` | A package outside the workspace with a global allocator (which needs `unsafe`, forbidden in the workspace) that searches every block `latticegate-jose` frees while it imports or refuses a private JWK: none holds the seed |
| `tools/tls-test-servers` | The loopback TLS servers the tests of `latticegate scan tls` start (rustls with AWS-LC), outside the workspace with their own lockfile so that AWS-LC never reaches the command-line tool (ADR 0020); `smoke --bin PATH` checks a built tool |
| `fuzz/` | cargo-fuzz targets, outside the workspace with their own lockfile; `run.sh`, `planted-panics.sh` ([docs/fuzzing.md](docs/fuzzing.md)) |
| `vectors/` | Pinned NIST ACVP, Wycheproof and CCTV vectors; never edit by hand |
| `vectors/adapter-cases/` | The adapter kit's request cases as data (`cases.json`), written by `packages/latticegate/scripts/export-adapter-cases.mjs` from `src/testing.ts`, read by the tests of the Go middleware, the Python adapters and the axum, actix-web and tonic adapters; and `bearer-values.json`, the `Authorization` header rules as data (written by `crates/tower/src/bearer_values.rs`, run by the npm, Go and Python tests); never edit by hand |
| `go/` | The Go module `github.com/BetaBots-LLC/latticegate/go` (ADR 0015): `crypto/mldsa`, no dependencies, no cgo, Go 1.27; packages `latticegate`, `middleware`, `issuer`, `jwks`, `policy` (`profiles.json` generated by `scripts/build-go-policy.py`), `latticegatetest`; `internal/strictjson` is its one JSON reader for tokens and keys |
| `go/examples` | chi, gin and echo adapters of the Go middleware, a module of its own so that `go/` keeps no dependency; not published |
| `interop/go-tokens` | The Go side of the token interop of `scripts/interop.sh` (with `interop/src/tokens.rs` and `interop/node/tokens.mjs`) |
| `bindings/python` | The PyPI package `latticegate` (ADR 0017): a PyO3 crate outside the workspace with its own lockfile (`latticegate._core`, private) and the typed Python package in `python/latticegate` (jwt, jwk, issuer, remote JWK Set cache in Python, authenticator, FastAPI/ASGI, WSGI, Django and Flask adapters, `latticegate.testing`); built with maturin; CPython 3.11 to 3.15, abi3 wheels |
| `interop/python` | The Python side of the token interop of `scripts/interop.sh` |
| `tools/ct-valgrind`, `scripts/` | Constant-time harness and check scripts |
| `docs/decisions/` | Decision records; read before changing architecture |
| `docs/research/` | Cited research behind the decisions |

## Commands

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
# --all-features selects the AWS-LC backend (ADR 0016); the first-party one with every other feature:
cargo test -p latticegate -p latticegate-jose -p latticegate-tower -p latticegate-cli --features latticegate/hybrid,latticegate/slh-dsa,latticegate-cli/hybrid,latticegate-cli/slh-dsa
python3 scripts/check-links.py            # relative links in every Markdown file
scripts/fetch-vectors.sh                  # vendored vectors match the pinned upstream commits
scripts/ct-valgrind.sh                    # Valgrind taint checks; needs Docker
scripts/check-no-division.sh              # no division instructions in the primitives
scripts/interop.sh                        # agreement with other implementations; needs Go and Node.js 26
LATTICEGATE_INTEROP_BACKEND=aws-lc scripts/interop.sh   # the token and `backend` steps with the AWS-LC backend under test (ADR 0016); needs the npm build
cargo test --locked --manifest-path tools/backend-unification/Cargo.toml   # one backend per build, whichever crate enables aws-lc
cargo test --locked --manifest-path tools/serde-json-unification/Cargo.toml   # tokens read alike when a crate enables serde_json/arbitrary_precision
cargo test --locked --manifest-path tools/seed-wiping/Cargo.toml          # no freed memory holds the seed of a private JWK that jose imports or refuses
scripts/scan-tls-openssl.sh [target/debug/latticegate]   # scan tls against OpenSSL 3.5+ for every hybrid and ML-KEM group; by hand
scripts/publish-crates.sh --dry-run       # packaging rehearsal; never run --execute unless asked to release
FUZZ_TOOLCHAIN=nightly-2026-12-01 fuzz/run.sh [--seconds N] [target ...]   # fuzz targets; needs cargo-fuzz
FUZZ_TOOLCHAIN=nightly-2026-12-01 fuzz/planted-panics.sh                   # each target finds a planted panic
scripts/publish-npm.sh --dry-run
node --test packages/cli/test/launcher.test.mjs   # the launcher of latticegate-cli; Node.js 20 or later

cd go && gofmt -l . && go vet ./... && go test -race ./...    # the Go module; Go 1.27 or later
cd go && go test -run='^$' -fuzz=FuzzVerify -fuzztime=20s .   # also FuzzParseJWK, ./internal/strictjson FuzzParse, ./middleware FuzzBearerToken
cd go/examples && go vet ./... && go test -race ./...         # chi, gin and echo against the adapter cases
python3 scripts/build-go-policy.py [--check]                  # go/policy/profiles.json from crates/policy/profiles; Python 3.11+
node packages/latticegate/scripts/export-adapter-cases.mjs [--check]   # vectors/adapter-cases/cases.json; needs the npm build
[LATTICEGATE_WRITE_BEARER_VALUES=1] cargo test -p latticegate-tower --lib bearer_values   # checks (or writes) vectors/adapter-cases/bearer-values.json, the reference's header answers
LATTICEGATE_INTEROP_ONLY=tokens scripts/interop.sh            # tokens and JWKs across Go, Rust, TypeScript and Python; needs the npm build and python3 3.11+ (or LATTICEGATE_INTEROP_PYTHON)

cd bindings/python && uv venv && uv pip install --require-hashes -r requirements-dev.txt && maturin develop --uv --features test-hooks   # into .venv; test-hooks never in a published wheel
cd bindings/python && LATTICEGATE_NO_SKIP=1 uv run --no-project pytest -W error && uv run --no-project mypy && uv run --no-project ruff check . && uv run --no-project ruff format --check .
cd bindings/python && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo deny check   # its crate (PYO3_PYTHON=.venv/bin/python)

pnpm --filter latticegate-aws-kms build && pnpm --filter latticegate-aws-kms test   # the npm AWS KMS signer, against tools/kms-stand-in; needs the npm build
cd signers/aws-kms && cargo fmt --all --check && cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked && cargo deny check   # the crate and its recorded/ test; its tests need Node.js and both npm builds
python3 scripts/check-lock-age.py signers/aws-kms/Cargo.lock   # after updating that lockfile: nothing younger than 14 days but the listed exceptions (docs/releasing.md)

pnpm install
pnpm --filter latticegate build           # needs the wasm32-unknown-unknown Rust target
pnpm --filter latticegate test
LATTICEGATE_CRYPTO=wasm pnpm --filter latticegate test   # again with ML-DSA and ML-KEM in WebAssembly only (ADR 0014); CI runs =runtime and =wasm
pnpm --filter tanstack-start-auth test
pnpm --filter latticegate-site test       # builds the website and checks every page, link and companion file
node packages/create-latticegate/scripts/build-templates.mjs   # after changing a quick start's example, site/start.manifest.ts or apps/
node packages/create-latticegate/scripts/build-examples.mjs    # then: examples/<framework>/, the starter's output
pnpm --filter create-latticegate test     # the starter: dry run, refusals, additions, the key; no network
pnpm --filter create-latticegate test:e2e # an app per framework from the packed starter, run end to end; needs the build and the network
```

Run the first four for any Rust change, the `pnpm` lines for any change under
`bindings/`, `packages/` or `examples/`, the website line for any change under
`site/` or to a Markdown file (a new file under `docs/` must be added to
`site/docs.manifest.ts`, or to its `unpublished` list), and the constant-time
scripts for any change to a primitive. Run the `go` lines for any change under
`go/`, `vectors/adapter-cases/` or `crates/policy/profiles/` (then the
generator too), and the export script's `--check` for any change to the
adapter kit. Run the `bindings/python` lines for any change there, under
`crates/` or to `vectors/adapter-cases/`. Run the `latticegate-aws-kms` lines
for any change under `signers/`, `packages/aws-kms/`, `tools/kms-stand-in/`
or to the issuer's signer code (`crates/jose/src/signer.rs`,
`crates/jose/src/issuer.rs`, `packages/latticegate/src/issuer.ts`). Use a separate `CARGO_TARGET_DIR` if you run alongside
another build.

Toolchain: Rust 1.96 for development; the minimum supported version is 1.85
(1.87 with the `classical` feature). pnpm 10; Node.js 20 or later for the npm
package, 24 for the example, 26 for `scripts/interop.sh`. Go 1.27 or later for
`go/` (an older `go` fetches it by itself).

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
- CI runs only the job groups a pull request touches, from its base to its
  head (`scripts/ci-areas.py`); the label `ci:full` runs everything
  ([CONTRIBUTING.md](CONTRIBUTING.md#what-ci-runs)). The one required check
  is `ci`. A new job in `ci.yml` belongs to a group in `JOBS` of that script
  (or to `OTHER_JOBS`) and `ci` waits for it; matrix values are short ids,
  with any display name in a `title` key. `python3 scripts/test_ci_areas.py`
  and `node scripts/check-ci-workflow.mjs` check these. What counts as a
  breaking change: [docs/versioning.md](docs/versioning.md).
- A change of architecture, defaults, dependencies of a primitive, or an added
  algorithm needs a decision record in `docs/decisions/` ([GOVERNANCE.md](GOVERNANCE.md)).
- A change to a policy profile cites the primary source for the rule.
- AI-drafted contributions are welcome and disclosed in the pull request
  ([docs/ai-assistance.md](docs/ai-assistance.md)).

## When you finish a change

State what you ran and what it printed. If a check was skipped or failed, say
so. Update [CHANGELOG.md](CHANGELOG.md) under "Unreleased" for anything a user
of the library would notice.
