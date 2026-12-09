# Fuzz targets

cargo-fuzz (libFuzzer) targets for the parsers of latticegate that read
attacker bytes first. This crate is not a member of the main workspace and
is never published: it has its own `Cargo.lock`, so `libfuzzer-sys` stays
out of the workspace's lockfile and out of every published crate.

What each target drives and checks, the CI budget, the recorded runs and
the OSS-Fuzz files: [docs/fuzzing.md](../docs/fuzzing.md).

```sh
rustup toolchain install nightly-2026-12-01 --profile minimal
cargo install cargo-fuzz --version 0.13.2 --locked
export FUZZ_TOOLCHAIN=nightly-2026-12-01

cargo +nightly-2026-12-01 test --manifest-path fuzz/Cargo.toml -p latticegate-fuzz-fixtures   # the fixtures read their data
fuzz/run.sh --seconds 60 jws bearer      # the above, build, write the seed corpora, fuzz (all targets without names)
fuzz/planted-panics.sh                   # each target must find a panic planted in its parser
cargo +nightly-2026-12-01 fuzz run jws fuzz/artifacts/jws/<file>   # replay an input a target failed on
```

| Path | What it is |
| --- | --- |
| `fuzz_targets/` | One file per target |
| `fixtures/` | Fixed keys, tokens, verifiers and token exchanges the targets share (the exchanges read `crates/tower/tests/exchange-cases/cases.json` through the tests' own `exchange_support/resolve.rs`), and `seed-corpus`, which writes `corpus/<target>/`; its tests fail when the fixtures no longer read that data |
| `dicts/` | libFuzzer dictionaries (generic tokens of each input format) |
| `oss-fuzz/` | `project.yaml`, `Dockerfile` and `build.sh` for an OSS-Fuzz submission |
| `run.sh`, `planted-panics.sh` | What CI runs |

`corpus/`, `artifacts/`, `logs/` and `target/` are generated and ignored by git.
