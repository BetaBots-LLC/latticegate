# Contributing

Thank you for looking. This is cryptographic software, so the bar for changes
is evidence, and the rules below are short on purpose.

## Before you start

- Read [docs/architecture.md](docs/architecture.md) and the decision records
  in [docs/decisions/](docs/decisions/). They explain why the code looks the
  way it does.
- Suspected vulnerabilities go through [SECURITY.md](SECURITY.md), not issues
  or pull requests.

## Building and testing

```sh
cargo test --workspace --all-features          # unit, vector and property tests
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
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
of `latticegate-jose` and the CLI needs 1.87. Continuous integration runs all
of the above except `scripts/deep-vectors.sh`, plus `no_std` builds for an
embedded target and WebAssembly.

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

## Commits

- Conventional commit messages (`feat:`, `fix:`, `docs:`, `test:`,
  `refactor:`, `chore:`).
- Sign off your commits (`git commit -s`) to certify the
  [Developer Certificate of Origin](https://developercertificate.org/).
- If an AI tool helped write a change, say so in the commit message with an
  `Assisted-by:` or `Co-Authored-By:` trailer naming the tool. You remain
  responsible for every line. See
  [docs/ai-assistance.md](docs/ai-assistance.md).

## Documentation

Say what is true and no more: "implements", "tested against" and "designed
to" are fine; "validated", "certified", "audited" and "guaranteed" need a
certificate number or a published report behind them. See
[docs/compliance.md](docs/compliance.md).

## Licence

Contributions are accepted under the project's licence, `Apache-2.0 OR MIT`.
