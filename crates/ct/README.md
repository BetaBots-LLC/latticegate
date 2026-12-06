# latticegate-ct

Constant-time comparison and selection helpers in safe, dependency-free,
`no_std` Rust: the one place where the [latticegate](https://github.com/BetaBots-LLC/latticegate/blob/main/README.md)
primitives decide anything from secret data.

- `Choice` is a boolean that may depend on a secret. It can drive a masked
  select but cannot be branched on without an explicit `declassify()`.
- `eq_u32`, `lt_u32`, `eq_bytes`, … produce a `Choice` with arithmetic only.
- `declassify_*` mark the few places where a value computed from secrets is
  deliberately revealed. Every such call carries a `DECLASSIFY:` comment, so
  the complete list is one text search away.

> [!warning] What this crate cannot promise
> Neither Rust nor LLVM guarantees that branch-free source stays branch-free.
> The optimisation barrier used here (`core::hint::black_box`, once per
> select) makes a compiler-introduced branch much less likely, not
> impossible. The assurance that matters comes from checking compiled
> binaries: see [ADR 0003](https://github.com/BetaBots-LLC/latticegate/blob/main/docs/decisions/0003-constant-time-strategy.md)
> and `scripts/ct-valgrind.sh`.

The test-only `valgrind` feature turns declassification into Valgrind
requests so that those checks accept exactly the disclosures the source
declares. Do not enable it in production builds.
