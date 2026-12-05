# stack-residue

A measurement tool for `latticegate-mldsa`: for every secret-handling
operation and parameter set it reports the peak stack the operation uses, and
searches the dead stack the operation leaves behind for copies of its secrets
(ξ, K, ρ′, packed s1 and t0, rnd, K ‖ rnd, ρ″). It exits with status 1 if it
finds any.

It reads uninitialised stack memory on purpose (paint, run, scan), which needs
`unsafe`. It therefore lives outside the workspace (it has its own
`[workspace]`), is never published, and is not part of the library or of its
test suite.

```sh
cd crates/mldsa/tools/stack-residue
cargo run --release                                   # opt-level 3
CARGO_PROFILE_RELEASE_OPT_LEVEL=z cargo run --release # also 1, 2, s
cargo run                                             # opt-level 0
```

What it showed for review findings SC-2 and SC-3, on aarch64-apple-darwin
with Rust 1.96:

- Before the fix, every key constructor left a full copy of K, of packed s1
  and of packed t0 in dead stack (up to five copies of K for
  `from_expanded_bytes`), and signing left ρ″.
- After the fix (keys built in place, `src/scrub.rs`), no copy is found at
  opt-levels 0, 1, 2, 3, s and z.

The peak-stack figures in the crate README come from this tool. They exclude
the caller's own copy of the returned key object.
