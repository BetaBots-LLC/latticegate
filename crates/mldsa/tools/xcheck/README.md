# xcheck

Differential test of `latticegate-mldsa` against two independent ML-DSA
implementations, `fips204` 0.5.0 and `libcrux-ml-dsa` 0.0.12. For each
parameter set it generates 3000 pseudo-random cases (SplitMix64, fixed seeds)
and requires byte-identical public keys, expanded private keys and signatures
(hedged, deterministic, HashML-DSA over every pre-hash, Sign_internal and
external μ), and identical verification outcomes on valid and mutated
signatures.

It has its own `[workspace]` so that neither oracle enters the library's
dependency graph or the workspace lockfile, and it is never published.

```sh
cd crates/mldsa/tools/xcheck
cargo test --release -- --nocapture
MLDSA_XCHECK_ITERATIONS=100000 cargo test --release -- --nocapture   # nightly
```

Written during the independent specification review (finding SPEC-2), which
found no divergence in 9000 cases.
