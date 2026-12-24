# latticegate-rng

The small, fallible random-source trait used by the
[latticegate](https://latticegate.dev/docs) primitives, and an implementation backed by
the operating system.

```rust
use latticegate_rng::{SecureRandom, SystemRandom};

let mut seed = [0u8; 32];
SystemRandom.fill(&mut seed)?;
# Ok::<(), latticegate_rng::RandomError>(())
```

`SystemRandom` asks the operating system's interface on every call and keeps
no state of its own. Where that interface runs its generator inside the
process (Windows, Apple's systems, browsers), reseeding it after `fork` or a
virtual-machine snapshot is the system's work. A failure is an error; there
is no fallback to weaker randomness.

The trait is defined here, rather than taken from the `rand` ecosystem, so
that the public API of the primitives does not break when those crates do.
Disable the default `getrandom` feature on targets without an operating
system and implement `SecureRandom` for your hardware source.
