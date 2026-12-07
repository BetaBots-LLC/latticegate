# latticegate-dit

A guard that sets the AArch64 `DIT` bit (data-independent timing) around an
operation on secret data and puts the previous state back afterwards. On
every other architecture it compiles to nothing.

> [!warning] Experimental and unaudited
> Setting `DIT` is one hardening measure. It does not make code
> constant-time, and this crate does not claim that it does. See
> [Limits](#limits).

> [!note] Not in 0.1.0
> This crate and the `dit` feature of the other crates are on `main` and ship
> in the next release.

On AArch64 the architecture promises that the duration of an instruction does
not depend on the values it works on only while `PSTATE.DIT` is set, and only
for the instructions it lists. Code written to avoid secret-dependent branches
and memory addresses still relies on that promise for every addition,
multiplication and shift.

```rust
let before = latticegate_dit::is_enabled();
{
    let _dit = latticegate_dit::Guard::enable();
    // ... work on secret data ...
}
assert_eq!(latticegate_dit::is_enabled(), before);

// Or around a closure:
let sum = latticegate_dit::with(|| 2 + 2);
assert_eq!(sum, 4);
```

You rarely call it yourself: the `dit` feature of `latticegate`,
`latticegate-jose`, `latticegate-mlkem` and `latticegate-mldsa` takes the
guard around every operation on a private key or a shared secret.

```toml
latticegate-jose = { version = "0.1", features = ["dit"] }
```

## What it does

- `Guard::enable()` reads the bit. If the processor has it and it is clear,
  the guard sets it; dropping the guard clears it again. If the bit was
  already set, the guard changes nothing, so guards nest.
- The guard is neither `Send` nor `Sync`: the bit belongs to the thread. A
  future that holds one across an `.await` is not `Send`.
- `is_supported()` says whether the guard acts in this build on this
  processor, and `is_enabled()` whether the bit is set right now.

| Build | Guard |
| --- | --- |
| AArch64, target has `dit` (`aarch64-apple-darwin`, or `-C target-feature=+dit`) | sets `DIT` |
| AArch64, feature `std`, the operating system reports `FEAT_DIT` | sets `DIT` |
| AArch64, feature `std`, the processor lacks `FEAT_DIT` | does nothing |
| AArch64 without `std` and without the `dit` target feature | does nothing |
| Any other architecture, and under Miri | does nothing |

The crate is `no_std` and has no dependencies. It is one of the two crates
in the workspace that contain `unsafe`: three short blocks of inline assembly
(read the bit, write the bit, the speculation barrier Apple asks for after
setting it), each with its reason. The primitives that call it stay free of
`unsafe`.

## Limits

- The architecture's promise covers the instructions it lists for `FEAT_DIT`.
  Integer division is not among them.
- It does nothing about branches or memory addresses that depend on secrets,
  about caches, speculative execution, power or electromagnetic emissions.
- On Apple M1 and M2 processors the data-memory-dependent prefetcher stays
  active with the bit set (the GoFetch attack); on M3 the bit turns it off.
- The compiler is not told that the guarded region is special: it may move a
  load of an argument or the copy of a result across the two state changes.
- Whether a thread started inside the region inherits the bit depends on the
  operating system.
- x86-64 has an equivalent mode (DOITM) that only the operating system can
  switch on. Nothing is done there.

The reasoning, the alternatives and what was measured are in
[ADR 0007](https://latticegate.dev/docs/project/decisions/0007-data-independent-timing-on-aarch64).

## Cost

```sh
cargo run --release -p latticegate-dit --features std --example overhead
```

On an Apple M2 Ultra (macOS 26.5.1): about 35 ns for an outermost guard,
under 1 ns for a nested one.

## Testing

```sh
cargo test -p latticegate-dit --all-features
```

The tests read the real processor state: set inside, restored after, nested
use, a panic unwinding through the guard, another thread unaffected. On
Apple silicon they require the bit to be available, and on Linux they require
the detection to agree with the kernel's list of processor features, so they
cannot pass by doing nothing where the bit exists.

## License

Apache-2.0 OR MIT.
