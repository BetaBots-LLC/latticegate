---
title: "ADR 0003: Constant-time strategy — source discipline, one barrier, and checks on binaries"
status: accepted
date: 2026-12-04
---

# ADR 0003: Constant-time strategy

## Context

The recurring failures of deployed ML-KEM and ML-DSA code are not
cryptanalytic. They are timing leaks that came from ordinary engineering:
division by a public constant on a secret numerator (KyberSlash, and the same
pattern in an ML-DSA `Decompose`), compilers turning a masked select back into
a conditional jump (the Clang `poly_frommsg` branch, and in 2026 the same
class of bug in two Rust crates, one of them in a conditional subtraction used
throughout lattice arithmetic), and ciphertext comparisons that did not cover
every byte. The catalogue, with sources, is in
[research/04-implementation-security.md](../research/04-implementation-security.md),
sections 1 and 3.

Two facts shape what a Rust project can honestly promise:

1. **No language-level guarantee exists.** The documentation of
   `core::hint::black_box` states that nothing in Rust, or in LLVM, provides
   the guarantees constant-time cryptography needs. A compiler-level
   constant-time select for LLVM has been proposed but was not available in
   stable Rust when this was written.
2. **Source review is not enough.** The leaks listed above were all invisible
   in the source. They appeared in specific compilers, targets and
   optimisation levels.

## Decision

We use three layers, and we state the limits of each.

### 1. Source discipline, enforced by types and review

- No `/` or `%` on a value derived from secret data. Constant divisors are
  replaced by multiply-and-shift, each proven exact by an exhaustive test.
- No branch, loop bound, table index or memory address derived from secret
  data.
- Field elements are newtypes without `PartialEq`, `PartialOrd`, `Div`, `Rem`
  or `Debug`, so the natural way to write a leak does not compile.
- Every decision taken from secret data goes through
  [`latticegate-ct`](../../crates/ct): comparisons produce a `Choice`, and
  selection is a masked XOR.
- Revealing a value computed from secrets requires an explicit call
  (`Choice::declassify`, `declassify_bytes`, …) with a `DECLASSIFY:` comment
  that cites why the value is public. The list of such sites is short and is
  found with a text search.

### 2. One optimisation barrier, in one place

`latticegate-ct` passes each choice through `core::hint::black_box` once, at
the moment it is widened into a mask. The compiler then cannot see that the
mask is the result of a comparison, which is the knowledge it needs to rebuild
a branch or a conditional move.

- One barrier per select, not per operation: the cost is a single store and
  load.
- We accept that code using the barrier does not auto-vectorise. Correctness
  of the timing behaviour comes before speed in the portable implementation.
- The barrier is best effort. We say so in the crate documentation and here.
- All primitives use this crate, so a stronger mechanism (inline-assembly
  conditional moves, or a compiler intrinsic once one is stable) can replace
  the barrier in one place.

The primitives stay free of `unsafe`. Platform hardening that needs it, such
as enabling data-independent timing on AArch64 (the `DIT` bit), belongs in
the higher-level crate behind a feature, not in the primitives.

> [!note] Revised by ADR 0007
> [ADR 0007](0007-data-independent-timing-on-aarch64.md) keeps the `unsafe`
> out of the primitives, in a crate of its own, but puts the *call* at their
> entry points behind the `dit` feature, because a higher-level crate cannot
> cover callers that use a primitive directly.

### 3. Checks on compiled binaries

This is the layer the claims rest on.

- **Division scan.** Release objects for each supported target are
  disassembled and searched for integer-division instructions in the
  primitives.
- **Taint checking under Valgrind** (`scripts/ct-valgrind.sh`). Secret inputs
  are marked undefined through
  [`latticegate-ct-grind`](../../crates/ct-grind); Valgrind's memcheck then
  reports every conditional jump and every memory address that depends on
  them, on the machine code produced by the release profile. Declassification
  calls in the library become Valgrind requests when it is built with the
  test-only `valgrind` feature, so the checker accepts exactly the
  disclosures the source declares.
- **Controls.** The harness contains a program that leaks on purpose and must
  be reported, and one that makes the same decisions correctly and must pass.
  A checker that cannot fail is not evidence.

The `unsafe` needed to talk to Valgrind (a few lines of inline assembly) is
isolated in `latticegate-ct-grind`, which is only ever linked into test
binaries.

## What this does and does not establish

> [!warning] Limits
> A clean run shows that, for one compiler version, one target, one
> optimisation profile and the inputs exercised, no branch or memory address
> depended on the marked secrets. It does not cover:
>
> - instructions whose duration depends on operand values on some processors
>   (the division scan covers the best-known case; multiplication is assumed
>   constant-time, which is false on a few older and embedded cores);
> - other targets, compilers or optimisation levels than those in the matrix;
> - caches, speculative execution, data-dependent prefetchers, frequency
>   scaling, power or electromagnetic analysis, and fault injection;
> - WebAssembly, where a JIT recompiles the code and the barrier's value is
>   spilled to linear memory.
>
> The project therefore describes its primitives as *written and tested to
> avoid secret-dependent branches, memory accesses and divisions on the listed
> targets* — never as "guaranteed constant-time".

## Alternatives considered

| Option | Why not (now) |
| --- | --- |
| Rely on source discipline only | The 2024–2026 leaks were introduced by compilers from correct-looking source. |
| `subtle` | Same barrier technique; an extra dependency without a stronger guarantee. Keeping the helper in-tree lets us change the mechanism for every primitive at once. |
| `cmov` (inline-assembly conditional moves) | Strongest option on x86-64 and AArch64, but it brings `unsafe` into the dependency graph of the primitives, has not been independently audited, and had two advisories in 2026 on other paths. A candidate for an optional hardened backend once reviewed. |
| Write the hot paths in assembly | Highest assurance when formally verified, as in mlkem-native. Out of reach for a first release; revisit together with formal verification. |
| Omit the barrier for speed (BoringSSL's choice for one reduction) | A defensible trade when backed by continuous binary checks on every shipped target. We prefer the conservative default until the check matrix is broad. |
