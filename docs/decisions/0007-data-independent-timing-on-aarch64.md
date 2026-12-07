---
title: "ADR 0007: Data-independent timing on AArch64 — a guard crate, called from the primitives, behind a feature"
status: proposed
date: 2026-12-07
---

# ADR 0007: Data-independent timing on AArch64

## Context

On AArch64 the architecture promises that the duration of an instruction does
not depend on the values it works on only while the `DIT` bit of the
processor state is set (`PSTATE.DIT`, the feature `FEAT_DIT`, mandatory from
Armv8.4), and only for the instructions it lists. Code written to avoid
secret-dependent branches and memory addresses, as the primitives here are
([ADR 0003](0003-constant-time-strategy.md)), still relies on that promise
for every addition, multiplication and shift. Until now nothing set the bit:
the [threat model](../threat-model.md) listed it as a limit.

Setting it takes one instruction that safe Rust cannot express, and the
primitives forbid `unsafe`. ADR 0003 left the question open in one sentence:
platform hardening that needs `unsafe` "belongs in the higher-level crate
behind a feature, not in the primitives". This record settles where the
`unsafe` lives, where the call is made and what is on by default.

How others handle it
([research/04](../research/04-implementation-security.md), section 3.3):

| Project | What it does |
| --- | --- |
| Go | `crypto/subtle.WithDataIndependentTiming(f)` sets the bit around `f` on arm64, reads the state first and skips the write when it is already set, and restores it afterwards. On Apple targets it follows the write with a speculation barrier. |
| BoringSSL | A scope guard, `ConstTimeGuard`, sets the bit and restores the previous state; nothing on Windows, which does not report the feature. |
| AWS-LC | A build option sets and resets the bit in cryptographic functions. Off by default. |
| Apple | Its own cryptography sets the bit internally, and its documentation tells others to do the same around constant-time code. |

## Decision

### 1. The `unsafe` lives in one small crate

A new crate, [`latticegate-dit`](../../crates/dit), holds the inline assembly:
one block that reads the bit, one that writes it, and the speculation
barrier used on Apple targets. It has no dependencies, is `no_std`, and its
whole source is meant to be read in one sitting. Like `latticegate-ct-grind`
it opts out of the workspace-wide `unsafe_code = "forbid"`; unlike that
crate it can be linked into production builds, so it is the second crate
with `unsafe` and the first one outside test tooling.

It offers a guard and nothing else:

- `Guard::enable()` reads the bit; if the processor has it and it is clear,
  sets it. Dropping the guard clears it again only if this guard set it, so
  guards nest and an outer guard is never switched off by an inner one.
- The guard is neither `Send` nor `Sync`: the bit belongs to the thread.
- `with(f)` holds a guard around a closure; `is_supported()` and
  `is_enabled()` report the state, for tests and for honest reports.
- On every other architecture, and where the feature cannot be detected, all
  of it compiles to nothing.

Detection: at compile time when the build targets a processor with `dit`
(every Apple silicon Mac target does), otherwise at run time through the
standard library when the crate's `std` feature is on. Without either, the
guard does nothing: executing the instruction on a processor without
`FEAT_DIT` would kill the process, so "unknown" is treated as "absent".

### 2. The call sits at the entry points of the primitives

Each public operation of `latticegate-mlkem` and `latticegate-mldsa` that
reads or produces secret data takes a guard as its first statement and holds
it until it returns: key generation, import and export of private keys,
encapsulation, decapsulation, the key-pair check, comparison of shared
secrets, and every form of signing. Operations on public data only
(verification, parsing and encoding public keys, hashing a message) take
none.

This is where ADR 0003's sentence is revised. The `unsafe` stays out of the
primitives, as it said. The *call* goes into them, because that is the only
place that covers every caller: `latticegate-jose` uses `latticegate-mldsa`
directly, and so can any other crate. A guard in a higher-level crate would
protect only the callers that happen to go through it.

The primitives keep `#![forbid(unsafe_code)]` in effect. Their dependency on
`latticegate-dit` is optional and off by default, so a default build of a
primitive has exactly the dependencies it had before.

`latticegate` (the core) takes the same guard around the operations it adds
on top of the primitives: the X25519 half of the hybrids and its own
comparisons of secrets.

### 3. One feature name, off by default for now

| Crate | Feature `dit` |
| --- | --- |
| `latticegate-mlkem`, `latticegate-mldsa` | the guard, with compile-time detection (`no_std` is kept) |
| `latticegate`, `latticegate-jose` | the same, plus run-time detection |
| `latticegate-tower`, `latticegate-cli` | forwards to the crates above |

It is off by default everywhere in this release. The research behind this
record recommends that it be on by default, and that is the intended end
state for the crates that use the standard library. It is not the default
yet because inline assembly that runs in every signing operation of every
AArch64 deployment should first have run for a release in continuous
integration and in the hands of people who chose it. The conditions for
turning it on by default in `latticegate`, `latticegate-jose`,
`latticegate-tower` and the command-line tool are:

1. the guard's tests have passed on the Linux and macOS AArch64 runners for
   every change of one release cycle;
2. no report of a crash or of a processor on which detection is wrong;
3. the line-by-line human review of `latticegate-dit` is recorded in
   [ai-assistance.md](../ai-assistance.md).

Turning it on by default is a change of defaults and will get its own
record. The primitives keep it off by default permanently: their default
dependency graph stays what it is.

### 4. Reported, not assumed

`latticegate::backend::active()` lists `latticegate-dit` among its
components when the feature is on, and `data_independent_timing()` says
which of three things is true of the running build: the bit is set around
secret operations, the processor has no such bit, or the feature is not
built in. `latticegate info` prints it.

## What this does and does not establish

> [!warning] Limits
> Setting `DIT` is not what makes code constant-time, and nothing here is
> described that way. With the feature on and a processor that has the bit:
>
> - The architecture's promise covers the instructions it lists for
>   `FEAT_DIT`. Integer division is not among them; the primitives contain
>   none (the division scan of ADR 0003).
> - Branches and memory addresses that depend on secrets, caches, speculative
>   execution, power and electromagnetic emissions are untouched by it.
> - On Apple M1 and M2 processors the data-memory-dependent prefetcher stays
>   active with the bit set (GoFetch); on M3 the bit turns it off.
> - The compiler is not told that the guarded region is special. The work
>   inside is done in function calls that stay inside the region, but the
>   compiler may move a load of an argument or the copy of a result across
>   the two state changes.
> - Operations on public data run without it, and so does everything outside
>   the primitives and the core: the HMAC of the session cookie, the
>   classical verifiers, Base64 and JSON handling of tokens.
> - WebAssembly has no such bit. The npm package is unchanged.
> - x86-64 has an equivalent mode (DOITM) that only the operating system can
>   switch on. Nothing is done there.
> - Whether a thread started inside a guarded region inherits the bit
>   depends on the operating system.

What was measured, on one machine (Apple M2 Ultra, macOS 26.5.1, Rust 1.96,
release profile), with `cargo run --release -p latticegate-dit --features std
--example overhead` and timing loops around the two operations:

| | |
| --- | --- |
| One outermost guard (read, set, barrier, clear) | about 35 ns |
| One nested guard (read only) | under 1 ns |
| ML-KEM-768 decapsulation, without and with the feature | about 60 µs in both; the difference is below the run-to-run variation of about 2 % |
| ML-DSA-65 signing (mean), without and with the feature | about 405 µs in both; likewise |

What is tested:

- The guard against the real processor state: set inside, restored after,
  nested use, a panic unwinding through it, another thread unaffected. On
  Apple silicon the test requires the bit to be available, and on Linux it
  requires the guard's detection to agree with the kernel's own list of
  processor features, so the tests cannot pass by doing nothing on the
  runners where the bit exists.
- The primitives: a random source that looks at the processor state from
  inside key generation, encapsulation and signing sees the bit set, and
  every operation leaves the state as it found it.
- Continuous integration runs both on `ubuntu-24.04-arm` and `macos-15`
  (`cargo test --workspace --all-features`).
- The division scan and the Valgrind taint checks of ADR 0003 run on builds
  without the feature, as before. The guard itself reads and writes one bit
  of processor state; it adds no branch and no memory access that depends on
  a secret.

Not tested: that any instruction's duration is in fact independent of its
operands with the bit set. That is the processor's promise, not something
this project measures.

## Alternatives considered

| Option | Why not |
| --- | --- |
| Set the bit in a higher-level crate only (the reading of ADR 0003) | Misses every caller that uses a primitive directly, including `latticegate-jose`. |
| Put the inline assembly in the primitives | Breaks "no `unsafe` in the primitives", which a workspace lint enforces and reviewers rely on. |
| Depend on the `aarch64-dit` crate | A third-party dependency in the graph of the primitives for some twenty lines of assembly; keeping it in-tree keeps the review and the behaviour (nesting, barrier, no-op when unknown) in one place we control. |
| Set the bit once for the whole process | Slows unrelated code where the bit has a cost, is surprising in a library, and each new thread would need the same treatment. |
| Call the operating system's own function (Apple's `timingsafe_enable_if_supported`) | Available only on recent Apple systems and needs a foreign-function call, which is `unsafe` as well; the assembly covers every AArch64 system the same way. |
| A closure-only interface (`with`) instead of a guard | The primitives build keys in place and scrub their stack frames in a set order; a guard as the first statement leaves that structure exactly as it is. `with` exists for callers who prefer it. |
| On by default now | See decision 3: the end state, after one release of evidence. |

## Consequences

- The workspace has two crates that contain `unsafe`: `latticegate-ct-grind`
  (test tooling) and `latticegate-dit` (optional, production). Documentation
  that said "the only crate" now says so.
- `latticegate-dit` is published with the other crates, before the
  primitives in the publishing order, and needs the same registry setup.
- The line-by-line human review of the primitives
  ([ai-assistance.md](../ai-assistance.md)) gains a short, self-contained
  item.
- A deployment that wants the bit set today adds one feature:
  `latticegate-jose = { version = "…", features = ["dit"] }`.
