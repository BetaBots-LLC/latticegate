---
title: "ADR 0001: Rust for the core, the toolkit and the gateway"
status: accepted
date: 2026-12-04
---

# ADR 0001: Rust for the core, the toolkit and the gateway

## Context

The project has three layers with different needs:

1. **Primitives**: ML-KEM (FIPS 203) and ML-DSA (FIPS 204), written to be
   audited and to resist timing side channels.
2. **A migration toolkit** that backend and frontend developers can use:
   tokens, key formats, policy profiles, a command-line tool, and packages for
   other languages.
3. **Later, a gateway** in the spirit of nginx and Caddy.

One language for all three keeps the audit surface, the build and the
contributor base in one place. The candidates were Rust, C, Go and Zig. The
evidence, with sources and a fact-check log, is in
[research/09-language-choice.md](../research/09-language-choice.md); this
record states the decision and the reasons that carried it.

## Decision

**Rust** for the primitives, the toolkit, the command-line tool, the language
bindings and the gateway.

Two deliberate exceptions:

- **npm packages** are thin TypeScript wrappers around a WebAssembly build of
  the Rust core.
- **Go users should get a native Go SDK** built on Go's standard library
  (`crypto/mlkem`, `crypto/mldsa`), sharing this project's policy profiles and
  test vectors, rather than cgo bindings to Rust. The Go team itself moved
  away from cgo for cryptography after an audit traced its one vulnerability
  to manual memory management across that boundary
  ([Go blog, 2025-05-19](https://go.dev/blog/tob-crypto-audit)).

## Why Rust

| Criterion | What decided it |
| --- | --- |
| Reach | One core compiles to native code, to WebAssembly for browsers, and to `no_std` for embedded targets, and exports a C ABI. Binding generators cover Swift, Kotlin, Python and Node.js. This is the only candidate that serves "backend and frontend" from one implementation. Go's runtime makes it a poor fit for WebAssembly, mobile and embedded libraries. |
| Memory safety | The toolkit and the gateway are mostly parsers of untrusted input (tokens, keys, certificates, TLS, HTTP), which is where memory-unsafe languages fail. NSA and CISA urge memory-safe languages for new software ([joint guide, 2025-06-24](https://www.cisa.gov/resources-tools/resources/memory-safe-languages-reducing-vulnerabilities-modern-software-development)). The primitives in this repository contain no `unsafe` at all. |
| Verification path | Real precedents exist for verifying Rust ML-KEM and ML-DSA: hax and F\* (libcrux, used by Signal), and Aeneas and Lean (Microsoft's SymCrypt rewrite, [2026-07-13](https://www.microsoft.com/en-us/research/blog/verifying-rust-cryptography-in-symcrypt-from-standards-to-code/)). Go has none; Zig has none. |
| Gateway | rustls is the most post-quantum-forward TLS library: hybrid key exchange by default, ML-DSA certificates with its default provider, and a pluggable cryptographic provider interface. Cloudflare's Pingora shows the proxy architecture works at scale. |
| Supply chain | Cargo's tooling (`cargo-vet`, `cargo-deny`, RustSec) supports the dependency discipline a cryptographic project needs, and the primitives need almost no dependencies. |

## What Rust does not give us

These are the honest costs, and each has a response elsewhere in the design.

> [!warning] No constant-time guarantee
> Neither Rust nor LLVM guarantees that branch-free source stays branch-free
> ([`black_box` documentation](https://doc.rust-lang.org/std/hint/fn.black_box.html)).
> C has the same problem with the same compilers: Clang introduced a
> secret-dependent branch into the Kyber reference code
> ([CVE-2024-37880](https://nvd.nist.gov/vuln/detail/CVE-2024-37880)).
> Constant-time assurance has to come from checks on binaries, whatever the
> language. See [ADR 0003](0003-constant-time-strategy.md).

> [!warning] No FIPS 140-3 validated pure-Rust module exists
> The validated modules that include both ML-KEM and ML-DSA are written in C
> (AWS-LC, [certificate #5595](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5595))
> and Go ([certificate #5581](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581)).
> Validation is language-neutral but takes a laboratory, money and months.
> Users who need a validated module today must be able to select one. See
> [ADR 0002](0002-first-party-primitives-with-a-backend-seam.md).

> [!warning] Verified does not mean correct
> Verified Rust implementations shipped high-severity bugs in code outside
> the proofs and in the specifications themselves
> ([ePrint 2026/192](https://eprint.iacr.org/2026/192)). Verification is a
> later layer for this project, and any claim about it will state exactly
> what is covered.

## Alternatives

- **Go.** The strongest alternative, and the right choice for a team that only
  needs server-side code and a validated module immediately: memory-safe, a
  standard library with ML-KEM and ML-DSA, a FIPS 140-3 certificate covering
  both, and Caddy as a ready gateway. It loses on reach (browser, mobile,
  embedded, C ABI) and on formal verification. Hence the native Go SDK above
  rather than a Go core.
- **C.** Maximum portability and the best verified implementations today
  (mlkem-native and mldsa-native, with CBMC and HOL Light proofs). Not chosen
  for new code in parser-heavy layers; remains a candidate *backend* behind a
  small FFI.
- **Zig.** Pre-1.0, no validation or verification precedent, small
  contributor and auditor pool.
- **TypeScript only.** A JIT and a garbage collector make timing and memory
  hygiene uncontrollable; acceptable only as a wrapper.

## Revisit if

- A pure-Rust module with ML-KEM and ML-DSA obtains a FIPS 140-3 certificate
  (changes the validated-backend story).
- A stable compiler-level constant-time primitive reaches Rust (changes
  ADR 0003).
- The project's users turn out to be server-only and bound to validated
  modules: then lead with the Go SDK.
