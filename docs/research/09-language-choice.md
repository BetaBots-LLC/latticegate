---
title: "Choosing the implementation language for the PQC core and ecosystem"
date: 2026-12-04
status: research
dimension: 09-language-choice
access_date: 2026-12-04
---

# Choosing the implementation language for the PQC core and ecosystem

> [!note] Method and limits
> All sources were accessed on 2026-12-04. Primary pages were fetched where possible. Some facts come only from search-result snippets, and those are marked "(snippet)". The session's web-search budget ran out partway through. Claims I could not check are marked **(UNVERIFIED)**, with what I tried.

## Summary

- **Recommendation:** write the project in **Rust**: the public API, the policy/auth toolkit, the CLI, the bindings and the future gateway. Do **not** hand-write new ML-KEM/ML-DSA arithmetic for v1. Put the Rust API over pluggable, already-verified backends:
  - **mlkem-native / mldsa-native**: C90 plus assembly, with CBMC and HOL-Light proofs ([12], [13]).
  - **AWS-LC through aws-lc-rs** for FIPS mode. "AWS-LC 4 Cryptographic Module (dynamic)" is FIPS 140-3 cert #5595, validated 2026-11-19, and includes ML-KEM and ML-DSA ([10]). aws-lc-rs 1.19.0 (2026-10-28) binds AWS-LC-FIPS 4.x (tag `fips-2025-09-12-lts`), but its docs still point to the Modules-in-Process list and name no certificate; that this exact build is the one covered by #5595 (dynamic) is (UNVERIFIED) ([72]).
  - Optionally, a pure-Rust verified backend for `no_std`/WASM.
- **Go is the strongest alternative.** It is memory-safe, and the Go Cryptographic Module v1.26.0 (cert #5581, initial validation 2026-11-13) contains **both ML-KEM and ML-DSA** ([8], [9]). Go 1.27 ships `crypto/mldsa` and ML-DSA in TLS/X.509 ([24]). Go loses on reach (WASM, mobile, embedded, C ABI) and on formal verification. It wins on time to a FIPS answer. Ship a **native-Go SDK on Go's stdlib**, not cgo to the Rust core.
- **No language guarantees constant time.** Rust's own docs say: "there is no mechanism in the entire Rust language that can provide the guarantees required for constant-time cryptography… the same is true for every other LLVM-based compiler" ([27]). Clang 15–18 introduced a practical secret-dependent branch into Kyber reference C ([30]). Peer-reviewed work shows compilers break constant-time code in hardened libraries ([29]). Constant-time assurance has to come from verified assembly, binary-level testing and CI, not from the language you pick.
- **Formal verification does not make code safe by itself.** libcrux (Rust, hax/F*) had an unverified fallback that corrupted SHA-3/ML-KEM/ML-DSA outputs on some aarch64 targets (8.2 HIGH), followed by three more ML-DSA verifier advisories (7.5 HIGH) in 2026 ([17]). A 2026 paper counts 13 bugs that "escaped formal verification" ([15]); its author is a competitor ([16]). Be precise about where verification stops.
- **Big organisations are converging on verified code with a Rust or C front:**
  - Microsoft is rewriting SymCrypt in Rust, with Aeneas/Lean proofs. Verified Rust ML-KEM is in Windows Insider builds ([19]).
  - Signal's SPQR is in Rust with hax/F* in CI ([22]).
  - Apple verified C and ARM64 ML-KEM/ML-DSA with SAW, Cryptol and Isabelle ([21]).
  - AWS imports PQCP's verified C ([12], [60]).
  - BoringSSL **moved to C++** in 2024 ([40]).
- **Memory-safety policy is pressure, not law.** The NSA/CISA CSI of 2025-06-24 urges memory-safe languages ([1], [2]). The CISA/FBI "Bad Practices" v2.0 (2025-01-17) wants memory-safety roadmaps "by the end of 2025" for products in memory-unsafe languages, and it is voluntary ([3]). I found no official CISA update after the deadline (UNVERIFIED).
- **For the gateway, rustls is ahead on PQ today:**
  - Hybrid ML-KEM is on by default since 0.23.27 ([32]).
  - ML-DSA certificates are on by default in the aws-lc-rs provider since 0.23.44 (2026-09-07, rustls release notes [68]); the latest is 0.23.48 (2026-12-03), which makes the aws-lc-rs provider prefer X25519MLKEM768 regardless of crate features (the `prefer-post-quantum` feature now has no effect beyond enabling aws-lc-rs) and deprecates the *ring* default provider because *ring* has no PQ support ([33], [68]).
  - Pingora supports OpenSSL, BoringSSL and s2n-tls, but marks rustls "experimental" ([35]).
  - Caddy (Go) has had PQ key agreement by default since 2.10.0 ([32]).
  - nginx is PQ by default with OpenSSL 3.5+, but its Rust module SDK is "currently unstable" ([36]).
- **Zig is not viable for the core now.** It is pre-1.0 with breaking changes ([43]), is not on any government memory-safe list, and has no FIPS or formal-verification precedent. Its stdlib does have ML-KEM ([44]).
- **Rust is ahead for reach and bindings.** UniFFI covers Kotlin, Swift, Python and Ruby first-party, plus Go and C# third-party ([37]). libsignal ships Java, Swift and TypeScript over one Rust core ([39]).
- **Browser:** the WebCrypto PQ API is still only a WICG draft dated 2026-10-23 ([47]). Ship a WASM build of the core for browsers and keep the security claims for it modest ([28], [59]).

## 1. Memory safety, government guidance and vulnerability data

| Item | Date | What it says | Source |
|---|---|---|---|
| NSA+CISA CSI "Memory Safe Languages: Reducing Vulnerabilities in Modern Software Development" | 2025-06-24 | Covers obstacles to adoption, language protections, tooling and training. Aimed at NSS and critical-infrastructure producers. | [1], [2] |
| CISA/NSA/FBI + Five Eyes "The Case for Memory Safe Roadmaps" | Dec 2023 (date inferred from an asset path) | "Memory unsafe code is a major problem for software manufacturers and their customers." The press coverage names C#, Go, Java, Python, Rust and Swift; the landing page I fetched names no languages. | [4] |
| CISA/FBI "Product Security Bad Practices" v2.0 | v1 Oct 2024; v2 2025-01-17 | "For existing products written in memory-unsafe languages, not having a published memory safety roadmap is dangerous." It asks for roadmaps "by the end of 2025". Products with end-of-support before 2030-01-01 are exempt. It also tells vendors to start supporting standardized PQC. | [3] |
| ONCD "Back to the Building Blocks" | 2024-02-26 | Says MSLs can prevent whole classes of bugs, treats formal methods as complementary, and admits MSLs may "not be feasible" in some situations. | [5] (snippet) |
| Google Android data | 2025-11-13 | Memory-safety bugs fell below 20% of Android vulns. Rust *memory-safety* vulnerability density is about 0.2/MLOC against about 1,000 memory-safety vulns/MLOC historically for C/C++, "more than 1000x". Rollback rate is about 4x lower, review time about 25% less, and about 4% of Rust code is `unsafe`. First near-miss Rust memory bug: CVE-2025-48530 (CrabbyAVIF). | [6] |

**How to read this for a crypto core:**
- Lattice KEM/signature code is mostly fixed-size array arithmetic. Its historic failures are timing leaks (KyberSlash, the Clang branch), arithmetic or spec mistakes (wrong bounds and hints) and nonce or sampling errors ([18], [30], [31]). Memory-corruption CVEs are not the main failure class there.
- So the MSL argument is **weaker for the arithmetic kernel** than for parsers (DER/X.509, JWT/COSE, TLS records, HTTP).
- The gateway and auth toolkit are almost all parsers. That is where memory safety pays most.
- Government guidance applies **per product**. A C core inside a Rust product still needs a "memory safety roadmap" story ([3]).
- Formal proofs of memory safety, such as mlkem-native's CBMC proofs of "no memory overflow… no integer overflow" ([12]), are a credible substitute for the narrow core.

> [!warning] Government guidance is voluntary and its status is in flux
> The 2026-01-01 / "end of 2025" roadmap expectation is guidance, not regulation ([3]). Secondary sources disagree about whether CISA softened it in 2026. I found no CISA primary source for 2026 (UNVERIFIED).

## 2. Constant-time behaviour and zeroization

### Evidence of compiler-introduced leaks (language-agnostic, LLVM and GCC)
- **Clang 15–18:** these versions turn `poly_frommsg` in the Kyber/ML-KEM reference C into a secret-dependent branch (at -Os, -O1, and -O2/-O3 with -fno-vectorize on x86). A proof-of-concept ("clangover") recovers an ML-KEM-512 key in 5–10 minutes from decapsulation timing. Reported on pqc-forum by Antoon Purnal (PQShield), June 2024; tracked as CVE-2024-37880 ([30], [69]).
- **"Breaking Bad":** Schneider et al., arXiv 2410.13489, v2 dated 2025-09-02, with an ACM DOI. They ran 44,604 targets on 6 architectures and found "compiler-induced secret-dependent operations" in hardened libraries. Their conclusion is that defensive coding is "inadequate, incomplete, and bound to fail" under optimization ([29]).
- **"Fun with flags":** Geimer and Maurice (arXiv 2507.06112) identify the GCC and LLVM passes responsible and propose turning them off with flags ([57], snippet).
- **WASM path:** LLVM can add a new leak when compiling constant-time code to WASM, and the result is then re-JIT-compiled by V8/Turbofan ([58], snippet; [59]).
- **KyberSlash in Rust:** the `pqc_kyber` crate has a secret-numerator division leak with "no patched versions" (RUSTSEC-2023-0079, reported 2023-12-01, issued 2024-02-09, [31]). The claim that KyberSlash was first noticed by the people building verified Rust Kyber is not stated by [31] (UNVERIFIED).

### Per-language controls

| Language | Constant-time controls | Zeroization | Known failures |
|---|---|---|---|
| **Rust** | No language guarantee ([27]). Options are `asm!` / `global_asm!` and linking verified assembly. An LLVM `llvm.ct.select` / `__builtin_ct_select` is "under review," and Rust is "exploring" exposing it via `core::intrinsics` ([28], [63]). | The `zeroize` crate (volatile writes, fences, an `asm!` barrier from 1.9) is best-effort ([66], snippet). Trail of Bits says Rust zeroization is "particularly tricky" because moves and copies leave stale copies ([65], snippet). libcrux: "zeroization, where performed, is on a best-effort basis" ([49]). | KyberSlash in `pqc_kyber` ([31]). libcrux AVX2 `use_hint` bug (a correctness bug, not timing) ([17]). |
| **C** | Same compiler hazards ([29], [30]). Mature pattern: verified assembly for the hot paths plus Valgrind constant-time checks. mlkem-native proves its x86_64/AArch64 assembly free of secret-dependent branches, memory access and variable-latency instructions. Its C relies on "barriers" and assumes a constant-time 32×32 multiply, which "some targets do not provide" ([12]). | `explicit_bzero` and similar exist; stack zeroization is "not guaranteed" in mlkem-native ([12]). | Clang Kyber branch ([30]); KyberSlash in reference C ([18], [31]). |
| **Go** | No formal guarantee either. Go's in-house compiler has a different and smaller optimizer than LLVM; I found no study measuring Go-introduced timing leaks (UNVERIFIED). `crypto/subtle.WithDataIndependentTiming` (Go 1.24) sets ARM64 PSTATE.DIT but "does not make variable-time code constant-time" ([26], snippet). Go policy requires a Go reference implementation, tested side by side, for any assembly ([53], snippet). | **`runtime/secret`**: experimental in 1.26 (`GOEXPERIMENT=runtimesecret`). It zeroes registers and stack after `secret.Do`, and erases heap memory only when the GC frees it. linux/amd64 and arm64 only ([25], snippet). In Go 1.27, goroutines spawned inside also run in secret mode ([24]). | ToB audit, CVE-2025-22866: variable-time P-256 negation in Power ISA assembly ([23]). |
| **Zig** | LLVM backend for release builds, so the same hazards. No CT intrinsics found (UNVERIFIED). | `std.crypto.secureZero` exists (UNVERIFIED, not fetched). | None found; little scrutiny. |
| **TS/JS** | JIT plus GC makes timing guarantees "almost inherently" unavailable ([59]). noble-post-quantum documents ACVP/Wycheproof correctness tests, not constant-time guarantees ([54], snippet). | Not controllable. | — |

> [!warning] Side-channel rigor is a property of the toolchain plus CI, not of the language
> The plan has to include:
> - binary-level constant-time checks (Valgrind/ctgrind-style, as mlkem-native and mldsa-native do, [12], [13]) on **every shipped target and optimization profile**;
> - pinned compiler versions;
> - verified assembly for the hot paths;
> - a stated threat model. mlkem-native explicitly leaves power, EM and fault attacks "out of scope" ([12]). Given the founder's background, the project should *add* masked or fault-hardened builds as a separate, clearly labelled profile.

## 3. Formal verification tooling and ML-KEM / ML-DSA precedents

| Approach | Language of shipped code | ML-KEM | ML-DSA | What is proven | Caveats | Sources |
|---|---|---|---|---|---|---|
| **PQCP mlkem-native / mldsa-native** (CBMC + HOL-Light / s2n-bignum, SLOTHY-optimized assembly) | C90 + AArch64/x86_64 assembly (+ RISC-V, ppc64le backends) | Yes | Yes | C: memory and type safety (CBMC). Assembly: functional correctness, memory safety and constant time (HOL-Light). | "Formal Verification is never absolute" (see SOUNDNESS.md). C constant-time rests on barriers. | [12], [13], [41], [60] |
| **AWS-LC** | C (imports PQCP code unchanged) | Yes | Yes | As above | — | [60], [10] |
| **Apple corecrypto** (SAW + Cryptol + Isabelle, with Galois), 2026-05-22 | C + ARM64 assembly | Yes | Yes | Equivalence of C to FIPS 203/204; each assembly routine equivalent to its C; >50,000 proof steps | Assumes compiler correctness. Side channels covered only by testing. Some ML-DSA message sizes are tested, not proven. Found a missing step in early ML-DSA. | [21] |
| **Microsoft SymCrypt-Rust** (Aeneas → Lean), 2026-07-13 | Rust (C via Eurydice) | Yes (in Windows Insider builds) | Planned | Functional correctness against a spec derived from the standard | Intrinsics and pointer wrappers are modelled by hand-reviewed Lean specs (a trusted base). Uses agent-written proofs checked by Lean. | [19], [20] |
| **libcrux** (hax → F*; experimenting with Lean) | Rust (C via Eurydice for NSS etc.) | Yes | Yes (partly verified) | Panic freedom and functional correctness of *core modules* | Pre-release (all crates < 0.1). "Executables compiled from the code in this repository are _not_ verified to be side-channel resistant." 4 HIGH advisories for ML-DSA/intrinsics in 2025–26. | [14], [17], [49], [50], [61] |
| **Signal SPQR** | Rust | Uses libcrux | — | hax/F* panic freedom plus core correctness on **every CI run**; ProVerif models | Covers the core of the new code only | [22] |
| **Jasmin / libjade** (EasyCrypt) | Jasmin → assembly | Yes (UNVERIFIED in this session; a formosa-libjade benchmark PR against mlkem-native v2.0.0 exists, snippet) | ? | — | — | search snippet only |
| **HACL\*** (F* → C) | C | ML-KEM via libcrux (UNVERIFIED) | — | — | libcrux reuses HACL* code. One libcrux bug was in an "unverified wrapper around HACL* code" ([14]) | [14], [49] |
| **Go stdlib** | Go | Yes | Yes (Go 1.27) | **No formal verification found** (UNVERIFIED). Assurance comes from the ToB audit (ML-KEM in scope), ACVP/CAVP and tests. | — | [23], [24] |
| **Zig std** | Zig | Yes | Unknown | None | — | [44] |

### Disagreements to note
- **The "verification theatre" critique.** Kobeissi (eprint 2026/192, rev. 2026-06-25) reports 13 vulnerabilities that escaped verification in libcrux and hpke-rs:
  - 9 in unverified code, including two FIPS 204 violations in the ML-DSA verifier;
  - 4 in verified specs or proofs, including "a wrong multiplication specification that renders axiomatized AVX2 proofs unsound."

  He contrasts this with AWS's practice of running proofs in CI and stating their scope ([15]). Symbolic Software describes itself as an applied-cryptography consultancy offering security audits, so it is a commercial competitor of Cryspen/CE Labs (an inference; the post itself does not say so), and its post includes no reply from Cryspen/CE Labs ([16]).
- **Cryspen's own account** agrees on the limits: the bugs were in an intrinsic fallback and an unverified wrapper, and "a proof for the F* code does not translate to an unconditional mathematical proof for the deployed executable" ([14]).
- **Bernstein vs Valsorda on ML-DSA safety.** Bernstein's "Exploiting ML-DSA bugs" (2026-06-01/04) shows that coefficient-unpacking copy-paste bugs and nonce reuse recover keys in under a second. He argues standard tests miss them, and that Wycheproof does not test ML-DSA key generation. Valsorda had argued in April 2026 that ML-KEM and ML-DSA are "a lot easier to implement securely than their classical alternatives" ([18], secondary). On the IETF TLS list, Valsorda and Sophie Schmieg disputed the paper, with Valsorda arguing it finds one real bug (in a 2017 Dilithium 1.0 implementation) plus constructed variants that standard known-answer tests would catch ([70]). The key-recovery timings and Wycheproof claim come only from the secondary summary; the primary PDF could not be fetched (UNVERIFIED against [18] paper).
- **Implication:** a new from-scratch ML-DSA is where bugs live. Reuse verified implementations, and add cross-implementation derandomized checksum tests.

## 4. Reach: C ABI, WASM, mobile, embedded and bindings

| Need | Rust | C | Go | Zig |
|---|---|---|---|---|
| C ABI for others | `extern "C"` + cbindgen; libsignal uses cbindgen for Swift/Java FFI ([39], snippet) | Native | `c-shared` builds carry the Go runtime; workable but heavy (UNVERIFIED, not fetched) | Native C ABI |
| Kotlin / Swift / Python | **UniFFI**: first-party Kotlin, Swift, Python, Ruby; used in Firefox mobile and desktop ([37]) | Hand-written or SWIG | gomobile (UNVERIFIED) | Third-party UniFFI-Zig exists ([37]) |
| Node.js | napi-rs (UNVERIFIED this session); libsignal ships a Node bridge ([39]) | node-addon-api | — | — |
| Go consumers | cgo, or **purego** (dlopen without cgo, "beta," v0.10.1; some architectures need cgo before Go 1.27) ([38], snippet); or a WASM build under wazero (UNVERIFIED) | Same | Native | Same as C |
| .NET / Java | Third-party UniFFI C#; JNI as in libsignal ([37], [39]) | P/Invoke, JNI | — | — |
| Browser / WASM | First-class (`wasm32`); timing caveats ([58], [59]) | Emscripten | Large runtime (UNVERIFIED) | Good |
| Embedded / `no_std` | Yes; pure-Rust crates are `no_std` (UNVERIFIED per crate) | Yes. mldsa-native is used by CHERIoT-PQC ([13], [67]) and has an RV32IM arithmetic backend (HOL-Light-proven) and an Armv8.1-M (Helium/MVE) backend that is "still experimental and disabled by default" ([13]). [67] itself does not mention Armv8.1-M or RV32IM. | TinyGo only (UNVERIFIED) | Yes |
| Linux kernel | Rust-for-Linux exists, but kernel ML-DSA is C ([42], [41]) | Linux 7.0 adds ML-DSA module signing (snippet, [42]) | No | No |

### How Go consumers should use a non-Go core
- The Go team itself dropped cgo for FIPS. The only vulnerability in the 2025 Trail of Bits audit came from "the manual memory management required to interact with a C library" in Go+BoringCrypto: "one of the many reasons that we decided to move away from the Go+BoringCrypto integration" ([23]). Its native module "involve[s] no cgo," so it cross-compiles normally ([7]).
- **Conclusion:** Go users should get a **native Go SDK** that calls `crypto/mlkem`, `crypto/mldsa` and `crypto/tls` (all stdlib, FIPS-validated), with shared policy profiles defined in a language-neutral format. purego or wazero bridges stay as opt-in escape hatches.

### What multi-language crypto projects do

| Project | Pattern | Source |
|---|---|---|
| libsignal | One Rust core; Java, Swift and TypeScript wrappers through bridge crates (cbindgen, JNI, Node) | [39] |
| aws-lc-rs / AWS-LC | C/assembly core with a FIPS certificate, safe Rust wrapper that is API-compatible with `ring`, used as rustls' default provider | [11], [33], [34] |
| BoringSSL | Moved its internals from C to **C++** (2024-10-30 authored, 2024-11-26 committed), keeping a C ABI. Adds `bssl-crypto` Rust bindings and rustls adapters. | [40] |
| SymCrypt | Rust underneath existing C APIs; C generated by Eurydice | [20] |
| libcrux → NSS | Rust source, verified, compiled to C via Eurydice and vendored into NSS | [50], [61] |
| Go stdlib | Pure Go, no cgo, own FIPS module | [7] |
| libsodium, Tink, age/rage, HACL* packaging | Not researched in this session (search budget exhausted) | (UNVERIFIED) |

## 5. FIPS 140-3 validation feasibility and precedent

| Module | Language | ML-KEM | ML-DSA | Cert / date | Source |
|---|---|---|---|---|---|
| **AWS-LC 4 Cryptographic Module (dynamic)** | C/assembly (Rust users go through aws-lc-rs) | KeyGen, EncapDecap | KeyGen, SigGen, SigVer | **#5595**, validated **2026-11-19**, sunset 2031-11-18, lab atsec, Level 1 | [10] |
| AWS-LC FIPS 3.0 | C | Yes, "first open-source" module with ML-KEM in a 140-3 validation | — | #4816 (and others) | [11], [34] |
| **Go Cryptographic Module v1.26.0** | **Go** (no cgo) | Yes | **Yes** (new in v1.26.0) | **#5581**, initial 2026-11-13, updated 2026-11-20, sunset 2031-11-12, lab Lightship, vendor Geomys | [8], [9] |
| Go Cryptographic Module v1.0.0 | Go | Yes | — | #5247 | [7], [8] |
| Pure-Rust module | Rust | — | — | **None found** (UNVERIFIED; one search returned none; a CMVP full-text search was not done) | search |

**Takeaways:**
- **FIPS validation is language-neutral but expensive.** Go shows a non-C language can get there when a vendor (Geomys) is funded by stakeholders to add operating environments ([7]). Rust has no direct precedent I could find. Its users "inherit" C modules through aws-lc-rs: the rustls `fips` feature uses `default_fips_provider()` ([34]).
- **Practical route for this project:** a "FIPS profile" built on aws-lc-rs (Rust) and on `GOFIPS140` (Go). Do not seek our own certificate in year one.

> [!warning] Go FIPS module operational hazard
> Go module v1.26.0 "requires 32 MiB of BSS memory for the Entropy Source" for the program's whole lifetime. A fix is expected in v1.28.0. It becomes usable via `GOFIPS140=v1.26.0` in Go 1.26.12 / 1.27.5, and automatically under `GOFIPS140=certified` from Go 1.28 ([8]).

## 6. Performance and SIMD / assembly

- **C plus verified assembly sets the bar.** mlkem-native has Neon, AVX2 (AVX-512 for Keccak), RVV and VSX backends ([12]). AWS reports ML-KEM gains of 2.08–2.78× on Graviton and 1.5–2.0× on x86 after adopting it ([60], snippet).
- **Rust** can link the same assembly or use `core::arch` intrinsics. libcrux has SIMD Rust ML-KEM (RWC 2025 slides, snippet). Intrinsic fallbacks are where libcrux's 2025 bug lived ([17]).
- **Go** uses Plan 9 assembly under a strict policy (a Go reference implementation is mandatory) ([53]). I found no published Go-versus-native ML-KEM benchmark this session (UNVERIFIED).
- **Zig** has strong portable SIMD vectors. I found no published PQ benchmarks (UNVERIFIED).

## 7. Gateway / reverse-proxy fit (PQ status today)

| Stack | PQ key agreement | PQ signatures / certs | Extensibility | Sources |
|---|---|---|---|---|
| **rustls** (Rust) | Default since 0.23.27 (X25519MLKEM768); `prefer-post-quantum` default | ML-DSA certs default with aws-lc-rs since 0.23.44 ([68]). Private PKI only; the Web PKI cannot use them yet. (Cloudflare's page [32] still lists rustls signatures as "Unstable", which is stale.) As of 0.23.48 the aws-lc-rs provider prefers X25519MLKEM768 without any feature flag. | Library; FIPS via aws-lc-rs | [32], [33], [68] |
| **Pingora** (Rust, Cloudflare) | Depends on the TLS backend (OpenSSL, BoringSSL, s2n-tls; rustls "experimental") | Same | Framework; MSRV 1.85; Linux tier 1. Cloudflare reports over 1 trillion requests/day and replaced NGINX for memory safety and extensibility. | [35], [52] |
| **Go crypto/tls / Caddy** | Default in Go 1.24+ and Caddy 2.10.0+; Go 1.27 adds pure `MLKEM1024` | Go 1.27 adds ML-DSA SignatureSchemes and X.509 ([24]). Cloudflare's page still says Caddy/Traefik are "blocked on Go crypto/mldsa" and calls `crypto/mldsa` "proposed for Go 1.27", so it predates the Go 1.27 release (August 2026); whether Caddy has since shipped ML-DSA certificate support is (UNVERIFIED). | Caddy modules are easy to write and widely used | [24], [32] |
| **nginx + OpenSSL 3.5** (C) | Default with OpenSSL 3.5+ | Signatures supported with OpenSSL 3.5+ | C modules; Rust SDK `ngx-rust`: "currently unstable," "breaking changes are expected" | [32], [36] |
| Browsers | Chrome/Edge 131+, Firefox 132+, Safari 26+ default | "Not yet"; Chrome plans Merkle Tree Certificates instead of PQ X.509 | — | [32] |

**Verdict:**
- Building a *new* PQC-first gateway is best done in Rust: rustls is the most PQ-forward TLS stack, and Pingora is a proven proxy framework. Expect to finish or harden Pingora's rustls path.
- A **Caddy module** is the cheapest adoption channel for Go shops and should be an early deliverable alongside the Rust gateway.

## 8. Contributors, auditors, supply chain and release engineering

**Auditors with relevant track records:**
- Trail of Bits: Go crypto in 2025, with ML-KEM in scope ([23]); liboqs (snippet, [62]); LLVM constant-time work ([28]).
- Galois: Apple's formal verification ([21]).
- Symbolic Software: libcrux findings ([15], [16]).
- FIPS labs: atsec (AWS-LC #5595) and Lightship (Go #5581) ([9], [10]).

All of these firms review C, Go and Rust. I found no firm-specific language limitation.

**Audit status of Rust PQ crates:**
- RustCrypto `ml-kem` says it "has never been independently audited" (snippet, [55]).
- The pqc-forum review (2025-08-01) knew of no audited Rust crate covering ML-KEM, ML-DSA and SLH-DSA together ([51]).

**Supply chain:**
- **Rust** has `cargo-vet`: shared audits, relative or delta audits, and deferred exemptions ([46]). It also has cargo-deny and RustSec (UNVERIFIED for cargo-deny, not fetched).
- **Go** has had perfectly reproducible, independently verified toolchains since Go 1.21 ([45]), and a small, stdlib-centric dependency surface. That counts as a real advantage over crates.io dependency sprawl.

**Release cadence precedent:** mlkem-native aims for minor releases every 2–3 months. A 2026-11-23 proposal suggests monthly releases ([64], snippet). v2.1.0 is the latest release, dated 26 Nov (2026) on the GitHub releases page ([71]); v2.0.0 was 07 Aug and v1.3 has LTS until February 2027. v2.1.0 fixes "intermediate secrets leaking into the decapsulation output buffer" and AArch64 alignment faults, so pin ≥ v2.1.0.

**Contributor pool:** no survey data was gathered this session (UNVERIFIED). Qualitatively, Go and Rust both have large pools and Zig a small one.

## 9. What major organisations chose recently

| Org | Recent choice for new crypto code | Notes / dissent | Sources |
|---|---|---|---|
| AWS | C with verified assembly (imports PQCP), Rust wrapper aws-lc-rs | ML-KEM+ML-DSA in FIPS cert #5595 | [10], [60] |
| Google (Go team) | Pure Go, dropped cgo/BoringCrypto | — | [7], [23] |
| Google (BoringSSL) | **C → C++** in 2024; ML-KEM was "the first use of C++ in libcrypto" (snippet) | Counter-trend to Rust. That kernel devs cite C++ as blocking reuse is (UNVERIFIED): the cited LKML message [41] does not mention C++. | [40] |
| Google (Android) | Rust for new systems code | — | [6] |
| Microsoft | **SymCrypt rewritten in Rust**, verified with Aeneas/Lean, C via Eurydice | — | [19], [20] |
| Apple | C + ARM64 assembly with SAW/Isabelle proofs | Not Swift for core primitives | [21] |
| Signal | Rust (libsignal, SPQR) + libcrux + hax/F* in CI | — | [22], [39] |
| Cloudflare | Rust (Pingora) for the proxy | — | [52] |
| Mozilla | NSS vendors libcrux ML-KEM as Eurydice-generated C; UniFFI and cargo-vet | — | [61], [37], [46] |
| Linux kernel | C, ML-DSA in 7.0 | Debate over adopting mldsa-native wholesale vs kernel constraints (stack 8–16 KB, no intrinsics) | [41], [42] |
| PQ Code Package (Linux Foundation) | C90 + verified assembly (mlkem/mldsa-native); libcrux was named PQCA's official Rust ML-KEM (RWC 2025 slides, snippet) | — | [12], [13] |

**Regrets and dissent found:**
- Go regretted cgo/BoringCrypto ([23]).
- The verification-theatre critique of Rust-verified libcrux ([15]).
- The kernel's constraints on wholesale imports (stack limits, no intrinsics) ([41]); resistance to C++ is not in [41] (UNVERIFIED).
- Bernstein's warning that ML-DSA implementations are fragile ([18]).

## Weighted decision matrix

Scores run 1–5, higher is better. "Hybrid" means a Rust API, toolkit and gateway over verified C/assembly backends (mlkem-native/mldsa-native, AWS-LC FIPS), with an optional pure-Rust verified backend.

| Criterion (weight) | Rust (pure) | C | Go | Zig | C++ | **Hybrid** |
|---|---|---|---|---|---|---|
| Memory safety & policy alignment (15) | 5 | 1 | 4 | 2 | 1 | 4 |
| Constant-time & zeroization control (10) | 3 | 3 | 3 | 3 | 3 | 4 |
| Formal verification tooling & PQ precedent (15) | 4 | 5 | 2 | 1 | 2 | 5 |
| Reach: C ABI / WASM / mobile / embedded / bindings (20) | 5 | 5 | 2 | 4 | 4 | 5 |
| FIPS 140-3 feasibility & precedent (10) | 3 | 5 | 5 | 1 | 4 | 4 |
| Performance / SIMD (5) | 4 | 5 | 3 | 5 | 5 | 5 |
| Gateway fit, PQ today (10) | 4 | 3 | 5 | 1 | 3 | 4 |
| Contributors / auditors / supply chain (10) | 4 | 3 | 4 | 1 | 3 | 4 |
| Maturity / stability (5) | 4 | 5 | 5 | 1 | 4 | 4 |
| **Weighted total (/5)** | **4.15** | **3.80** | **3.40** | **2.15** | **3.10** | **4.40** |

**Score notes:**
- Rust and C get the same constant-time score, because both depend on LLVM and neither has a language guarantee ([27], [29]).
- The hybrid scores higher on constant time because it inherits verified assembly ([12]).
- Go's verification score reflects that I found no ML-KEM/ML-DSA proofs for Go.
- Go's reach score reflects the runtime cost in WASM, mobile and embedded builds and the Go team's own rejection of cgo.

### Recommendation
1. **(a) Cryptographic core:** a **Rust crate** that defines the safe API, the misuse-resistant types (zeroize-on-drop, no `Clone` on secrets) and a backend trait.
   - The default backend is **mlkem-native / mldsa-native** through a thin, audited FFI.
   - The FIPS backend is **aws-lc-rs** (`fips` feature → AWS-LC-FIPS 4.x; that this maps to cert #5595 is UNVERIFIED, so confirm the exact build/linkage against the #5595 security policy before claiming it).
   - Add an optional pure-Rust verified backend (SymCrypt-Rust or libcrux) for `no_std`/WASM only once its verification scope and advisories are acceptable.
   - Write new primitive code only inside a Aeneas/Lean or hax proof pipeline that runs in CI.
2. **(b) Ecosystem:**
   - Rust for the CLI, the policy engine (JWT/COSE/JOSE, OIDC, WebAuthn and PKI profiles) and the gateway (Pingora + rustls).
   - Bindings: UniFFI (Kotlin, Swift, Python), napi-rs (Node), wasm-bindgen (browser) and a C ABI via cbindgen.
   - A **native Go SDK and a Caddy module** on the Go stdlib (`crypto/mlkem`, `crypto/mldsa`, `GOFIPS140`), sharing the same policy profiles and test vectors.

### Strongest counter-argument: "just do it in Go"
- Go already has a memory-safe ML-KEM and ML-DSA implementation that has been audited (ML-KEM in scope) and **FIPS 140-3 validated** with both algorithms (#5581) ([9], [23]).
- It has PQ TLS by default and ML-DSA in TLS and X.509 in Go 1.27 ([24]), reproducible toolchains ([45]), and Caddy as a ready-made gateway with a large module ecosystem ([32]).
- An auth-migration toolkit is mostly protocol glue, not arithmetic. Go would ship sooner, with fewer moving parts and **zero new crypto code**, and the federal "FIPS + memory-safe" checkbox is satisfied today.
- Rust's advantages (reach, verification) matter only if the project actually ships mobile, browser and embedded SDKs and verified primitives.

### Conditions that should change the recommendation
- **Switch to Go-first** if:
  - the first customers are FIPS-bound federal or regulated backends;
  - browser, mobile and embedded are not in the 12-month plan;
  - the team is Go-native.

  Keep Rust only for a later WASM/mobile SDK.
- **Switch the primitive layer to pure Rust** (dropping the C dependency) if a pure-Rust ML-KEM+ML-DSA reaches:
  - a 1.0 release;
  - proof scope covering the SIMD paths;
  - a clean independent audit;
  - a FIPS 140-3 certificate.

  Watch SymCrypt-Rust ([19]).
- **Switch toward C** if the Linux kernel or deeply embedded targets become primary, where Rust is not yet accepted for this code ([41]).
- **Reconsider Zig** only after 1.0 plus an independent audit of `std.crypto` ([43]).
- **Reconsider the gateway base** if Pingora's rustls support stays "experimental." The alternatives are a rustls-native proxy or contributing upstream ([35]).

## Implications for the project

1. **Write zero new ML-KEM/ML-DSA arithmetic in v1.** Wrap mlkem-native/mldsa-native as the default backend and aws-lc-rs as the FIPS backend, behind one Rust trait. Pin exact versions and track their advisories.
2. **Publish a "verification boundary" document from day one.** It should cover:
   - what is proven and by which tool;
   - what is only tested;
   - what is out of scope (power, EM, fault).

   This directly answers the 2026 verification-theatre critique ([15]).
3. **Run constant-time checks on compiled binaries in CI** across x86_64, aarch64, wasm32 and the release profiles: Valgrind-style secret tainting, plus dudect-style statistical tests as a second line. Fail the build on regressions. Pin compiler versions.
4. **Add Bernstein-style cross-implementation derandomized checksum tests** for ML-DSA and ML-KEM keygen, sign and encaps across all backends (Rust, Go stdlib, AWS-LC, PQCP). Also add ACVP and Wycheproof vectors ([18]).
5. **Ship a native Go SDK and a Caddy module on the Go stdlib.** Do not ship cgo bindings as the default for Go users ([7], [23]).
6. **Treat browser support as best-effort.** Build a WASM package with clear "no timing guarantee under JIT" labelling. Track the WICG WebCrypto Modern Algorithms draft (2026-10-23) and switch to native `SubtleCrypto` when browsers ship it ([47]).
7. **Base the gateway on Pingora + rustls**, contributing to Pingora's rustls backend. Default to the X25519MLKEM768 hybrid and offer ML-DSA certificates for private PKI ([32], [35]).
8. **Adopt cargo-vet, cargo-deny, reproducible release builds and SLSA provenance from the first commit.** Keep the dependency count of the core crate in single digits ([46]).
9. **Commission an external audit per milestone,** split as follows:
   - FFI and API layer: Trail of Bits or NCC-class firms;
   - proof-boundary review: Galois-class firms;
   - auth-profile logic: a protocol specialist.

   Budget for FIPS only through upstream certificates in year one.
10. **Publish the project's own memory-safety roadmap** to match CISA's request ([3]). It should state that the C in the tree is limited to CBMC-proven code and HOL-Light-proven assembly, and that a pure-Rust replacement path exists.

## Open questions

1. Has any **pure-Rust** module received a FIPS 140-3 certificate or entered the CMVP Modules-in-Process list as of 2026-12-04? One search found none; a CMVP keyword search is still needed.
2. What is the merge and release status of LLVM `llvm.ct.select` / `__builtin_ct_select` (PRs #166702/#166703/#166706), and is a Rust exposure planned ([28], [63])?
3. Does Pingora's rustls backend support PQ hybrids and ML-DSA certificates end to end? The README still says "experimental" ([35]).
4. Which browsers, if any, have shipped or flagged ML-KEM/ML-DSA in WebCrypto under the WICG draft ([47])? Not checked this session.
5. Has CISA published any post-2025 update on memory-safety roadmaps, and does the June 2025 CSI's language list differ from the 2023 list ([1], [3])?
6. What are the current verification scope and audit status of `libcrux-ml-dsa` after the three 2026 advisories? Is the CE Labs / pereq transition affecting maintenance ([14], [17], [49])?

## Sources

1. CISA — Memory Safe Languages: Reducing Vulnerabilities in Modern Software Development (2025-06-24) — https://www.cisa.gov/resources-tools/resources/memory-safe-languages-reducing-vulnerabilities-modern-software-development — NSA/CISA MSL guidance and date.
2. CISA alert — New Guidance Released for Reducing Memory-Related Vulnerabilities — https://www.cisa.gov/news-events/alerts/2025/06/24/new-guidance-released-reducing-memory-related-vulnerabilities — date and framing (snippet).
3. CISA/FBI — Product Security Bad Practices v2.0 — https://cisa.gov/resources-tools/resources/product-security-bad-practices — roadmap "by the end of 2025," 2030 exemption, "start supporting" PQC.
4. CISA et al. — The Case for Memory Safe Roadmaps — https://www.cisa.gov/case-memory-safe-roadmaps — co-sealing agencies, quote.
5. ONCD — Back to the Building Blocks (2024-02-26) — https://www.whitehouse.gov/wp-content/uploads/2024/02/Final-ONCD-Technical-Report.pdf and fact sheet https://bidenwhitehouse.archives.gov/oncd/briefing-room/2024/02/26/memory-safety-fact-sheet — MSL and formal-methods framing (snippet).
6. Google — Rust in Android: move fast and fix things (2025-11-13) — https://blog.google/security/rust-in-android-move-fast-fix-things/ — vulnerability-density data.
7. Go Blog — The FIPS 140-3 Go Cryptographic Module (2025-07-15) — https://go.dev/blog/fips140 — no cgo, BoringCrypto issues, ML-KEM validated.
8. Geomys — Go and FIPS 140, November update (2026-11-19) — https://buttondown.com/geomys-fips140/archive/go-and-fips-140-november-update-2027/ — cert #5581, ML-DSA, 32 MiB BSS, GOFIPS140 timeline.
9. NIST CMVP Certificate #5581 — https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581 — Go module, ML-KEM+ML-DSA, dates.
10. NIST CMVP Certificate #5595 — https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5595 — AWS-LC 4, ML-KEM+ML-DSA, 2026-11-19.
11. AWS Security Blog — AWS-LC FIPS 3.0: first cryptographic library to include ML-KEM in FIPS 140-3 validation — https://aws.amazon.com/blogs/security/aws-lc-fips-3-0-first-cryptographic-library-to-include-ml-kem-in-fips-140-3-validation — precedent; aws-lc-rs link (snippet).
12. pq-code-package/mlkem-native (GitHub) — https://github.com/pq-code-package/mlkem-native — C90, CBMC/HOL-Light, backends, adopters, CT caveats.
13. pq-code-package/mldsa-native (GitHub) — https://github.com/pq-code-package/mldsa-native — same for ML-DSA; adopters incl. Mbed TLS, CHERIoT.
14. Bhargavan — The strengths and limits of formal verification (2026-02-12, Cryspen/pereq) — https://pereq.eu/blog/strengths-and-limitations/ — libcrux scope, bugs, limits.
15. Kobeissi — Verification Theatre (IACR ePrint 2026/192) — https://eprint.iacr.org/2026/192 — 13 vulnerabilities that escaped verification.
16. Symbolic Software — On the Promises of "High-Assurance" Cryptography (2026-02-05) — https://www.symbolic.software/blog/2026-02-05-cryspen — critique; conflict-of-interest context.
17. GitLab Advisory DB — libcrux-ml-dsa — https://advisories.gitlab.com/pkg/cargo/libcrux-ml-dsa/ — four HIGH advisories.
18. PostQuantum.com — Bernstein: Exploiting ML-DSA bugs (2026-06-04) — https://postquantum.com/security-pqc/bernstein-exploiting-mldsa-bugs/ ; paper https://cr.yp.to/papers/mldsa-20260601.pdf — ML-DSA fragility, Valsorda dispute (secondary).
19. Microsoft Research — Verifying Rust cryptography in SymCrypt (2026-07-13) — https://www.microsoft.com/en-us/research/blog/verifying-rust-cryptography-in-symcrypt-from-standards-to-code/ — Aeneas/Lean, Windows Insider.
20. Microsoft Research — Rewriting SymCrypt in Rust — https://www.microsoft.com/research/blog/rewriting-symcrypt-in-rust-to-modernize-microsofts-cryptographic-library/ — Rust under C APIs, Eurydice (snippet).
21. Apple Security Research — A blueprint for formal verification of Apple corecrypto (2026-05-22) — https://security.apple.com/blog/formal-verification-corecrypto — C+ARM64, SAW/Isabelle, limits.
22. Signal — Signal Protocol and Post-Quantum Ratchets (2025-10-02) — https://signal.org/blog/spqr/ — Rust, libcrux, hax/F* in CI.
23. Go Blog — Go Cryptography Security Audit (2025-05-19) — https://go.dev/blog/tob-crypto-audit — ToB findings, cgo regret.
24. Go 1.27 Release Notes — https://go.dev/doc/go1.27 — crypto/mldsa, ML-DSA TLS/X.509, MLKEM1024, runtime/secret.
25. pkg.go.dev — runtime/secret — https://pkg.go.dev/runtime/secret — experimental zeroization (snippet).
26. pkg.go.dev — crypto/subtle — https://pkg.go.dev/crypto/subtle@go1.27.3 and https://tip.golang.org/src/crypto/subtle/dit.go — WithDataIndependentTiming (snippet).
27. Rust std — std::hint::black_box — https://doc.rust-lang.org/std/hint/fn.black_box.html — no CT guarantee in Rust or LLVM.
28. Trail of Bits — Introducing constant-time support for LLVM (2025-12-02) — https://blog.trailofbits.com/2025/12/02/introducing-constant-time-support-for-llvm-to-protect-cryptographic-code/ — ct.select status, Rust exposure.
29. Schneider et al. — Breaking Bad: How Compilers Break Constant-Time Implementations — https://arxiv.org/abs/2410.13489 — empirical compiler-introduced leaks.
30. NIST pqc-forum — Compiler-introduced timing leak in Kyber reference implementation — https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/hqbtIGFKIpU — Clang 15–18 leak (snippet).
31. RustSec — RUSTSEC-2023-0079 — https://rustsec.org/advisories/RUSTSEC-2023-0079 — KyberSlash in pqc_kyber (snippet).
32. Cloudflare Docs — PQC support — https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/index.md — PQ status across Go, rustls, OpenSSL, nginx, Caddy, browsers.
33. docs.rs — rustls (latest 0.23.48) — https://docs.rs/crate/rustls/latest — default provider aws-lc-rs.
34. docs.rs — rustls manual: FIPS — https://docs.rs/crate/rustls/latest/source/src/manual/fips.rs — `fips` feature, default_fips_provider (snippet).
35. Cloudflare Pingora README — https://raw.githubusercontent.com/cloudflare/pingora/main/README.md — TLS backends, rustls "experimental," MSRV.
36. nginx/ngx-rust — https://github.com/nginx/ngx-rust — "currently unstable."
37. mozilla/uniffi-rs README — https://raw.githubusercontent.com/mozilla/uniffi-rs/main/README.md — supported languages.
38. ebitengine/purego — https://github.com/ebitengine/purego — cgo-free FFI, beta (snippet).
39. signalapp/libsignal — https://github.com/signalapp/libsignal — Rust core with Java/Swift/TS wrappers (snippet).
40. BoringSSL commit "crypto: switch to C++" — https://boringssl.googlesource.com/boringssl/+/5813c2c10c73d800f1b0d890a7d74ff973abbffc — dates, C ABI retained.
41. LKML — Hanno Becker reply re ML-DSA (2025-11-30) — https://lkml.iu.edu/2511.3/04213.html — kernel integration debate.
42. Phoronix — Linux 7.0 Lands ML-DSA — https://phoronix.com/news/linux-7.0-crypto-ml-dsa — kernel ML-DSA (snippet).
43. JetBrains — Why Zig isn't 1.0 yet (2026-06-05) — https://blog.jetbrains.com/blog/2026/06/05/why-zig-isn-t-1-0-yet/ — Zig stability (snippet; fetch returned 403).
44. Zig std ml_kem.zig (mirror) — https://git.medv.io/zig/blob/master/lib/std/crypto/ml_kem.zig.html — Zig stdlib ML-KEM exists (snippet).
45. Go Blog — Perfectly Reproducible, Verified Go Toolchains — https://go.dev/blog/rebuild — reproducible builds.
46. cargo-vet — https://mozilla.github.io/cargo-vet/ — Rust dependency audit tooling.
47. WICG — Modern Algorithms in the Web Cryptography API (draft 2026-10-23) — https://wicg.github.io/webcrypto-modern-algos/ — browser PQ API status.
48. pkg.go.dev — crypto/mlkem — https://pkg.go.dev/crypto/mlkem — ML-KEM-768/1024 in Go stdlib.
49. cryspen/libcrux README — https://github.com/cryspen/libcrux — pre-release, best-effort zeroization, no side-channel proof.
50. AeneasVerif/eurydice — https://github.com/AeneasVerif/eurydice — Rust→C compiler (snippet).
51. NIST pqc-forum — Review: The State of Post-Quantum Cryptography in Rust (2025-08-01) — https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/94RfGMmFqt0 — no audited all-in-one Rust crate.
52. Cloudflare Blog — How we built Pingora — https://blog.cloudflare.com/how-we-built-pingora-the-proxy-that-connects-cloudflare-to-the-internet/ — why Rust replaced nginx (snippet).
53. Go Wiki — AssemblyPolicy — https://go.dev/wiki/AssemblyPolicy — assembly rules (snippet).
54. JSR — @noble/post-quantum 0.7.1 — https://jsr.io/@noble/post-quantum@0.7.1 — JS PQ library claims (snippet).
55. docs.rs — RustCrypto ml-kem — https://docs.rs/crate/ml-kem/latest/ — "never been independently audited" (snippet).
56. Phoronix — Rustls 0.23.44 Released With ML-DSA Certificates Enabled By Default — https://www.phoronix.com/news/Rustls-0.23.44-Released — (secondary; superseded by the primary release notes [68]).
57. Geimer & Maurice — Fun with flags — https://arxiv.org/abs/2507.06112v1 — compiler passes that break CT (snippet).
58. Trail of Bits — Part 2: Improving crypto code in Rust using LLVM's optnone — https://blog.trailofbits.com/2022/02/01/part-2-rusty-crypto/ — Rust/WASM CT hazards (snippet).
59. Watt et al. — CT-Wasm — https://arxiv.org/pdf/1808.01348 — JIT timing hazards (snippet).
60. OSCW 2026 — Dusan Kostic, AWS-LC: deploying formally verified PQ crypto at scale — https://archive.org/details/oscw-2026-dusan-kostic-aws-lc-deploying-formally-verified-pq-crypto-at-scale — CBMC/HOL-Light, perf numbers (snippet).
61. Mozilla Bugzilla 1991549 — https://bugzilla.mozilla.org/show_bug.cgi?id=1991549 — NSS vendors libcrux ML-KEM (snippet).
62. Trail of Bits — liboqs audit — https://trailofbits.com/library/open-quantum-safe-liboqs/ — auditor precedent (snippet).
63. LLVM Discourse — [RFC] Constant-Time Coding Support — https://discourse.llvm.org/t/rfc-constant-time-coding-support/87781 — RFC (snippet).
64. mlkem-native issue #1519 — Release schedule — https://github.com/pq-code-package/mlkem-native/issues/1519 — cadence (snippet).
65. Trail of Bits Testing Handbook — Rust memory zeroization — https://trailofbits.github.io/testing-handbook-preview/pr-preview/pr-128/docs/languages/rust/lang-rust-memory-zeroization/ — zeroization hazards (snippet).
66. docs.rs — zeroize 1.9.2 — https://docs.rs/crate/zeroize/1.9.2 — barrier implementation (snippet).
67. PQCA blog — mlkem-native and mldsa-native in CHERIoT (David Chisnall, updated 2026-03-03) — https://pqca.org/blog/2026/mlkem-native-and-mldsa-native-in-cheriot/ — CHERIoT reach (does not cover Armv8.1-M or RV32IM).
68. rustls GitHub releases (0.23.44, 2026-09-07; 0.23.48, 2026-12-03) — https://github.com/rustls/rustls/releases — ML-DSA default, X25519MLKEM768 preference, ring provider deprecation.
69. NVD — CVE-2024-37880 — https://nvd.nist.gov/vuln/detail/CVE-2024-37880 — Kyber reference timing leak under Clang through 18.x.
70. IETF TLS list — replies to Bernstein's ML-DSA paper (Last Call on draft-ietf-tls-mldsa) — https://www.mail-archive.com/tls@ietf.org/msg23450.html — Valsorda/Schmieg dissent (search snippet).
71. mlkem-native releases — https://github.com/pq-code-package/mlkem-native/releases — v2.1.0 (26 Nov), v2.0.0 (07 Aug).
72. docs.rs — aws-lc-rs 1.19.0 — https://docs.rs/crate/aws-lc-rs/latest — `fips` feature binds AWS-LC-FIPS 4.x; no cert number given.

## Verification log

Adversarial fact-check, 2026-12-04. Primary sources fetched where possible.

| # | Claim | Verdict | Source used |
|---|---|---|---|
| 1 | CMVP #5595: AWS-LC 4 Cryptographic Module (dynamic), validated 2026-11-19, sunset 2031-11-18, atsec, Level 1; ML-KEM KeyGen/EncapDecap, ML-DSA KeyGen/SigGen/SigVer | Confirmed | https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5595 |
| 2 | aws-lc-rs `fips` feature maps to cert #5595 | Unverified: aws-lc-rs 1.19.0 binds AWS-LC-FIPS 4.x but names no certificate | https://docs.rs/crate/aws-lc-rs/latest |
| 3 | CMVP #5581: Go Cryptographic Module, Geomys, Lightship, initial 2026-11-13, update 2026-11-20, sunset 2031-11-12, ML-KEM + ML-DSA | Confirmed (version v1.26.0 from Geomys newsletter; cert page lists no version) | https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581 ; https://buttondown.com/geomys-fips140/archive/go-and-fips-140-november-update-2027/ |
| 4 | Go module v1.26.0 needs 32 MiB BSS; usable via GOFIPS140=v1.26.0 in Go 1.26.12/1.27.5; automatic under GOFIPS140=certified from Go 1.28 | Confirmed (point releases described as "upcoming") | Geomys newsletter, 2026-11-19 |
| 5 | Go 1.27: crypto/mldsa, ML-DSA in crypto/x509 and TLS 1.3 (MLDSA44/65/87), MLKEM1024 key exchange, runtime/secret goroutine inheritance | Confirmed | https://go.dev/doc/go1.27 |
| 6 | Rust black_box docs: no Rust/LLVM mechanism gives CT guarantees | Confirmed (quote accurate) | https://doc.rust-lang.org/std/hint/fn.black_box.html |
| 7 | rustls ML-DSA certs default since 0.23.44; latest 0.23.48 | Confirmed; added 0.23.48 change (X25519MLKEM768 preferred regardless of features, ring default deprecated) | https://github.com/rustls/rustls/releases ; https://docs.rs/crate/rustls/latest |
| 8 | rustls hybrid default since 0.23.27; Caddy 2.10.0; Go 1.24; nginx with OpenSSL 3.5; browsers Chrome/Edge 131, Firefox 132 (desktop), Safari 26 | Confirmed from Cloudflare page (secondary for rustls/Caddy); page stale on Go 1.27 and rustls signatures | https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/index.md |
| 9 | Pingora: OpenSSL/BoringSSL/s2n-tls, rustls "experimental", MSRV 1.85, Linux tier 1 | Confirmed | https://raw.githubusercontent.com/cloudflare/pingora/main/README.md |
| 10 | ngx-rust "currently unstable", "breaking changes are expected" | Confirmed | https://github.com/nginx/ngx-rust |
| 11 | CISA/FBI Bad Practices v2.0 (2025-01-17): roadmap "by the end of 2025", exemption for end-of-support before 2030-01-01, "begin supporting" PQC | Confirmed | https://www.cisa.gov/resources-tools/resources/product-security-bad-practices |
| 12 | NSA/CISA MSL guide, 2025-06-24 | Confirmed (page names no specific languages; "CSI" inferred from PDF filename) | https://www.cisa.gov/resources-tools/resources/memory-safe-languages-reducing-vulnerabilities-modern-software-development |
| 13 | Android data 2025-11-13 (<20%, 0.2 vs ~1,000/MLOC, >1000x, 4x rollback, 25% review, 4% unsafe, CVE-2025-48530) | Confirmed; corrected that densities are memory-safety vulns | https://blog.google/security/rust-in-android-move-fast-fix-things/ |
| 14 | BoringSSL "switch to C++": authored 2024-10-30, committed 2024-11-26, C ABI retained | Confirmed | https://boringssl.googlesource.com/boringssl/+/5813c2c10c73d800f1b0d890a7d74ff973abbffc |
| 15 | Kobeissi ePrint 2026/192: 13 vulns, 9 unverified, 4 spec/proof, two FIPS 204 violations, rev. 2026-06-25 | Confirmed; quote corrected ("renders", not "made") | https://eprint.iacr.org/2026/192 |
| 16 | libcrux-ml-dsa: one 8.2 HIGH (2025, aarch64) + three 7.5 HIGH (2026) | Confirmed | https://advisories.gitlab.com/pkg/cargo/libcrux-ml-dsa/ |
| 17 | libcrux README quotes on zeroization and side channels | Wrong wording; replaced with actual README text | https://github.com/cryspen/libcrux |
| 18 | Bhargavan/pereq 2026-02-12 quote and bug locations | Confirmed | https://pereq.eu/blog/strengths-and-limitations/ |
| 19 | Clang 15–18 Kyber poly_frommsg leak, ~10 min key recovery | Corrected to 5–10 min; added CVE-2024-37880 and reporter | https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/hqbtIGFKIpU ; https://nvd.nist.gov/vuln/detail/CVE-2024-37880 |
| 20 | RUSTSEC-2023-0079 unfixed; "first noticed by verified-Rust-Kyber builders" | First part confirmed ("no patched versions"); second part not in source, marked UNVERIFIED | https://rustsec.org/advisories/RUSTSEC-2023-0079 |
| 21 | ToB Go audit 2025-05-19: cgo memory-management quote, ML-KEM in scope, CVE-2025-22866 | Confirmed | https://go.dev/blog/tob-crypto-audit |
| 22 | Go FIPS blog 2025-07-15: "involve no cgo", ML-KEM validated, stakeholder-funded OEs | Confirmed | https://go.dev/blog/fips140 |
| 23 | Apple corecrypto 2026-05-22: SAW/Cryptol/Isabelle, Galois, >50,000 proof steps, compiler assumption, message sizes tested, ML-DSA missing step | Confirmed | https://security.apple.com/blog/formal-verification-corecrypto |
| 24 | MSR SymCrypt 2026-07-13: Aeneas/Lean, ML-KEM in Windows Insider builds, ML-DSA planned, hand-reviewed Lean wrappers, agents | Confirmed | https://www.microsoft.com/en-us/research/blog/verifying-rust-cryptography-in-symcrypt-from-standards-to-code/ |
| 25 | Signal SPQR 2025-10-02: hax/F* on every CI run, ProVerif, libcrux | Confirmed | https://signal.org/blog/spqr/ |
| 26 | UniFFI first-party Kotlin/Swift/Python/Ruby; third-party Go, C#, Zig | Confirmed | https://raw.githubusercontent.com/mozilla/uniffi-rs/main/README.md |
| 27 | Linux 7.0 ML-DSA module signing | Confirmed (kernel 7.0 docs list ML-DSA-44/65/87) | https://kernel.org/doc/html/v7.0/admin-guide/module-signing.html |
| 28 | LKML [41] supports "kernel devs cite C++ as blocking reuse" | Unsupported: message does not mention C++ | https://lkml.iu.edu/2511.3/04213.html |
| 29 | mlkem/mldsa-native run on Armv8.1-M and RV32IM per [67] | Partly wrong: [67] does not say so; mldsa-native README has RV32IM backend and experimental, default-off Armv8.1-M backend | https://github.com/pq-code-package/mldsa-native ; https://pqca.org/blog/2026/mlkem-native-and-mldsa-native-in-cheriot/ |
| 30 | mlkem-native README technical claims (C90, CBMC, HOL-Light, backends, CT caveats, scope) | Confirmed | https://github.com/pq-code-package/mlkem-native |
| 31 | mlkem-native v2.1.0 ~2026-11-26 | Confirmed (26 Nov, latest) | https://github.com/pq-code-package/mlkem-native/releases |
| 32 | ToB LLVM ct.select 2025-12-02: "under review", PR #166702, Rust "exploring" core::intrinsics | Confirmed | https://blog.trailofbits.com/2025/12/02/introducing-constant-time-support-for-llvm-to-protect-cryptographic-code/ |
| 33 | WICG Modern Algorithms draft dated 2026-10-23, includes ML-KEM/ML-DSA/SLH-DSA | Confirmed (Draft Community Group Report, not standards track) | https://wicg.github.io/webcrypto-modern-algos/ |
| 34 | Bernstein ML-DSA paper claims (under 1 s, Wycheproof gap, Valsorda quote) | Secondary-only (postquantum.com confirms wording); primary PDF fetch failed; added IETF dissent | https://postquantum.com/security-pqc/bernstein-exploiting-mldsa-bugs/ |
| 35 | Go reproducible toolchains since 1.21 | Confirmed | https://go.dev/blog/rebuild |
| 36 | runtime/secret: GOEXPERIMENT=runtimesecret, linux/amd64+arm64, heap erased on GC | Confirmed (introducing version 1.26 not shown on page) | https://pkg.go.dev/runtime/secret |
| 37 | crypto/subtle.WithDataIndependentTiming added in Go 1.24, sets PSTATE.DIT, "does not make variable-time code constant-time" | Confirmed | https://pkg.go.dev/crypto/subtle |
| 38 | RustCrypto ml-kem "never been independently audited" | Confirmed (v0.3.4) | https://docs.rs/crate/ml-kem/latest |
| 39 | Symbolic Software post 2026-02-05, no Cryspen reply | Confirmed; "competes with Cryspen" is an inference (site lists security audits) | https://www.symbolic.software/blog/2026-02-05-cryspen |
| 40 | JetBrains Zig post [43] exists | Confirmed via search (fetch 403) | https://blog.jetbrains.com/blog/2026/06/05/why-zig-isn-t-1-0-yet/ |

Not checked: AWS-LC FIPS 3.0 cert #4816, OSCW 2026 talk numbers [60], pqc-forum Rust review [51], Bugzilla 1991549 [61], purego version [38], noble-post-quantum [54], ONCD report [5].
