---
title: "Existing ML-KEM / ML-DSA implementations, audits, and ecosystem gaps"
date: 2026-12-04
status: research
dimension: "03 - implementations landscape"
access_date: 2026-12-04
---

# Existing ML-KEM / ML-DSA implementations, audits, and ecosystem gaps

All sources accessed 2026-12-04. Numbers in square brackets point to the [Sources](#sources) list. GitHub release and advisory data came from the GitHub REST API (`gh api`) on 2026-12-04. Crate and npm versions came from the crates.io and npm registry APIs on the same day.

> [!note] Method limits
> The shared web-search budget ran out partway through this research. Everything after that point came from direct fetches of primary pages (NIST CMVP certificate pages, IETF datatracker API, GitHub API, vendor docs, RFC and JEP pages), not from search. Where a fact could not be confirmed from a primary source, it is marked **(UNVERIFIED)** along with what was tried.

## Summary

- **The C core is consolidating around two projects: PQCA's `mlkem-native` (v2.1.0, 2026-11-26) and `mldsa-native` (v2.1.0, 2026-11-26).** Both are C90, licensed Apache-2.0 OR MIT OR ISC, carry CBMC memory-safety proofs and HOL Light object-code proofs for their x86_64/AArch64 assembly, and are already the default in liboqs, AWS-LC, rustls (via AWS-LC), PyCryptodome and TF-PSA-Crypto/Mbed TLS [1][2][3][4]. PQClean was archived on 2026-08-04 and now points users to them [5].
- **FIPS 140-3 certificates covering ML-KEM and ML-DSA exist as of November 2026:**
  - AWS-LC 4: #5595/#5596 [9]
  - Go Cryptographic Module v1.26.0: #5581 [7][8]
  - OpenSSL FIPS Provider 3.5.9: #5586, which also covers SLH-DSA [10]
  - About 8 software modules and 6 HSMs in total cover ML-DSA [11]

  Getting there took OpenSSL about 19 months from release [11]. A new implementation cannot reach a certificate quickly.
- **"Formally verified" now means three separate claims that must be named one by one:** memory safety, functional correctness, and secret-independent timing. Each holds only within a stated trusted base. libcrux's verified spec code was hit by four bugs according to Kobeissi's ePrint 2026/192 [14]; Cryspen's own February 2026 position was that no bugs had been found in verified code [16]. mlkem-native added HOLTrace proof replay in v2.1 because "new proofs [are] primarily written by AI" [1].
- **Published audits are thin.** Trail of Bits audited liboqs (5 engineer-weeks, 2024; report April 2025) and explicitly did not review the algorithm implementations themselves [19]. Trail of Bits audited Go's crypto including ML-KEM (1 low and 5 informational findings, none reported in ML-KEM) [21]. The RustCrypto `ml-dsa`, `noble-post-quantum` and libcrux crates have no published independent audit [22][23][13]. noble-post-quantum explicitly "does not claim constant-time execution" [23].
- **Bugs recur in the same small set of classes:**
  - Missing length or format checks on the verify path. Examples: liboqs XMSS, LMS, SLH-DSA and CROSS out-of-bounds reads (CVEs in 2026), and RustCrypto ML-DSA hint malleability (CVE-2026-24850) [24][25].
  - Secret-dependent division or decomposition: KyberSlash, and RustCrypto CVE-2026-22705 [26][25].
  - Branches introduced by the compiler: Clangover CVE-2024-36405, HQC CVE-2025-52473, FrodoKEM CVE-2026-44519 [24][27].
  - Key-encoding and consistency validation, mostly in Bouncy Castle [28].
  - Zeroization.
  - Bugs in unverified glue or wrapper code [14][16].
- **Monoculture evidence cuts both ways.** KyberSlash and Clangover spread through forks of the pq-crystals reference code, while independently written BoringSSL and filippo.io/mlkem768 never had KyberSlash [26][29]. But maintainer capacity is the binding constraint: PQClean was retired for "lack of time" [5], and liboqs still says it is not for production [18][20].
- **Language runtimes caught up in 2025-26.** Supported today:
  - Java 24 (JEP 496/497) and Java 27 hybrid TLS (JEP 527) [30]
  - .NET 10 (`MLKem`/`MLDsa`/`SlhDsa`/`CompositeMLDsa`, the latter three `[Experimental]`) [31]
  - Node.js WebCrypto from v24.7.0 (marked "Active development") [32]
  - Go 1.27 `crypto/mldsa`, x509 and TLS [33]
  - Python `cryptography` 47-51 [34]
  - Apple CryptoKit on OS 26: MLKEM768/1024, MLDSA65/87, X-Wing [35]
  - Zig 0.16+ [36]
  - libsodium 1.0.22: ML-KEM768 and X-Wing [37]

  Browsers are the gap: Chrome's primary blink-dev record shows an Intent to Experiment (June 2026); a reported Intent to Ship comes only from a secondary source (UNVERIFIED). WebKit is "neutral" and says it is "looking at implementing ML-KEM, ML-DSA"; a Mozilla implementer said Mozilla is "looking at adding ML-KEM, ML-DSA" to Web Crypto, though Mozilla has no formal position [38][39].
- **The standards an auth migration toolkit needs are now RFCs.** Published: RFC 9964 (ML-DSA for JOSE/COSE), RFC 9881 and RFC 9935 (X.509 identifiers for ML-DSA and ML-KEM), RFC 9882 (CMS), RFC 10073 (composite ML-DSA), RFC 10024 (hybrid ECDHE-MLKEM TLS). Still drafts: PQ KEMs for COSE (`draft-ietf-jose-pqc-kem` was replaced by the COSE-only `draft-ietf-cose-pqc-kem`, a WG document), PQ HPKE (`draft-ietf-hpke-pq`, WG document), HPKE for JWE (`draft-ietf-jose-hpke-encrypt`, RFC Editor queue), composite ML-KEM (RFC Editor queue), and pure ML-KEM and ML-DSA in TLS (both in the RFC Editor queue) [40].
- **Auth libraries are the clearest gap:**
  - Keycloak has open issues (2026-11-10) for ML-DSA client assertions and OIDC IdPs.
  - pyjwt's ML-DSA PR (#1268) was closed unmerged; a new issue (#1277, "Support RFC 9964 algorithms (ML-DSA)") was opened 2026-12-04 and is open.
  - golang-jwt merged ML-DSA only today (2026-12-04).
  - node-jsonwebtoken has zero ML-DSA issues.
  - The W3C WebAuthn default-algorithm question is still open [41].

  Commercial "migration" products (IBM Quantum Safe, PQShield) focus on discovery and CBOM, or on selling primitives. None ship a cross-language auth migration layer [42][43][44].
- **WASM-first packaging is a real gap, and a hazard.** AWS-LC says its WASM builds "cannot be FIPS-validated" and lists "No side-channel protections" [12]. noble-post-quantum does not claim constant time [23].

## Q1. Per-implementation landscape

### 1a. Master table

Licenses marked "NOASSERTION" are mixed-license repositories as reported by the GitHub API. Read each project's LICENSE before vendoring.

| Implementation | Language | License | Latest version (date) | Algorithms | Independent audit | Formal verification (what exactly) | FIPS 140-3 / CAVP | Platforms | Notable vulns |
|---|---|---|---|---|---|---|---|---|---|
| **mlkem-native** (PQCA / pq-code-package) | C90 + asm | Apache-2.0 OR MIT OR ISC [3] | v2.1.0 (2026-11-26); v1.3 LTS branch until Feb 2027 [3] | ML-KEM-512/768/1024 | None published [1] | See note A below | Inherited via AWS-LC cert [9] | Portable C, AArch64 Neon, x86_64 AVX2 (AVX-512 for FIPS-202 only), RV64 RVV, ppc64le VSX, Armv8.1-M (experimental) [1] | No GHSA published (API, 2026-12-04) |
| **mldsa-native** | C90 + asm | Apache-2.0 OR MIT OR ISC [4] | v2.1.0 (2026-11-26); v2.0.0 was the first stable release (2026-08-07) [4] | ML-DSA-44/65/87, HashML-DSA (SHAKE256 only) | None published [2] | See note B below | Inherited via AWS-LC 4 [9] | C90, Neon, AVX2 (AVX-512 for FIPS-202 only), RV32IM, Armv8.1-M experimental [2] | None published |
| **liboqs** (OQS) | C | NOASSERTION (mixed) | 0.16.0 (2026-07-09); 0.17.0-rc1 (2026-12-01) [17] | ML-KEM via mlkem-native, ML-DSA via mldsa-native (default since 0.16.0), SLH-DSA, plus many non-standard schemes [17] | Trail of Bits 2024 (report 2025-04-03). Wrapper code and CI only; "We did not aim to review the implementation of each algorithm" [19] | Inherits from upstreams. The libjade Kyber code was removed in 0.17 because "upstream source can no longer be retrieved or verified" [17] | None. Project says not for production [18][20] | Broad; wrappers for C++, Go, Java, Python, Rust [17] | 10+ GHSAs 2024-26: XMSS/LMS/CROSS/SLH-DSA out-of-bounds reads, HQC and FrodoKEM timing, Kyber Clangover, NTRU uninitialized function pointer [24] |
| **PQClean** | C | — | Archived read-only 2026-08-04 [5] | — | — | — | — | — | Retirement notice redirects to mlkem-native, mldsa-native, slhdsa-c and liboqs [5] |
| **pq-crystals reference** (kyber, dilithium) | C | NOASSERTION | No releases; last push 2026-08-02 (kyber) / 2026-06-03 (dilithium) | Reference | — | — | — | Reference only | Source of KyberSlash1/2 and Clangover in the code that forked it [26][27] |
| **libcrux** (Cryspen, now `celabshq/libcrux`; cryspen.com redirects to pereq.eu) | Rust (hax→F*), plus HACL*-derived C | Apache-2.0 / MIT [13] | libcrux-ml-kem 0.0.12, libcrux-ml-dsa 0.0.12 (2026-11-19); "all crates versioned < 0.1" (pre-release) [13] | ML-KEM, ML-DSA | No published third-party audit found. Kobeissi research reports 13 vulnerabilities in libcrux and hpke-rs [14][15] | See note C below | None found | no_std "given a global allocator"; MSRV 1.95 [13] | GHSA-435g-fcv3-8j26 (2026-02-12); an endianness bug that broke decryption in Signal's PQ ratchet [14] |
| **RustCrypto** `ml-kem` / `ml-dsa` / `slh-dsa` | Pure Rust | Apache-2.0 OR MIT | ml-kem 0.3.4 (2026-10-31); ml-dsa 0.1.2 (2026-10-31); slh-dsa 0.2.0 (2026-12-03) (crates.io) | ML-KEM, ML-DSA, SLH-DSA | None published. The `ml-kem` and `ml-dsa` READMEs state: "The implementation contained in this crate has never been independently audited!" [22] | None | None | no_std | ml-dsa had three advisories in January 2026: CVE-2026-22705 timing in decomposition, GHSA-h37v UseHint off-by-two, CVE-2026-24850 hint malleability [25] |
| **AWS-LC / aws-lc-rs** | C/asm; Rust bindings | NOASSERTION (mixed ISC/Apache) | aws-lc v5.15.0 (2026-11-16); aws-lc-rs 1.19.0 (2026-10-28) | ML-KEM (from mlkem-native since v1.50.0), ML-DSA (from mldsa-native), hybrid TLS groups, pure ML-KEM groups [1][12] | Not found for PQ specifically | SAW-verified classical parts plus s2n-bignum HOL Light; PQ verification inherited from upstreams [12] | **CMVP #5298** AWS-LC 3 (2026-06-03): ML-KEM only. **#5595/#5596** AWS-LC 4 (2026-11-19): ML-KEM and ML-DSA [6][9] | Wide; WASM is experimental with "No FIPS mode" and "No side-channel protections" [12] | Non-PQ GHSAs in 2026 (PKCS7, CRL, AES-CCM timing) [24] |
| **BoringSSL** | C | ISC-style | No GitHub releases (mirror) | `mlkem.h`, `mldsa.h`, `slhdsa.h`, `xwing.h` (repo check, 2026-12-04) | — | Partial (fiat-crypto for EC; not PQ) (UNVERIFIED for PQ) | BoringCrypto certificates #5296 (2026-06-02) list no ML-KEM or ML-DSA (search snippet). Whether a newer certificate covers them is UNVERIFIED | README: "not intended for general use"; private-key structs "format is unstable" | Never had KyberSlash [26] |
| **OpenSSL** | C | Apache-2.0 | 4.1.1, 4.0.4, 3.5.10 (all 2026-12-01). 3.5 is LTS; 4.0 support ends 2027-05-14 [45] | ML-KEM, ML-DSA, SLH-DSA since 3.5 (April 2025); ML-DSA-mu in 4.0 [11][45] | — | — | **CMVP #5586** OpenSSL FIPS Provider 3.5.9 (initial 2026-11-13): ML-KEM, ML-DSA and SLH-DSA under CAVP A9077 [10] | Universal | — |
| **Go stdlib** | Go (+asm) | BSD-3 | Go 1.27 (Aug 2026); 1.27.4 docs [33][46] | `crypto/mlkem` (Go 1.24); `crypto/mldsa` (Go 1.27); X25519MLKEM768, SecP256r1MLKEM768, MLKEM1024 in TLS; ML-DSA in x509/TLS [7][33] | Trail of Bits 2025 (ML-KEM in scope): 1 low, 5 informational [21] | None (relies on readability and memory safety) [21] | **CMVP #5247** v1.0.0 (ML-KEM). **#5581** v1.26.0 (2026-11-13): ML-KEM and ML-DSA [7][8] | All Go targets incl. wasm | None found |
| **Cloudflare CIRCL** | Go | NOASSERTION | v1.6.5 (2026-08-05) | ML-KEM, X-Wing, ML-DSA, SLH-DSA [47] | None found | — | None | Go targets | GHSA-9763-4f94-gfch KyberSlash2 (high, 2024-01-08); README warns caution for production [47][24] |
| **Bouncy Castle** (Java) | Java | MIT | 1.87 (2026-11-11); 1.88 TBD [28] | ML-KEM, ML-DSA, SLH-DSA, composite ML-KEM/ML-DSA, X-Wing, PQ OpenPGP (RFC 9980), PQ HPKE [28] | Not found | — | BC-FJA certificate with PQC: UNVERIFIED | JVM | See note D below |
| **wolfSSL / wolfCrypt** | C | GPL-3.0 (commercial dual) | v5.9.4 (2026-09-25) | ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS, native Falcon; liboqs dependency removed; PQ-only TLS 1.3 builds [48] | Not found | — | PQ certificate: UNVERIFIED | Embedded through to kernel; TI C2000 DSP | Changelog credits bug reports "Found via the Anthropic OSS program": missing ForceZero, unaligned reads, AVX2/AVX-512 constant bugs [48] |
| **Botan** | C++ | BSD-2 | 3.14.1 (2026-11-06) | ML-KEM, ML-DSA, SLH-DSA, FrodoKEM, Classic McEliece, LMS/XMSS; TLS hybrids [49] | BSI-sponsored audits: UNVERIFIED | Const-time annotations on Kyber/Dilithium (GH #4223) [49] | No | Wide | KyberSlash patched 2023-12-20 / 2024-01-04 [26] |
| **formosa-libjade** (Jasmin; successor to the archived `libjade`) | Jasmin → asm | NOASSERTION | No releases; active (pushed 2026-12-03) | ML-KEM 512/768/1024, ML-DSA 44/65/87, AVX2 only [50] | — | See note E below | No | x86-64 AVX2 only | Old `libjade` archived; liboqs removed its libjade code [17][50] |
| **HACL*** | F* → C | Apache-2.0 | Active (pushed 2026-11-29) | README has no ML-KEM; PQ work lives in libcrux (repo check) | — | Memory safety, functional correctness, secret independence for HACL* code [13] | — | — | — |
| **Microsoft SymCrypt** | C (+ Rust rewrite under way) | MIT | v103.13.0 (2026-09-04) | ML-KEM, ML-DSA (incl. external mu), LMS, XMSS, composite ML-KEM/ML-DSA; "Added Rust implementations of ML-KEM and SHA3" in 103.13.0 [51] | — | Rust rewrite to be verified with Aeneas/Lean; Revizor for microarchitectural leakage [52] | FIPS self-tests (CAST/PCT) added for ML-KEM/ML-DSA [51]; certificate numbers UNVERIFIED | Windows, Azure Linux, Xbox [52] | XMSS^MT heap overflow fixed in 103.11.0 [51] |
| **Apple corecrypto / CryptoKit** | C/asm; Swift API | Proprietary (source published for review) | OS 26 APIs; corecrypto tag 2026-05 [35][53] | MLKEM768/1024, MLDSA65/87, X-Wing (no MLDSA44 page found) [35] | — | Functional correctness of ML-KEM and ML-DSA vs FIPS 203/204 using Cryptol, SAW and Isabelle; ARM64 asm proven equal to C. Memory safety and constant time **not** formally claimed [53] | — | Apple platforms only | Verification found "a missing step" in an early ML-DSA implementation [53] |
| **noble-post-quantum** | TypeScript/JS | MIT | 0.7.1 (2026-08-27) | ML-KEM, ML-DSA, SLH-DSA, Falcon, hybrids incl. X-Wing [23] | **Not independently audited**; self-audit of 0.6.1 in April 2026 [23] | — | — | All JS runtimes | "does not claim constant-time execution"; ML-DSA signing uses "early-exit norm checks and conditional arithmetic whose execution depends on secret-key and per-signature state" [23] |
| Other JS/WASM | — | MIT | `mlkem`/`crystals-kyber-js` 3.1.0; `@openforge-sh/liboqs` deprecated → `@oqs/liboqs-js`; `pqc-kyber` 0.7.0 (npm) | — | — | — | — | — | `pqc_kyber` Rust crate: KyberSlash advisory, no patched version [26]; `crystals-kyber-javascript` KyberSlash2 not patched as of 2025-08-22 [26] |
| **Zig std** | Zig | MIT | 0.17.1 (Codeberg) | `std.crypto.ml_kem` (≤0.15.2 and later), `ml_dsa` since 0.16.0 [36] | — | — | — | Zig targets incl. wasm | KyberSlash patched 2023-12-22 [26] |
| **libsodium** | C | ISC | 1.0.22 (2026-04-09) | `crypto_kem_mlkem768_*`; X-Wing as the default `crypto_kem_*` [37] | — | — | — | Very wide; Zig `wasm32-freestanding` (in the unreleased 1.0.22-stable branch) [37] | Guards against compiler-generated branches in ML-KEM were added in the 1.0.22-stable branch, after the 1.0.22 release [37] |

**Notes to the table:**

- **A (mlkem-native verification):** CBMC proves memory and type safety (no UB or overflow) for all portable C. HOL Light proves the AArch64 and x86_64 asm "functionally correct, memory-safe, and constant-time, at the object-code level". v2.1 adds HOLTrace replay and a requirement that CBMC proofs pass two solvers [1][3].
- **B (mldsa-native verification):** CBMC for C (except the Armv8.1-M backend and debug code). HOL Light and s2n-bignum prove all AArch64/x86_64 asm and the RV32IM arithmetic backend functionally correct and memory-safe. All routines are also proved to have secret-independent timing. The public-data matrix sampler `rej_uniform` is deliberately variable-time, and the secret samplers `rej_uniform_eta{2,4}` are proved secret-independent (proofs added 2026-10-21, before v2.1.0). Isabelle proofs of decomposition are experimental [2][4].
- **C (libcrux verification):** hax/F* gives "panic-free and functionally correct ... where indicated". HACL*-derived code: memory safety, functional correctness and secret independence. Side-channel resistance of the binary is "not verified" [13][16].
- **D (Bouncy Castle fixes in 1.87/1.86):** verify-side mu bug, missing key-form tag/length checks, `tr` consistency, composite parameter binding, zeroization, and a rare XOF sampling error (about 10^-32 probability) [28].
- **E (formosa-libjade verification):** EasyCrypt specs with IND-CCA (ML-KEM) and EUF-CMA (ML-DSA) theorems in the ROM. Per-implementation proofs cover safety and correctness. CT/SCT (speculative constant-time) is checked in CI. "provsec = functional" means no end-to-end reduction for most sets [50].

> [!warning] "FIPS compliant" is not "FIPS validated"
> As of 2026-12-04, CMVP certificates that cover ML-KEM and ML-DSA together exist only for a few modules. Software examples: AWS-LC 4 #5595/#5596, Go #5581, OpenSSL #5586, Rocky Linux 9 NSS #5601, Dell BSAFE Java #5361, PQShield PQCryptoLib-Core #5587, Chainguard OpenSSL provider #5523 [11]. None of the RustCrypto, libcrux, noble, CIRCL, liboqs, mlkem-native/mldsa-native (standalone) or Zig code is validated on its own. An auth toolkit that promises "compliance" must route regulated users to a validated module.

### 1b. Side-channel posture (state of the art)

- **Constant-time testing is now table stakes. Constant-time proof is the frontier.**
  - mlkem-native and mldsa-native use valgrind-based secret-taint tests on top of their HOL Light CT proofs for asm. They use value barriers in C, and assume constant-time 32×32 multiplication "which some targets lack" [1][2].
  - formosa-libjade claims CT and SCT (speculative) in CI [50].
  - Trail of Bits recommended that liboqs test across more compiler configurations precisely because of Clangover [19].
- **Out of scope everywhere:** mlkem-native and mldsa-native exclude "Power, electromagnetic, microarchitectural (e.g., speculative execution), and fault-injection attacks" [1][2]. Cryspen says it does "not prove" side-channel guarantees for compiled code [16]. Apple did not formally prove constant time [53]. Only commercial vendors such as PQShield claim lab-tested SCA/FIA protection [44].
  - **This is the opening for a project led by a side-channel researcher.** Nobody in open source ships a documented, tested masked or fault-hardened ML-DSA/ML-KEM profile for embedded use.
- **Deterministic ML-DSA:** mldsa-native signs hedged by default and notes that FIPS 204 "warns that this should not be used on platforms where fault injection attacks and side-channel attacks are a concern" [2]. Go exposes both `Sign` and `SignDeterministic` [46].
- **Stack residue:** mldsa-native warns zeroization "does not eliminate leakage of secret data on the stack" [2].

### 1c. Formal verification: what is actually claimed, and the disagreement

- **Evidence for verified code (pro):**
  - mlkem-native and mldsa-native publish SOUNDNESS.md, listing the trusted base and residual risks [1][2]. v2.1 adds proof replay through HOLTrace "to remove the need to review and trust HOL Light proof scripts" [3].
  - Apple's verification found a real bug: "a missing step" in an early ML-DSA implementation [53].
- **Evidence against (con):**
  - Kobeissi's *Verification Theatre* (ePrint 2026/192, last revised 2026-06-25) reports 13 vulnerabilities in libcrux/hpke-rs. Nine are in unverified code. Four are in verified spec and proof code: a wrong ML-KEM decompression constant, a missing inverse NTT, a false serialization proof, and an ML-DSA multiplication spec that "makes AVX2 proofs unsound" [14].
  - *Verification Facade* (ePrint 2026/670) presents proof-of-concept implementations (count of five UNVERIFIED) that "compile, pass functional tests, and extract to F* without warnings" while being insecure [15].
- **Cryspen's response** (Bhargavan, 2026-02-12, written before the June revision): "Not all the code in libcrux is formally verified yet." Also: "So far, no bugs have been found in the verified code" [16].

  These claims directly conflict with [14] about the verified spec code. No public rebuttal to the June revision was found (UNVERIFIED).
- **Takeaway:** treat each verification claim as {property, code region, trusted base}. Do not accept a "verified" badge on its own.

## Q2. Language-runtime and platform support (2026-12-04)

| Runtime | ML-KEM | ML-DSA | SLH-DSA | Hybrid / TLS | Status and notes |
|---|---|---|---|---|---|
| **Java** | JEP 496, JDK 24 ("Closed / Delivered") [30] | JEP 497, JDK 24 [30] | No JEP found (UNVERIFIED) | JEP 527 hybrid key exchange for TLS 1.3, JDK 27; "not a goal to implement non-hybrid" ML-KEM in TLS [30] | Bouncy Castle 1.86+ converts JDK ML-DSA keys across providers [28] |
| **.NET 10** | `MLKem` (not `[Experimental]` as a type; some methods are) [31] | `MLDsa` `[Experimental]` SYSLIB5006 [31] | `SlhDsa` `[Experimental]` [31] | `CompositeMLDsa` `[Experimental]` [31] | Needs OpenSSL ≥3.5 or Windows CNG with PQC; check `IsSupported` [31]. macOS/Android support UNVERIFIED |
| **Node.js** | WebCrypto `ML-KEM-512/768/1024` since v24.7.0; hybrids `MLKEM768-X25519`, `MLKEM768-P256`, `MLKEM1024-P384` since v26.10.0 [32] | `ML-DSA-44/65/87` since v24.7.0 [32] | Not listed | `subtle.encapsulateBits/Key`, `decapsulateBits/Key` [32] | "Stability: 1.1 - Active development"; requires OpenSSL 3.5 [32] |
| **Browser WebCrypto** | Chromium: Intent to Experiment (June 2026) for ML-KEM-768/1024, ML-DSA-44/65/87, ChaCha20-Poly1305 and X-Wing per blink-dev; an Intent to Ship is reported only by a secondary source [39] (UNVERIFIED); ML-KEM-512 not implemented | ML-DSA-44/65/87 (same) | Not in Chrome [39] | — | WebKit: "neutral", "looking at implementing ML-KEM, ML-DSA" (comment of 2026-04-08; issue closed with the `position: neutral` label) [38]. Firefox: annevk said Mozilla "didn't seem enthusiastic"; a Mozilla implementer replied "we are looking at adding ML-KEM, ML-DSA, ChaCha20-Poly1305, and SHA-3" (2026-03-26) [38]. Spec is a WICG draft, not the core spec [39] |
| **Cloudflare Workers** | ML-KEM-768/1024 behind the `webcrypto_modern_algorithms` flag (2026-10-01) [54] | ML-DSA-44/65/87 [54] | No | — | ML-KEM-512 unsupported [54] |
| **Python** `cryptography` | 47.0.0 (2026-04-24; AWS-LC/BoringSSL); 48.0.0 adds OpenSSL ≥3.5 [34] | Same; 49.0.0 adds X.509/CSR/CRL ML-DSA; 50.0.0 verifies ML-DSA X.509 by default [34] | Not mentioned | 51.0.0 adds the composite `ssh-mldsa44-ed25519` [34] | Latest 51.0.1 (2026-12-03) [34] |
| **Go** | `crypto/mlkem` (1.24) [7] | `crypto/mldsa` (1.27, Aug 2026) [33] | No stdlib (Trail of Bits `go-slh-dsa` exists [55]) | X25519MLKEM768, SecP256r1MLKEM768, MLKEM1024; ML-DSA TLS 1.3 signature schemes [33] | Both validated in FIPS module v1.26.0 (#5581) [8] |
| **Swift / CryptoKit** | `MLKEM768`, `MLKEM1024` (iOS/macOS/... 26.0) [35] | `MLDSA65`, `MLDSA87` (26.0); no `MLDSA44` doc page [35] | — | `XWingMLKEM768X25519` (26.0, cites draft-connolly-cfrg-xwing-kem-06) [35] | Functional correctness verified in corecrypto [53] |
| **Android** | — | Conscrypt PR #1495 "Add support for ML-DSA-44" merged 2026-05-11 [56] | — | — | Platform KeyStore/Conscrypt PQ status not confirmed (UNVERIFIED) |
| **PHP** | php-src PR #23420 merged 2026-09-06: `ext/sodium` X-Wing and `crypto_kem_mlkem768` bindings [57] | Issue #23421 ("OpenSSL: Expose Post-Quantum Cryptography (PQC) functionality") closed 2026-08-25; issue #22862 open [57] | — | — | Which PHP release ships #23420 is UNVERIFIED |
| **Ruby** | Via the `openssl` gem on OpenSSL 3.5 (EVP generic) (UNVERIFIED) | Same | — | — | Open issues for PQC docs (#1131, 2026-10-26) and PQC capability detection (#1075) [58] |
| **Rust** | No std crypto. aws-lc-rs (FIPS), RustCrypto, libcrux | Same | RustCrypto slh-dsa 0.2.0 | rustls defaults to AWS-LC with mlkem-native [1] | — |
| **Zig** | std `ml_kem` | std `ml_dsa` (0.16.0+) [36] | — | — | — |
| **C (libsodium)** | ML-KEM768 + X-Wing (1.0.22) [37] | No | No | — | X-Wing is libsodium's "recommended KEM for most" uses [37] |

## Q3. The 2026 bar for a new implementation, and what audits find

### 3a. What a new ML-KEM/ML-DSA implementation must match or beat

The reference point is mlkem-native and mldsa-native v2.1 [1][2][3][4]:

1. **Conformance vectors.**
   - Must pass:
     - NIST ACVP vectors [1]
     - C2SP Wycheproof `mlkem_*`/`mldsa_*` positive and negative vectors, plus HPKE-ML-KEM vectors [59]
     - C2SP CCTV accumulated vectors: about a million random cases versus the reference's 10k [29][59]
   - Go's approach adds "unlucky" XOF vectors, `strcmp()`-breaking vectors, and out-of-range coefficients [29].
2. **Memory safety evidence.** Either a memory-safe language plus no `unsafe` in arithmetic, or CBMC-style proofs for all C [1].
3. **Functional correctness of optimized code.**
   - Object-code proofs for every SIMD backend (HOL Light and s2n-bignum), or the Apple-style Cryptol, SAW and Isabelle chain [1][53].
   - Proof soundness hardening: replay (HOLTrace) and multiple solvers [3].
4. **Constant time.**
   - No secret-dependent division. Use Barrett or precomputation instead [29][55].
   - Value barriers [24].
   - CT testing across several compilers and optimization levels [19].
   - Ideally CT proof at object-code level [1].
5. **Platforms.** x86_64 AVX2 and AVX-512, AArch64 Neon, RISC-V (RV64 RVV and RV32IM), POWER, and Cortex-M/Helium. Reduced-RAM modes: ML-DSA-87 signing in about 14.2 kB [4].
6. **API hygiene.**
   - Seed-based keys (RFC 9881/9935 forms) [28].
   - FIPS 203 modulus and hash checks on import, with distinct error codes [3].
   - Pairwise consistency tests.
   - External-mu ML-DSA [8][51].
   - Context strings.
   - HashML-DSA rules [51].
7. **Assurance process.**
   - A public audit report.
   - SOUNDNESS-style documentation.
   - LTS policy: mlkem-native supports v1.3 until Feb 2027 [3].
   - A security advisory channel.
8. **Validation path.** A CAVP certificate is the cheap step. CMVP took OpenSSL about 13 months after submission and about 19 months after release [11].
9. **Performance.** Public continuous benchmarks (mlkem-native and mldsa-native publish CI benchmarks) [3][4].

### 3b. Finding classes in published audits and advisories (2023-2026)

| # | Class | Concrete instances |
|---|---|---|
| 1 | **Verify-path input validation** (lengths, OIDs, encoding) | liboqs: XMSS out-of-bounds read CVE-2026-44518 and CVE-2026-46344; LMS/HSS out-of-bounds read CVE-2026-104254; CROSS out-of-bounds read (high); SLH-DSA out-of-bounds read (GHSA-4v62, 2026-11-25) [24][60][61] |
| 2 | **Signature malleability and FIPS 204 verifier deviations** | RustCrypto `ml-dsa` repeated hint indices (CVE-2026-24850, regression from a fix) and UseHint off-by-two [25]; two FIPS 204 verifier violations in libcrux [14]; Bouncy Castle `verifyMu` did not absorb the message [28] |
| 3 | **Secret-dependent arithmetic timing** | KyberSlash1/2 (division) across about 15 libraries [26]; RustCrypto ML-DSA decomposition CVE-2026-22705 [25]; Trail of Bits found an AI-generated `Decompose` used division and branches ("Not secure -- DO NOT USE") [55] |
| 4 | **Compiler-introduced leaks** | Clangover CVE-2024-36405 (Clang 15-18, "5-10 minutes" to recover the ML-KEM-512 key [27]); HQC CVE-2025-52473 (Clang 17-20); FrodoKEM missing value barrier CVE-2026-44519 (Clang ≥17) [24]; libsodium adds guards for PowerPC/RISC-V [37] |
| 5 | **Key import and consistency** | Bouncy Castle: RFC 9881/9935 private-key CHOICE tags and lengths unchecked; `tr` not checked against the public key; rho mismatch accepted [28]; wolfSSL s1/s2 bounds [48] |
| 6 | **Hybrid/composite binding** | Bouncy Castle composite ML-KEM accepted the wrong parameter set and alternative encodings; a legacy composite key verified with "any one of its component keys" [28] |
| 7 | **Memory hygiene** | Trail of Bits TOB-OQS-3 (`memset` instead of a secure zero) [19]; wolfSSL missing ForceZero [48]; Bouncy Castle `destroy()` not zeroizing [28] |
| 8 | **Unverified glue and wrappers** | 9 of 13 libcrux/hpke-rs bugs [14]; Cryspen acknowledges bugs in an intrinsic fallback and a HACL* wrapper [16]; liboqs uninitialized function-pointer dereference (CVE-2026-47738) [24] |
| 9 | **Cross-backend divergence** | libcrux endianness bug broke Signal decryption [14]; wolfSSL AVX2/AVX-512/AArch64 constant bugs [48]; Trail of Bits recommends differential fuzzing between reference and AVX2 [19] |
| 10 | **Stateful-signature state handling** | liboqs LM-OTS key reuse via fail-open lock (CVE-2026-104255) [24] |
| 11 | **CI/process** | TOB-OQS-1, undefined CI arguments [19] |

> [!warning] AI-found bugs and AI-written proofs
> wolfSSL's 5.9.4 changelog credits several 2026 PQ bug fixes to reports "Found via the Anthropic OSS program" [48]. mlkem-native says new proofs are "primarily written by AI" and added replay checking for that reason [3]. In 2026, an implementation will be fuzzed and machine-reviewed by others whether or not it plans for it. Budget for a fast advisory pipeline.

## Q4. Migration toolkits and products: what exists, and where they stop

| Offering | Type | What it does | Where it stops |
|---|---|---|---|
| IBM Quantum Safe (Explorer, Remediator/Orchestrate, Cryptography Manager, Quantum Safe Proxy) | Commercial | "Identifies all cryptographically relevant artifacts in source code and configurations"; CBOMs; workflow orchestration; a proxy for hybrid environments [42] | Page does not say it changes application code or tokens. Auth tokens not mentioned [42] |
| CBOMkit (sonar-cryptography, cbomkit-theia, cbomkit-action), formerly IBM, now org `cbomkit` | OSS | SonarQube plugin plus container scanning that generates CycloneDX CBOM [62] | Inventory only; no remediation |
| anvilsecure/pqcscan | OSS | Scans SSH/TLS servers for PQC support; analyzes PCAPs [62] | Network inventory only |
| OQS oqs-provider / liboqs wrappers / oqs-demos (nginx, haproxy, curl, Chromium) | OSS | Prototype PQ TLS and X.509 [17] | "should not be considered 'production quality'" [18] |
| PQShield PQCryptoLib-Core/SDK (+ OpenSSL 3 provider), PQMicroLib, hardware IP | Commercial | Primitives; "Side-channel protected"; CMVP #5587 for PQCryptoLib-Core [44][11] | Primitives and providers, not app-level auth |
| SandboxAQ AQtive Guard, Keyfactor, others | Commercial | Inventory and PKI (product page fetch returned 404; UNVERIFIED) | — |
| panva/jose (JS) | OSS | ML-DSA JWS ("AKP" keys) since v6.1.0 (2025-08-27) [41] | No PQ JWE (the KEM draft is not final) |
| SimpleWebAuthn, py_webauthn | OSS | ML-DSA passkey verification (SimpleWebAuthn PR #785 merged 2026-08-14) [41] | Authenticators rarely emit ML-DSA; W3C default algorithms issue open [41] |
| golang-jwt, pyjwt, node-jsonwebtoken, Keycloak, Spring Security | OSS | golang-jwt ML-DSA merged **2026-12-04**; pyjwt PR #1268 closed unmerged, issue #1277 opened 2026-12-04; Keycloak issues for client assertions and OIDC IdPs opened 2026-11-10; Spring "Support for Java 25 PQC" open since 2025-10-25; node-jsonwebtoken: 0 issues [41] | **Large, real gap** |

**Gaps a new project can credibly fill** (in priority order):

1. **Auth-token migration layer.**
   - Cross-language JWS/JWT/COSE using RFC 9964 ML-DSA (published 2026-05) [40].
   - Dual-signing and dual-verifying policy: classical plus ML-DSA in parallel JWKS, or composite per RFC 10073 for X.509 [40].
   - Key rotation and `kid` strategy.
   - JWKS "AKP" key publication.
   - OIDC discovery metadata. The OAuth/OIDC PQ profile is still draft-stage (UNVERIFIED).
   - Drop-in adapters for jsonwebtoken, pyjwt, Spring and Keycloak SPI, where upstream support is missing or stalled [41].
2. **Policy profiles as code.** Named, versioned profiles such as `cnsa2` (ML-KEM-1024 + ML-DSA-87 + AES-256), `hybrid-web` (X25519MLKEM768 + ML-DSA-65/composite), and `fips-only` (route to a validated module). Each compiles to config for OpenSSL, Go, Java, .NET and Node. No existing tool emits cross-runtime config from one policy. The CNSA 2.0 parameter choice is supported by the count of 13 certificates covering ML-KEM-1024 + ML-DSA-87 [11].
3. **Uniform API over native providers.** One API that dispatches to platform crypto where present (CryptoKit, .NET, JDK, Node/WebCrypto, Go) and to a vetted backend (mlkem-native/mldsa-native/aws-lc-rs) elsewhere. Today every runtime has a different surface and maturity label [30][31][32][34][35].
4. **WASM/browser fallback with honest labeling.** It is needed because no browser has shipped PQ WebCrypto to stable as far as primary sources show, and Safari and Firefox timelines are uncertain [38]. But it must state "no side-channel guarantees, not FIPS" exactly as AWS-LC does [12].
5. **CBOM-to-remediation bridge.** Consume CycloneDX CBOM from CBOMkit or IBM and emit concrete code and config changes for auth flows. The inventory tools stop at discovery [42][62].
6. **PQ-first gateway (later).** Terminate PQ/T hybrid TLS, plus ML-DSA mTLS and token re-signing at the edge. Pure ML-KEM and ML-DSA TLS RFCs are still in the RFC Editor queue [40]. Go 1.27 ships ML-DSA TLS 1.3 signature schemes and hybrid groups [33]; Java (JEP 527, JDK 27) ships hybrid key-exchange groups only, and ML-DSA in JSSE TLS is not part of that JEP (UNVERIFIED whether another JEP adds it) [30].

## Q5. Is another from-scratch implementation a bad idea?

**Against a new core implementation:**

- **Consolidation is the explicit direction.** PQClean's retirement notice says "For maintained implementations of standardized PQC, consider the PQ Code Package" [5]. liboqs moved its defaults to mlkem-native and mldsa-native [17]. AWS-LC, rustls, PyCryptodome and TF-PSA-Crypto import them "unmodified" [1][2].
- **Maintainer capacity is the real failure mode.** PQClean: "none of us really have time to run PQClean any more ... we're actively out of date" [5]. liboqs still says do not rely on it in production [18][20]. The old libjade code could not be re-verified and was dropped [17].
- **New code repeats old bug classes.**
  - RustCrypto `ml-dsa` shipped a division timing leak and two verifier bugs in one month, one of them a regression from a fix [25].
  - Trail of Bits shows that AI-assisted code reintroduces KyberSlash-style division [55].
- **Validation economics.** CMVP took OpenSSL about 13-19 months with five comment rounds [11]. A new module starts at zero.

**For diversity (or at least independent implementations):**

- **Shared code means shared bugs.** KyberSlash and Clangover propagated through every fork of the pq-crystals reference: PQClean, liboqs, pqm4, kyber-k2so, pqcrypto and others. Independently written BoringSSL, filippo.io/mlkem768, libjade and AVX2 code "reportedly never had" the division bug [26]. Valsorda attributes this to writing "from scratch not having ever closely read other codebases" and using Barrett reduction from the start [29].
- **Monoculture concentration now exists.** One C codebase (mlkem-native) is the default ML-KEM for liboqs, AWS-LC, rustls and PyCryptodome [1]. A logic bug there would be ecosystem-wide.
- **Verification is not a substitute for independence.** Kobeissi reports bugs in verified specs [14][15]. Cryspen disputes that any verified-code bugs had been found as of February [16]. Differential testing needs at least two independent implementations, as Trail of Bits recommends [19].
- **Big vendors still write their own.** Go's from-scratch, readability-first approach got a clean audit (no ML-KEM findings) [21]. Apple wrote and verified its own [53]. Microsoft is rewriting in Rust with Aeneas [52]. All three reflect a judgment that owning the code matters.

**Net:** a from-scratch core is defensible only if it brings something the incumbents lack. Examples: a memory-safe, no_std Rust core designed for masking and fault countermeasures, with published side-channel evaluation, used *alongside* mlkem-native and mldsa-native as a differential oracle. Even then, it should not be the default for regulated users.

## Implications for the project

1. **Do not make a new from-scratch implementation the default backend.** Ship a provider abstraction:
   - Default native backend: mlkem-native/mldsa-native, which are permissively licensed, verified and widely adopted [1][2].
   - FIPS backend: aws-lc-rs/AWS-LC 4 (#5595/#5596), Go stdlib (#5581) and OpenSSL 3.5.9 (#5586) [8][9][10].
   - Platform backends: CryptoKit, .NET, JDK, WebCrypto.
2. **Put the novelty in the auth layer.** Build RFC 9964 JOSE/COSE ML-DSA, RFC 10073 composite X.509, dual-sign/dual-verify JWKS rotation, and adapters for the libraries that lack PQ today (node-jsonwebtoken, pyjwt, Keycloak, Spring) [40][41].
3. **If the founder wants a first-party implementation,** build it in Rust (no_std, no alloc, C ABI, WASM). Scope it explicitly as the side-channel-research track: masked/fault-hardened profiles with published TVLA-style evaluations. Gate it behind an "experimental" profile until an external audit is published.
4. **Adopt the full conformance suite on day one.** Run ACVP, Wycheproof (incl. HPKE-ML-KEM), CCTV accumulated vectors, and differential fuzzing against at least two independent backends [19][29][59].
5. **Make side-channel claims machine-readable,** per backend and per target. For example: `ct_proof: object-code` / `ct_test: valgrind+multi-compiler` / `none (JS/WASM)`. Mirror the honesty of the AWS-LC WASM and noble disclaimers [12][23].
6. **Ship policy profiles as versioned artifacts** (`cnsa2`, `hybrid-web`, `fips-strict`, `embedded-low-ram`) that compile to OpenSSL, Go, Java, .NET and Node configs. Never let a profile claim "FIPS" unless it resolves to a certified module and operating environment [11].
7. **Default the web KEM to X-Wing/`MLKEM768-X25519` and the signature to ML-DSA-65; use ML-DSA-87/ML-KEM-1024 for CNSA.** ML-KEM-768/1024 and ML-DSA-65/87 are the parameter sets supported consistently across CryptoKit, Node, Workers and Go, and in Chrome's experimental WebCrypto [35][39][54]. Note that Workers and Go do not expose X-Wing under that name, so the X-Wing default needs a fallback (UNVERIFIED for Workers/Go X-Wing support).
8. **Pin to LTS lines and track advisories automatically.** mlkem-native v1.3 support ends February 2027 [3]. liboqs, RustCrypto and Bouncy Castle shipped PQ fixes monthly in 2026 [24][25][28].
9. **Commission and publish a third-party audit before calling anything production-ready,** and scope it to include algorithm code. The liboqs audit did not cover algorithm code [19].
10. **Treat the gateway as a later integration of these pieces** (TLS hybrids plus ML-DSA mTLS plus token re-signing), not a crypto project. Pure ML-KEM and ML-DSA TLS are not yet RFCs [40].

## Open questions

- Does BoringCrypto, or any Google module, now hold a CMVP certificate with ML-KEM/ML-DSA? (Search snippets showed none on #5296; #5244/#5104 not inspected.)
- Bouncy Castle FIPS (BC-FJA) and wolfCrypt FIPS: are ML-KEM/ML-DSA inside a current CMVP boundary? (Not confirmed; Ryan Hurst's list names neither [11].)
- Has Cryspen/CE Labs publicly rebutted the June 2026 revision of ePrint 2026/192? And what is the governance relationship between `cryspen`, `celabshq` and `pereq.eu`? [13][14][16]
- When does Chrome's PQ WebCrypto reach stable, and will Safari and Firefox follow? (Only secondary or position-paper evidence found [38][39].)
- Is there an OAuth/OIDC-level PQ profile (draft) for `id_token`/`client_assertion` algorithms beyond RFC 9964? (Not checked after the search budget ran out.)
- Search results surfaced a Cloudflare post, "Post-quantum cryptography is still safe", responding to a theoretical quantum-lattice paper. It was not fetched and should be reviewed by the threat-model dimension (UNVERIFIED).

## Sources

1. pq-code-package/mlkem-native README — https://github.com/pq-code-package/mlkem-native — verification scope, platforms, adopters (liboqs, AWS-LC, rustls, PyCryptodome), out-of-scope attacks
2. pq-code-package/mldsa-native README — https://github.com/pq-code-package/mldsa-native — verification scope, adopters incl. TF-PSA-Crypto, stack/deterministic-signing warnings
3. mlkem-native release notes v2.1.0 (2026-11-26), v2.0.0 (2026-08-07, LTS for v1.3), v1.0.0 (2025-06-04) — https://github.com/pq-code-package/mlkem-native/releases — versions, license, HOLTrace, LTS
4. mldsa-native release notes v2.1.0 (2026-11-26), v2.0.0 (2026-08-07) — https://github.com/pq-code-package/mldsa-native/releases — first stable release, proofs complete, RAM table
5. PQClean README retirement notice and issue #604 — https://github.com/PQClean/PQClean and https://github.com/PQClean/PQClean/issues/604 — retirement, archived 2026-08-04, maintainer quotes
6. NIST CMVP certificate #5298 (AWS-LC 3) — https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5298 — ML-KEM only, 2026-06-03
7. Go blog "The FIPS 140-3 Go Cryptographic Module" — https://go.dev/blog/fips140 — ML-KEM in Go 1.24, validated (via search result)
8. Geomys "Go and FIPS 140 November update" (2026-11-19) — https://buttondown.com/geomys-fips140/archive/go-and-fips-140-november-update-2027/ and CMVP #5581 — https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581 — ML-KEM+ML-DSA validated
9. NIST CMVP certificate #5595 (AWS-LC 4) — https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5595 — ML-KEM+ML-DSA, 2026-11-19
10. NIST CMVP certificate #5586 (OpenSSL FIPS Provider) — https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5586 — ML-KEM, ML-DSA, SLH-DSA, A9077
11. Ryan Hurst, "When can regulated systems move to post-quantum cryptography?" (2026-12-03) — https://unmitigatedrisk.com/2026/12/when-can-regulated-systems-move-to-post-quantum-cryptography/ — counts of certs, list of ML-DSA modules and HSMs, OpenSSL timeline
12. aws/aws-lc README and PQREADME — https://github.com/aws/aws-lc and https://github.com/aws/aws-lc/blob/main/crypto/fipsmodule/PQREADME.md — WASM caveats, PQ groups, verification
13. libcrux README — https://github.com/cryspen/libcrux (served as celabshq/libcrux) — pre-release status, verification badges, no_std caveat
14. Kobeissi, "Verification Theatre", ePrint 2026/192 — https://eprint.iacr.org/2026/192 — 13 vulnerabilities in libcrux/hpke-rs
15. Kobeissi, "Verification Facade", ePrint 2026/670 — https://eprint.iacr.org/2026/670 — hax→F* semantic gaps
16. Bhargavan (Cryspen), "The strengths and limits of formal verification" (2026-02-12) — https://pereq.eu/blog/strengths-and-limitations/ (redirect from cryspen.com) — scope statement, "no bugs in verified code"
17. liboqs 0.16.0 RELEASE.md and 0.17.0-rc1 release notes — https://raw.githubusercontent.com/open-quantum-safe/liboqs/0.16.0/RELEASE.md and https://github.com/open-quantum-safe/liboqs/releases — mldsa-native default, libjade removal, security fixes
18. OQS security policy — https://openquantumsafe.org/liboqs/security.html — not production quality; Trail of Bits report link
19. Trail of Bits, "Open Quantum Safe liboqs Security Assessment" (final 2025-04-03) — https://github.com/trailofbits/publications/blob/master/reviews/2025-04-quantum-open-safe-liboqs-securityreview.pdf — scope excluded algorithm implementations; 1 low and 2 informational findings; recommendations
20. OQS About page — https://openquantumsafe.org/about/ — "does not currently recommend relying on" liboqs in production (via search result)
21. Go blog, "Go Cryptography Security Audit" (2025-05-19) — https://go.dev/blog/tob-crypto-audit — scope incl. ML-KEM, 6 findings
22. RustCrypto `ml-kem` and `ml-dsa` READMEs — https://github.com/RustCrypto/KEMs/tree/master/ml-kem and https://github.com/RustCrypto/signatures/tree/master/ml-dsa — "never been independently audited" (replaces an earlier secondary citation whose URL returned 404)
23. noble-post-quantum README 0.7.1 — https://jsr.io/@noble/post-quantum/0.7.1/README.md — no independent audit, no side-channel protection
24. GitHub Security Advisories for open-quantum-safe/liboqs, cloudflare/circl and aws/aws-lc (via GitHub API) — https://github.com/open-quantum-safe/liboqs/security/advisories — CVE list 2024-2026
25. RustCrypto/signatures advisories, incl. GHSA-5x2r-hc65-25f9 — https://github.com/RustCrypto/signatures/security/advisories/GHSA-5x2r-hc65-25f9 — ml-dsa verifier and timing bugs
26. KyberSlash libraries page (version 2025-08-23) — https://kyberslash.cr.yp.to/libraries.html — affected and never-affected libraries
27. Clangover PoC repository and pqc-forum disclosure — https://github.com/antoonpurnal/clangover and https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/hqbtIGFKIpU — compiler-introduced leak (via search result)
28. Bouncy Castle Java release notes (1.87, 2026-11-11) — https://github.com/bcgit/bc-java/blob/main/docs/releasenotes.md — PQ defect classes, composite, OpenPGP RFC 9980
29. Valsorda, "Enough Polynomials and Linear Algebra to Implement Kyber"/mlkem768 dispatch (2024-01-30) — https://words.filippo.io/dispatches/mlkem768/ — from-scratch rationale, test vectors
30. JEP 496 / JEP 497 / JEP 527 — https://openjdk.org/jeps/496 , https://openjdk.org/jeps/497 , https://openjdk.org/jeps/527 — delivered in JDK 24 / 24 / 27
31. Microsoft Learn, "What's new in .NET libraries for .NET 10" — https://learn.microsoft.com/en-us/dotnet/core/whats-new/dotnet-10/libraries — MLKem/MLDsa/SlhDsa/CompositeMLDsa, platform requirements
32. Node.js Web Crypto API docs — https://nodejs.org/api/webcrypto.md — ML-KEM/ML-DSA since v24.7.0, hybrids v26.10.0, stability 1.1
33. Go 1.27 release notes — https://go.dev/doc/go1.27 — crypto/mldsa, x509/TLS ML-DSA, MLKEM1024
34. pyca/cryptography changelog — https://cryptography.io/en/latest/changelog/ — 47.0.0 through 51.0.1
35. Apple CryptoKit documentation (DocC JSON for MLKEM768, MLKEM1024, MLDSA65, MLDSA87, XWingMLKEM768X25519) — https://developer.apple.com/documentation/cryptokit/mlkem768 — introduced in OS 26.0
36. Zig source on Codeberg (lib/std/crypto/ml_kem.zig, ml_dsa.zig; tags 0.15.2-0.17.1) — https://codeberg.org/ziglang/zig — ML-DSA from 0.16.0
37. libsodium ChangeLog / releases — https://github.com/jedisct1/libsodium — 1.0.22 ML-KEM768 + X-Wing
38. WebKit standards-positions issue #641 "Modern Algorithms in WebCrypto" — https://github.com/WebKit/standards-positions/issues/641 — neutral; Firefox/Chrome status remarks
39. "Chrome clears Intent to Ship post-quantum WebCrypto algorithms" — https://freenode.net/article/chrome-clears-intent-to-ship-post-quantum-webcrypto-algorithms — secondary, via search result (Intent to Ship UNVERIFIED in primary sources); primary: blink-dev "Intent to Experiment: Algorithm Updates in WebCrypto" — https://groups.google.com/a/chromium.org/g/blink-dev/c/TF8y175J3YU
40. IETF datatracker API records for RFC 9964 (May 2026), 9881 (Oct 2025), 9935 (Mar 2026), 9882 (Oct 2025), 9958, 10024 (Aug 2026), 10073 (Nov 2026) and drafts draft-ietf-tls-mlkem, draft-ietf-tls-mldsa, draft-ietf-cose-pqc-kem (replaced draft-ietf-jose-pqc-kem), draft-ietf-hpke-pq, draft-ietf-jose-hpke-encrypt, draft-ietf-lamps-pq-composite-kem — https://datatracker.ietf.org/doc/rfc9964/ (and siblings) — publication and draft states
41. GitHub issues and PRs: panva/jose releases (v6.1.0), MasterKale/SimpleWebAuthn#785, duo-labs/py_webauthn#281, golang-jwt/jwt#561, jpadilla/pyjwt#1268/#1277, keycloak/keycloak#54951/#54952, spring-projects/spring-security#18103, w3c/webauthn#2448 — e.g. https://github.com/golang-jwt/jwt/pull/561 , https://github.com/keycloak/keycloak/issues/54951 — auth-library PQ status
42. IBM Quantum Safe product page — https://www.ibm.com/products/guardium-quantum-safe — discovery, CBOM, orchestration, proxy
43. SandboxAQ AQtive Guard page — https://www.sandboxaq.com/products/aqtive-guard — 404 at fetch time (UNVERIFIED)
44. PQShield home page — https://pqshield.com/ — product lines and side-channel claims
45. OpenSSL 4.0 final release post (2026-04-14) — https://openssl-library.org/post/2026-04-14-openssl-40-final-release/ — ML-DSA-mu, support dates; plus GitHub releases (4.1.1/4.0.4/3.5.10 on 2026-12-01)
46. pkg.go.dev crypto/mldsa — https://pkg.go.dev/crypto/mldsa — API, FIPS module availability (v1.26.0+)
47. cloudflare/circl README — https://github.com/cloudflare/circl — algorithms, security disclaimer
48. wolfSSL ChangeLog.md (5.9.4, 2026-09-25, plus unreleased) — https://github.com/wolfSSL/wolfssl/blob/master/ChangeLog.md — PQ features and fixes, Anthropic-reported bugs
49. Botan news.rst (3.14.1, 2026-11-06) — https://github.com/randombit/botan/blob/master/news.rst — PQ history, const-time annotations
50. formosa-crypto/formosa-libjade README — https://github.com/formosa-crypto/formosa-libjade — EasyCrypt claims; old libjade archived
51. microsoft/SymCrypt CHANGELOG.md — https://github.com/microsoft/SymCrypt/blob/main/CHANGELOG.md — ML-KEM/ML-DSA/composite/Rust ML-KEM
52. Microsoft Research blog, "Rewriting SymCrypt in Rust to modernize Microsoft's cryptographic library" (2025-06-10) — https://www.microsoft.com/en-us/research/blog/rewriting-symcrypt-in-rust-to-modernize-microsofts-cryptographic-library/ — Aeneas, Eurydice, Revizor
53. Apple Security Research, "A blueprint for formal verification of Apple corecrypto" (2026-05-22) — https://security.apple.com/blog/formal-verification-corecrypto — ML-KEM/ML-DSA functional correctness proofs
54. Cloudflare changelog, "Web Crypto adds ML-KEM and ML-DSA support" — https://developers.cloudflare.com/changelog/post/2026-09-28-webcrypto-modern-algorithms/ — Workers support, flag
55. Trail of Bits, "How we avoided side-channels in our new post-quantum Go cryptography libraries" (2025-11-14) — https://blog.trailofbits.com/2025/11/14/how-we-avoided-side-channels-in-our-new-post-quantum-go-cryptography-libraries/ — division-free CT techniques, AI-generated insecure code
56. google/conscrypt PR #1495 "Add support for ML-DSA-44" (merged 2026-05-11) — https://github.com/google/conscrypt/issues/1495 — Android-adjacent status
57. php/php-src PR #23420 and issues #23421, #22862 — https://github.com/php/php-src/pull/23420 — PHP PQ status
58. ruby/openssl issues #1131, #1075 — https://github.com/ruby/openssl/issues/1131 — Ruby PQ docs and capability gaps
59. C2SP Wycheproof testvectors_v1 and C2SP CCTV — https://github.com/C2SP/wycheproof and https://github.com/C2SP/CCTV — ML-KEM/ML-DSA/HPKE vectors
60. OSV CVE-2026-44518 — https://osv.dev/vulnerability/CVE-2026-44518 — XMSS out-of-bounds read details
61. SUSE CVE-2026-46344 — https://www.suse.com/security/cve/CVE-2026-46344 — XMSS out-of-bounds read, distro impact
62. GitHub repos cbomkit/* and anvilsecure/pqcscan (GitHub API) — https://github.com/cbomkit/sonar-cryptography and https://github.com/anvilsecure/pqcscan — OSS inventory tooling

## Verification log

Adversarial fact-check run on 2026-12-04. Each claim was checked against a primary source (GitHub REST API, IETF datatracker and RFC Editor JSON, NIST CMVP certificate pages, project READMEs, vendor posts). "Corrected" means the text above was edited.

| # | Claim | Verdict | Source used |
|---|---|---|---|
| 1 | mlkem-native v2.1.0 and mldsa-native v2.1.0 released 2026-11-26; mldsa-native v2.0.0 (2026-08-07) first stable; mlkem-native v1.0.0 2025-06-04 | Confirmed | https://api.github.com/repos/pq-code-package/mlkem-native/releases , https://api.github.com/repos/pq-code-package/mldsa-native/releases |
| 2 | mlkem-native licensed Apache-2.0 / MIT / ISC; v1.3 LTS until Feb 2027; v2.1 HOLTrace, "primarily written by AI", two CBMC solvers | Confirmed | https://github.com/pq-code-package/mlkem-native/releases/tag/v2.1.0 , https://github.com/pq-code-package/mlkem-native/releases/tag/v2.0.0 |
| 3 | mlkem-native/mldsa-native platforms include x86_64 AVX-512 | Corrected: AVX-512 is used only for FIPS-202 (Keccak) | https://github.com/pq-code-package/mlkem-native , https://github.com/pq-code-package/mldsa-native |
| 4 | mldsa-native secret-independent timing proven "for all routines except `rej_uniform_eta{2,4}`" | Wrong, corrected: those samplers are proved secret-independent (commit 2026-10-21, present in v2.1.0) | https://github.com/pq-code-package/mldsa-native/blob/v2.1.0/README.md |
| 5 | mldsa-native quotes FIPS 204 "advises against" deterministic signing | Quote not in source, corrected to the README's actual wording | https://github.com/pq-code-package/mldsa-native |
| 6 | Out-of-scope attacks (power, EM, microarchitectural, fault) for mlkem-native/mldsa-native; constant-time 32x32 multiplication assumption | Confirmed | https://github.com/pq-code-package/mlkem-native , https://github.com/pq-code-package/mldsa-native |
| 7 | PQClean archived (last push 2026-08-04); notice points to mlkem-native, mldsa-native, slhdsa-c, liboqs; "lack of time" | Confirmed | https://github.com/PQClean/PQClean , https://github.com/PQClean/PQClean/issues/604 |
| 8 | CMVP #5595 AWS-LC 4 (2026-11-19) covers ML-KEM + ML-DSA; #5298 AWS-LC 3 (2026-06-03) ML-KEM only | Confirmed | https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5595 , .../certificate/5298 |
| 9 | CMVP #5581 Go Cryptographic Module v1.26.0 (2026-11-13) covers ML-KEM + ML-DSA; #5247 = v1.0.0 | Confirmed (version from Geomys post; cert page lists no version) | https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581 , https://buttondown.com/geomys-fips140/archive/go-and-fips-140-november-update-2027/ |
| 10 | CMVP #5586 OpenSSL FIPS Provider (2026-11-13) covers ML-KEM, ML-DSA, SLH-DSA under A9077 | Confirmed (version 3.5.9 from Hurst post) | https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5586 |
| 11 | Hurst: 8 software + 6 HSM ML-DSA certs; OpenSSL ~19 months from release, 13 months / 5 comment rounds from submission; 13 certs cover ML-KEM-1024 + ML-DSA-87 | Confirmed | https://unmitigatedrisk.com/2026/12/when-can-regulated-systems-move-to-post-quantum-cryptography/ |
| 12 | RFC numbers: 9964 (ML-DSA JOSE/COSE, May 2026), 9881 (Oct 2025), 9935 (Mar 2026), 9882 (Oct 2025), 10024 (Aug 2026), 10073 (Nov 2026) | Confirmed | https://www.rfc-editor.org/rfc/rfc9964.json (and siblings), https://datatracker.ietf.org/doc/rfc9964/ |
| 13 | "PQ-KEM for JOSE/COSE" is still a draft (`draft-ietf-jose-pqc-kem`) | Stale, corrected: replaced by COSE-only `draft-ietf-cose-pqc-kem`; tls-mlkem, tls-mldsa, jose-hpke-encrypt, lamps-pq-composite-kem are in the RFC Editor queue | https://datatracker.ietf.org/api/v1/doc/document/draft-ietf-cose-pqc-kem/ , https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/ |
| 14 | Trail of Bits liboqs audit: 5 engineer-weeks (Jul-Aug 2024), final report 2025-04-03, "did not aim to review the implementation of each algorithm", 1 low + 2 informational | Confirmed | https://github.com/trailofbits/publications/blob/master/reviews/2025-04-quantum-open-safe-liboqs-securityreview.pdf |
| 15 | Trail of Bits Go audit (2025-05-19): ML-KEM in scope; 1 low, 5 informational; no ML-KEM findings | Confirmed | https://go.dev/blog/tob-crypto-audit |
| 16 | liboqs advisories: CVE-2026-44518, -46344, -104254, -104255, -47738, -44519, CVE-2025-52473, CVE-2024-36405, GHSA-4v62 and CROSS (high) | Confirmed | https://api.github.com/repos/open-quantum-safe/liboqs/security-advisories |
| 17 | RustCrypto ml-dsa: CVE-2026-22705 (2026-01-09), CVE-2026-24850 (2026-01-27), GHSA-h37v UseHint (2026-01-31) | Confirmed | https://github.com/RustCrypto/signatures/security/advisories |
| 18 | RustCrypto crates "never been independently audited" (cited to a third-party GitHub issue) | Claim confirmed from primary README; original citation [22] returned 404 and was replaced | https://github.com/RustCrypto/KEMs/tree/master/ml-kem |
| 19 | noble-post-quantum: "There is no protection against side-channel attacks" | Quote not in the 0.7.1 README, corrected to "does not claim constant-time execution"; self-audit of 0.6.1 (Apr 2026) confirmed | https://jsr.io/@noble/post-quantum/0.7.1/README.md |
| 20 | Kobeissi ePrint 2026/192: 13 vulnerabilities, 9 unverified + 4 in verified spec/proof code, revised 2026-06-25; Signal endianness bug | Confirmed | https://eprint.iacr.org/2026/192 |
| 21 | ePrint 2026/670 PoCs "compile, pass functional tests, and extract to F* without warnings" | Quote confirmed; "five" PoCs not confirmed | https://eprint.iacr.org/2026/670 |
| 22 | Bhargavan 2026-02-12: "Not all the code in libcrux is formally verified yet", "So far, no bugs have been found in the verified code", no side-channel proof for compiled code | Confirmed | https://pereq.eu/blog/strengths-and-limitations/ |
| 23 | JEP 496/497 delivered JDK 24; JEP 527 hybrid TLS delivered JDK 27, non-hybrid ML-KEM a non-goal | Confirmed | https://openjdk.org/jeps/527 , https://openjdk.org/jeps/496 , https://openjdk.org/jeps/497 |
| 24 | "Go and Java now ship ML-DSA TLS and hybrid groups" | Partly wrong, corrected: JEP 527 covers only hybrid key exchange; Go 1.27 has both | https://openjdk.org/jeps/527 , https://go.dev/doc/go1.27 |
| 25 | Node.js WebCrypto ML-KEM/ML-DSA since v24.7.0; hybrids since v26.10.0; Stability 1.1 | Confirmed | https://nodejs.org/api/webcrypto.html |
| 26 | Go 1.27 (Aug 2026): crypto/mldsa, x509/TLS ML-DSA, MLKEM1024 | Confirmed | https://go.dev/doc/go1.27 |
| 27 | Chrome has an Intent to Ship for PQ WebCrypto | Unverified in primary sources; blink-dev shows Intent to Experiment (June 2026); edited to say so | https://groups.google.com/a/chromium.org/g/blink-dev/c/TF8y175J3YU |
| 28 | WebKit position "neutral" with quote dated 2026-04-16; Firefox "unclear" | Corrected: quote dated 2026-04-08; a Mozilla implementer said Mozilla is "looking at adding ML-KEM, ML-DSA" | https://github.com/WebKit/standards-positions/issues/641 |
| 29 | Cloudflare Workers ML-KEM-768/1024 + ML-DSA-44/65/87 behind `webcrypto_modern_algorithms`, ML-KEM-512 unsupported, 2026-10-01 | Confirmed | https://developers.cloudflare.com/changelog/post/2026-09-28-webcrypto-modern-algorithms/ |
| 30 | pyca/cryptography 47.0.0 (2026-04-24) through 51.0.1 (2026-12-03) PQ entries | Confirmed | https://cryptography.io/en/latest/changelog/ |
| 31 | libsodium 1.0.22 (2026-04-09): ML-KEM768, X-Wing default `crypto_kem_*`, "recommended KEM for most applications" | Confirmed; ML-KEM branch guards and wasm32-freestanding are in the unreleased 1.0.22-stable entry, corrected | https://github.com/jedisct1/libsodium/blob/master/ChangeLog |
| 32 | OpenSSL 4.0 released 2026-04-14 with ML-DSA-mu; 4.0 supported until 2027-05-14; 4.1.1/4.0.4/3.5.10 on 2026-12-01 | Confirmed | https://openssl-library.org/post/2026-04-14-openssl-40-final-release/ , https://api.github.com/repos/openssl/openssl/releases |
| 33 | Clangover: 5-10 minutes to leak ML-KEM-512 key | Confirmed | https://github.com/antoonpurnal/clangover |
| 34 | AWS-LC WASM: "cannot be FIPS-validated", "No side-channel protections" | Confirmed | https://github.com/aws/aws-lc |
| 35 | Apple corecrypto (2026-05-22): Cryptol/SAW/Isabelle; "a missing step in an early ML-DSA implementation"; ARM64 equal to C; no formal CT or memory-safety claim | Confirmed | https://security.apple.com/blog/formal-verification-corecrypto |
| 36 | Trail of Bits 2025-11-14: AI-generated `Decompose` with division/branches, "Not secure -- DO NOT USE" | Confirmed | https://blog.trailofbits.com/2025/11/14/how-we-avoided-side-channels-in-our-new-post-quantum-go-cryptography-libraries/ |
| 37 | KyberSlash page version 2025-08-23; BoringSSL, filippo.io/mlkem768, libjade never had divisions; crystals-kyber-javascript KyberSlash2 unpatched | Confirmed | https://kyberslash.cr.yp.to/libraries.html |
| 38 | liboqs 0.16.0 made mldsa-native default; 0.17.0-rc1 (2026-12-01) removed libjade Kyber, "upstream source can no longer be retrieved or verified" | Confirmed | https://github.com/open-quantum-safe/liboqs/releases/tag/0.17.0-rc1 |
| 39 | Auth library status: golang-jwt #561 merged 2026-12-04; Keycloak #54951/#54952 opened 2026-11-10; Spring #18103 open since 2025-10-25; SimpleWebAuthn #785 merged 2026-08-14; panva/jose v6.1.0 2025-08-27; w3c/webauthn #2448 open | Confirmed; pyjwt updated with new open issue #1277 | GitHub REST API on each repo |
| 40 | Conscrypt #1495 "issue closed 2026-05-07"; php-src #23421 "PR closed unmerged" | Corrected: Conscrypt #1495 is a PR merged 2026-05-11; php-src #23421 is an issue, closed 2026-08-25 | https://github.com/google/conscrypt/pull/1495 , https://github.com/php/php-src/issues/23421 |
| 41 | Crate/npm versions: ml-kem 0.3.4, ml-dsa 0.1.2, slh-dsa 0.2.0, libcrux-ml-kem/ml-dsa 0.0.12, aws-lc-rs 1.19.0, @noble/post-quantum 0.7.1 | Confirmed | https://crates.io/api/v1/crates/ml-kem (and siblings), https://registry.npmjs.org/@noble/post-quantum |

Cited URLs checked for resolution: [1] [2] [3] [5] [9] [10] [11] [12] [14] [15] [16] [19] [21] [23] [26] [30] [32] [33] [38] [45] [53] [54] [55] resolved and supported their sentences. [22] (xenia-peer issue) returned 404 and was replaced. [39] resolves but is a secondary source whose key claim has no primary confirmation.

Not checked (left as stated, treat with caution): Bouncy Castle 1.87 notes [28], wolfSSL 5.9.4 changelog [48], Botan [49], formosa-libjade [50], SymCrypt [51][52], Zig [36], CIRCL [47], .NET 10 details [31], IBM/PQShield product pages [42][44], Valsorda dispatch [29], C2SP vectors [59].
